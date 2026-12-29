// failover-probe: active DNS failover measurement.
//
// failover-budget *calculates* a recovery budget (probe + TTL + propagation).
// failover-probe *measures* the parts that drift in production: what each
// resolver actually serves, with what remaining TTL, and how fast.
//
// Stdlib-only. Exposes Prometheus metrics on /metrics. Designed to run as a
// DaemonSet or a cron sidecar next to your GSLB health checks.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dnsHeaderLen  = 12
	rcodeServFail = 2
	rcodeNXDomain = 3
	rcodeRefused  = 5
)

// dnsQuery builds a minimal A-record query for domain.
func dnsQuery(domain string, id uint16) ([]byte, error) {
	if domain == "" || strings.HasSuffix(domain, ".") {
		return nil, fmt.Errorf("invalid domain %q", domain)
	}
	buf := make([]byte, 0, 512)
	header := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(header[0:], id) // ID
	header[2] = 0x01                           // RD: recurse
	binary.BigEndian.PutUint16(header[4:], 1)  // QDCOUNT=1
	buf = append(buf, header...)
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid label %q in %q", label, domain)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0x00)       // root
	buf = append(buf, 0x00, 0x01) // QTYPE=A
	buf = append(buf, 0x00, 0x01) // QCLASS=IN
	return buf, nil
}

type answer struct {
	ip  net.IP
	ttl uint32
}

// skipDNSName walks a (possibly compressed) name starting at off, returning offset after it.
func skipDNSName(buf []byte, off int) (int, error) {
	for jumps := 0; ; jumps++ {
		if jumps > 32 || off >= len(buf) {
			return 0, fmt.Errorf("bad name at offset %d", off)
		}
		l := int(buf[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 { // compression pointer
			if off+1 >= len(buf) {
				return 0, fmt.Errorf("truncated pointer")
			}
			return off + 2, nil
		}
		off += 1 + l
	}
}

// responseCode reads the four-bit RCODE from a DNS reply.
func responseCode(buf []byte) (byte, bool) {
	if len(buf) < dnsHeaderLen || buf[2]&0x80 == 0 {
		return 0, false
	}
	return buf[3] & 0x0f, true
}

// dnsParse extracts A-record answers (IP + TTL) from a response buffer.
func dnsParse(buf []byte) ([]answer, error) {
	if len(buf) < dnsHeaderLen {
		return nil, fmt.Errorf("short response (%d bytes)", len(buf))
	}
	// Preserve failures from the TTL query instead of reporting missing A records.
	switch rcode, _ := responseCode(buf); rcode {
	case 0:
	case rcodeServFail:
		return nil, errors.New("SERVFAIL")
	case rcodeNXDomain:
		return nil, errors.New("NXDOMAIN")
	case rcodeRefused:
		return nil, errors.New("REFUSED")
	default:
		return nil, fmt.Errorf("DNS response code %d", rcode)
	}
	qd := int(binary.BigEndian.Uint16(buf[4:]))
	an := int(binary.BigEndian.Uint16(buf[6:]))
	off := dnsHeaderLen
	for i := 0; i < qd; i++ { // skip questions
		var err error
		if off, err = skipDNSName(buf, off); err != nil {
			return nil, err
		}
		off += 4 // QTYPE + QCLASS
	}
	answers := make([]answer, 0, an)
	for i := 0; i < an; i++ { // bounds checks inside error on truncation
		var err error
		if off, err = skipDNSName(buf, off); err != nil {
			return nil, err
		}
		if off+10 > len(buf) {
			return nil, fmt.Errorf("truncated RR")
		}
		typ := binary.BigEndian.Uint16(buf[off:])
		ttl := binary.BigEndian.Uint32(buf[off+4:])
		rdlen := int(binary.BigEndian.Uint16(buf[off+8:]))
		off += 10
		if off+rdlen > len(buf) {
			return nil, fmt.Errorf("truncated RDATA")
		}
		if typ == 1 && rdlen == 4 { // A
			answers = append(answers, answer{ip: net.IP(buf[off : off+4]), ttl: ttl})
		}
		off += rdlen
	}
	return answers, nil
}

// probeResult is one resolver's view of the domain right now.
type probeResult struct {
	resolver string
	ip       net.IP
	ttl      uint32
	rtt      time.Duration
	err      error
	reason   string
}

// LookupHost merges distinct DNS responses into the same error. Keep one
// bit per observed RCODE across the resolver's concurrent A and AAAA queries.
type probeConn struct {
	*net.UDPConn
	rcodes *atomic.Uint32
}

func (c probeConn) Read(buf []byte) (int, error) {
	n, err := c.UDPConn.Read(buf)
	if code, ok := responseCode(buf[:n]); ok {
		c.rcodes.Or(1 << code)
	}
	return n, err
}

// classifyProbeError keeps reason labels bounded even for unexpected errors.
func classifyProbeError(err error, rcodes uint32) string {
	if err == nil {
		return ""
	}
	if e, ok := errors.AsType[net.Error](err); ok && e.Timeout() {
		return "timeout"
	}
	msg := err.Error()
	if e, ok := errors.AsType[*net.DNSError](err); ok {
		if e.IsNotFound {
			// IsNotFound also covers NOERROR with no matching records.
			if rcodes != 0 && rcodes&(1<<rcodeNXDomain) == 0 {
				return "other"
			}
			return "nxdomain"
		}
		msg = e.Err // Exclude the queried name and server from text matching.
		// Go uses "server misbehaving" for several RCODEs. This text
		// matching is best effort and may break across Go versions.
		if msg == "server misbehaving" && rcodes != 0 {
			if rcodes&(1<<rcodeServFail) != 0 {
				return "servfail"
			}
			if rcodes&(1<<rcodeRefused) != 0 {
				return "refused"
			}
			return "other"
		}
	}
	msg = strings.ToLower(msg)
	switch {
	case strings.HasSuffix(msg, "nxdomain"), strings.HasSuffix(msg, "no such host"):
		return "nxdomain"
	case strings.HasSuffix(msg, "servfail"), strings.HasSuffix(msg, "server misbehaving"):
		return "servfail"
	case strings.HasSuffix(msg, "timeout"), strings.HasSuffix(msg, "timed out"):
		return "timeout"
	case strings.HasSuffix(msg, "refused"):
		return "refused"
	default:
		return "other"
	}
}

// probe queries one resolver (host:port or bare IP) for domain's A records.
func probe(ctx context.Context, resolver, domain string) probeResult {
	res := probeResult{resolver: resolver}
	start := time.Now()
	var rcodes atomic.Uint32
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 5 * time.Second}
		addr := resolver
		if !strings.Contains(resolver, ":") {
			addr = net.JoinHostPort(resolver, "53")
		}
		conn, err := d.DialContext(ctx, "udp", addr)
		if udp, ok := conn.(*net.UDPConn); ok {
			return probeConn{udp, &rcodes}, nil
		}
		return conn, err
	}
	r := &net.Resolver{PreferGo: true, Dial: dial}
	ips, err := r.LookupHost(ctx, domain)
	res.rtt = time.Since(start)
	if err != nil {
		res.err = err
		res.reason = classifyProbeError(err, rcodes.Load())
		return res
	}
	// stdlib LookupHost hides TTLs; re-ask with our own packet to read them.
	res.ip = net.ParseIP(ips[0])
	ttl, err := rawTTL(resolver, domain)
	if err != nil {
		res.err = fmt.Errorf("ttl lookup: %w", err)
		res.reason = classifyProbeError(err, 0)
		return res
	}
	res.ttl = ttl
	return res
}

// rawTTL sends a handcrafted A query and returns the first A record's TTL.
func rawTTL(resolver, domain string) (uint32, error) {
	q, err := dnsQuery(domain, 0x2a1b)
	if err != nil {
		return 0, err
	}
	addr := resolver
	if !strings.Contains(resolver, ":") {
		addr = net.JoinHostPort(resolver, "53")
	}
	conn, err := net.DialTimeout("udp", addr, 5*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = conn.Write(q); err != nil {
		return 0, err
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, err
	}
	answers, err := dnsParse(buf[:n])
	if err != nil {
		return 0, err
	}
	if len(answers) == 0 {
		return 0, fmt.Errorf("no A records in response")
	}
	return answers[0].ttl, nil
}

// metricsStore holds the latest gauge values, rendered in Prometheus text format.
type metricsStore struct {
	mu        sync.RWMutex
	lines     []string
	divergent map[string]bool
	budget    float64
	domain    string
}

func newMetricsStore(domain string, budgetTTL time.Duration) *metricsStore {
	return &metricsStore{divergent: map[string]bool{}, budget: budgetTTL.Seconds(), domain: domain}
}

func (m *metricsStore) update(results []probeResult, expected string, detectionInterval time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := time.Now().UnixMilli()
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP failover_probe_rtt_seconds DNS query round-trip per resolver.\n# TYPE failover_probe_rtt_seconds gauge\n")
	for _, r := range results {
		if r.err == nil {
			fmt.Fprintf(&b, "failover_probe_rtt_seconds{resolver=%q,domain=%q} %.6f %d\n", r.resolver, m.domain, r.rtt.Seconds(), ts)
		}
	}
	fmt.Fprintf(&b, "# HELP failover_probe_ttl_seconds Remaining TTL served per resolver.\n# TYPE failover_probe_ttl_seconds gauge\n")
	for _, r := range results {
		if r.err == nil {
			fmt.Fprintf(&b, "failover_probe_ttl_seconds{resolver=%q,domain=%q} %d %d\n", r.resolver, m.domain, r.ttl, ts)
		}
	}
	fmt.Fprintf(&b, "# HELP failover_probe_answer_ip Currently served A record.\n# TYPE failover_probe_answer_ip gauge\n")
	for _, r := range results {
		if r.err == nil && r.ip != nil {
			fmt.Fprintf(&b, "failover_probe_answer_ip{resolver=%q,domain=%q,ip=%q} 1 %d\n", r.resolver, m.domain, r.ip.String(), ts)
		}
	}
	fmt.Fprintf(&b, "# HELP failover_probe_up 1 if the resolver answered.\n# TYPE failover_probe_up gauge\n")
	for _, r := range results {
		v := 0
		if r.err == nil {
			v = 1
		}
		fmt.Fprintf(&b, "failover_probe_up{resolver=%q} %d %d\n", r.resolver, v, ts)
	}
	fmt.Fprintf(&b, "# HELP failover_probe_status Reason for the latest probe failure, omitted on success.\n# TYPE failover_probe_status gauge\n")
	for _, r := range results {
		if r.err != nil {
			fmt.Fprintf(&b, "failover_probe_status{resolver=%q,reason=%q} 1 %d\n", r.resolver, r.reason, ts)
		}
	}
	div := 0
	for _, r := range results {
		isDiv := expected != "" && r.err == nil && r.ip != nil && r.ip.String() != expected
		if isDiv {
			div++
		}
	}
	fmt.Fprintf(&b, "# HELP failover_probe_divergent Answers deviating from expected IP.\n# TYPE failover_probe_divergent gauge\n")
	fmt.Fprintf(&b, "failover_probe_divergent{domain=%q} %d %d\n", m.domain, div, ts)
	fmt.Fprintf(&b, "# HELP failover_probe_recovery_budget_seconds User-visible recovery budget: detection interval + worst remaining TTL.\n# TYPE failover_probe_recovery_budget_seconds gauge\n")
	fmt.Fprintf(&b, "failover_probe_recovery_budget_seconds{domain=%q} %.1f %d\n", m.domain, detectionInterval.Seconds()+m.budget, ts)
	m.lines = strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
}

func (m *metricsStore) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, l := range m.lines {
		fmt.Fprintln(w, l)
	}
}

func main() {
	domain := flag.String("domain", "", "domain to probe (required)")
	expected := flag.String("expected", "", "expected A record; deviations count as failover/divergence")
	resolvers := flag.String("resolvers", "system,8.8.8.8,1.1.1.1", "comma-separated resolver IPs (or 'system')")
	interval := flag.Duration("interval", 30*time.Second, "probe interval")
	budgetTTL := flag.Duration("max-ttl", 300*time.Second, "TTL configured at the DNS provider; the budget baseline")
	listen := flag.String("listen", ":9155", "Prometheus metrics listen address")
	once := flag.Bool("once", false, "probe once, print a report, and exit")
	flag.Parse()

	if *domain == "" {
		flag.Usage()
		os.Exit(2)
	}

	store := newMetricsStore(*domain, *budgetTTL)
	if !*once {
		go func() {
			http.Handle("/metrics", store)
			log.Printf("metrics on http://0.0.0.0%s/metrics", *listen)
			if err := http.ListenAndServe(*listen, nil); err != nil {
				log.Fatalf("listen: %v", err)
			}
		}()
	}

	run := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		names := strings.Split(*resolvers, ",")
		results := make([]probeResult, 0, len(names))
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, name := range names {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			wg.Add(1)
			go func(name string) {
				defer wg.Done()
				r := probe(ctx, name, *domain)
				mu.Lock()
				results = append(results, r)
				mu.Unlock()
			}(name)
		}
		wg.Wait()
		sort.Slice(results, func(i, j int) bool { return results[i].resolver < results[j].resolver })

		worst := time.Duration(0)
		var worstBy string
		for _, r := range results {
			if r.err != nil {
				log.Printf("%-15s ERROR %v", r.resolver, r.err)
				continue
			}
			flag := ""
			if *expected != "" && r.ip != nil && r.ip.String() != *expected {
				flag = " DIVERGENT (expected " + *expected + ")"
			}
			log.Printf("%-15s ip=%-16s ttl=%-5ds rtt=%-8s%s", r.resolver, r.ip, r.ttl, r.rtt.Round(time.Millisecond), flag)
			if time.Duration(r.ttl)*time.Second > worst {
				worst = time.Duration(r.ttl) * time.Second
				worstBy = r.resolver
			}
		}
		if worst > 0 {
			log.Printf("recovery budget: probe=%s + worst remaining TTL (%s via %s) ≈ %s user-visible recovery",
				*interval, worst, worstBy, (*interval+worst).Round(time.Second))
		}
		store.update(results, *expected, *interval)
	}

	run()
	if *once {
		return
	}
	t := time.NewTicker(*interval)
	defer t.Stop()
	for range t.C {
		run()
	}
}
