package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
)

// buildQuery must produce a well-formed A query: header + labels + QTYPE/QCLASS.
func TestDNSQuery(t *testing.T) {
	q, err := dnsQuery("example.com", 0x1234)
	if err != nil {
		t.Fatalf("dnsQuery: %v", err)
	}
	if got := binary.BigEndian.Uint16(q[0:]); got != 0x1234 {
		t.Errorf("ID = %#x, want 0x1234", got)
	}
	if q[2]&0x01 != 0x01 {
		t.Errorf("RD flag not set: %#x", q[2])
	}
	if got := binary.BigEndian.Uint16(q[4:]); got != 1 {
		t.Errorf("QDCOUNT = %d, want 1", got)
	}
	// labels: 7 "example" 3 "com" 0, then A(1)/IN(1) = 1+7+1+3+1+4 = 17 bytes
	if len(q) != 12+17 {
		t.Errorf("query length = %d, want %d", len(q), 12+17)
	}
}

func TestDNSQueryRejectsInvalid(t *testing.T) {
	for _, bad := range []string{"", "example.com.", "a..b"} {
		if _, err := dnsQuery(bad, 1); err == nil {
			t.Errorf("dnsQuery(%q) accepted, want error", bad)
		}
	}
}

// Craft a synthetic DNS response: 1 question, 2 answers (A + AAAA) and a
// compressed name in the second answer, to exercise both TTL extraction
// and non-A record skipping.
func TestDNSParse(t *testing.T) {
	buf := make([]byte, 0, 256)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[4:], 1) // QDCOUNT
	binary.BigEndian.PutUint16(hdr[6:], 2) // ANCOUNT
	buf = append(buf, hdr...)

	// question: example.com A IN
	buf = append(buf, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)

	// answer 1: same name, A, ttl=42, rdlen=4, ip=203.0.113.10
	buf = append(buf, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0, 1, 0, 1, // TYPE=A CLASS=IN
		0, 0, 0, 42, // TTL
		0, 4, // RDLENGTH
		203, 0, 113, 10,
	)
	// answer 2: pointer to offset 12 (the question name), AAAA, ttl=7, rdlen=16
	buf = append(buf, 0xC0, 12,
		0, 28, 0, 1, // TYPE=AAAA CLASS=IN
		0, 0, 0, 7, // TTL
		0, 16, // RDLENGTH
		// 16 dummy bytes
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
	)

	answers, err := dnsParse(buf)
	if err != nil {
		t.Fatalf("dnsParse: %v", err)
	}
	if len(answers) != 1 {
		t.Fatalf("got %d A answers, want 1 (AAAA must be skipped)", len(answers))
	}
	if answers[0].ttl != 42 {
		t.Errorf("ttl = %d, want 42", answers[0].ttl)
	}
	if answers[0].ip.String() != "203.0.113.10" {
		t.Errorf("ip = %s, want 203.0.113.10", answers[0].ip)
	}
}

func TestDNSParseTruncated(t *testing.T) {
	if _, err := dnsParse([]byte{0, 0}); err == nil {
		t.Error("dnsParse accepted a 2-byte buffer, want error")
	}
	// header claims 1 answer but buffer ends mid-RR
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[6:], 1)
	if _, err := dnsParse(buf); err == nil {
		t.Error("dnsParse accepted truncated RR, want error")
	}
}

func TestDNSParseErrorCodes(t *testing.T) {
	for code, want := range map[byte]string{2: "servfail", 3: "nxdomain", 5: "refused", 4: "other"} {
		buf := make([]byte, dnsHeaderLen)
		buf[2], buf[3] = 0x81, 0x80|code // Response with recursion available.
		_, err := dnsParse(buf)
		if got := classifyProbeError(err, 0); got != want {
			t.Errorf("RCODE %d: got %q (%v), want %q", code, got, err, want)
		}
	}
}

func TestClassifyProbeError(t *testing.T) {
	for _, tc := range []struct {
		err    error
		rcodes uint32
		want   string
	}{
		{nil, 0, ""},
		{&net.DNSError{IsNotFound: true}, 1 << rcodeNXDomain, "nxdomain"},
		{&net.DNSError{IsNotFound: true}, 1 << 0, "other"}, // NOERROR with no records
		{errors.New("lookup example.com: no such host"), 0, "nxdomain"},
		{&net.DNSError{Err: "server misbehaving"}, 0, "servfail"},
		{&net.DNSError{Err: "server misbehaving"}, 1 << rcodeServFail, "servfail"},
		{&net.DNSError{Err: "server misbehaving"}, 1 << rcodeRefused, "refused"},
		{&net.DNSError{Err: "server misbehaving"}, 1 << 4, "other"}, // NOTIMP
		{&net.DNSError{IsTimeout: true}, 1 << rcodeRefused, "timeout"},
		{fmt.Errorf("ttl lookup: %w", context.DeadlineExceeded), 0, "timeout"},
		{errors.New("read udp: i/o timeout"), 0, "timeout"},
		{errors.New("connection refused"), 0, "refused"},
		{&net.DNSError{Name: "timeout.example", Err: "bad response"}, 0, "other"},
		{errors.New("no A records in response"), 0, "other"},
	} {
		if got := classifyProbeError(tc.err, tc.rcodes); got != tc.want {
			t.Errorf("classifyProbeError(%v, %#x) = %q, want %q", tc.err, tc.rcodes, got, tc.want)
		}
	}
}

func TestProbeStatus(t *testing.T) {
	store := newMetricsStore("example.com", 0)
	results := []probeResult{
		{resolver: "a", err: context.DeadlineExceeded, reason: "timeout"},
		{resolver: "b"},
	}
	store.update(results, "", 0)
	metrics := strings.Join(store.lines, "\n")
	for _, want := range []string{
		`failover_probe_up{resolver="a"} 0 `,
		`failover_probe_up{resolver="b"} 1 `,
		`failover_probe_status{resolver="a",reason="timeout"} 1 `,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("missing %q in metrics:\n%s", want, metrics)
		}
	}
	if strings.Count(metrics, "failover_probe_status{") != 1 {
		t.Errorf("expected one status sample:\n%s", metrics)
	}
	results[0] = probeResult{resolver: "a"}
	store.update(results, "", 0)
	if strings.Contains(strings.Join(store.lines, "\n"), "failover_probe_status{") {
		t.Error("status sample persisted after recovery")
	}
}
