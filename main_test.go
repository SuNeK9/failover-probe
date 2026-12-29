package main

import (
	"encoding/binary"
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
