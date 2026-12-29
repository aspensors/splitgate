package inspect

import (
	"encoding/binary"
	"math/rand"
	"net"
	"net/netip"
	"testing"
	"time"
)

func buildTestClientHello(sni string, withECH bool) []byte {
	var exts []byte
	if sni != "" {
		nameBytes := []byte(sni)
		sniEntry := make([]byte, 3+len(nameBytes))
		sniEntry[0] = 0x00 // host_name
		binary.BigEndian.PutUint16(sniEntry[1:3], uint16(len(nameBytes)))
		copy(sniEntry[3:], nameBytes)

		sniList := make([]byte, 2+len(sniEntry))
		binary.BigEndian.PutUint16(sniList[0:2], uint16(len(sniEntry)))
		copy(sniList[2:], sniEntry)

		ext := make([]byte, 4+len(sniList))
		binary.BigEndian.PutUint16(ext[0:2], tlsExtServerName)
		binary.BigEndian.PutUint16(ext[2:4], uint16(len(sniList)))
		copy(ext[4:], sniList)
		exts = append(exts, ext...)
	}
	if withECH {
		echPayload := []byte{0x00, 0x00, 0x01, 0x02}
		ext := make([]byte, 4+len(echPayload))
		binary.BigEndian.PutUint16(ext[0:2], tlsExtECH)
		binary.BigEndian.PutUint16(ext[2:4], uint16(len(echPayload)))
		copy(ext[4:], echPayload)
		exts = append(exts, ext...)
	}

	var body []byte
	body = append(body, 0x03, 0x03)              // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...)     // random
	body = append(body, 0x00)                    // session_id len
	body = append(body, 0x00, 0x02, 0x13, 0x01)  // cipher suite TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)              // compression null
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(len(exts)))
	body = append(body, extLen[:]...)
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = tlsHandshakeClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = tlsContentTypeHandshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestDNSCacheTTLClampingEvictionAndPeerIsolation(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	cache := NewDNSCache(DNSCacheOptions{
		MaxEntries: 2,
		MinTTL:     30 * time.Second,
		MaxTTL:     300 * time.Second,
		Now:        func() time.Time { return now },
	})

	peerA := netip.MustParseAddr("10.66.0.2")
	peerB := netip.MustParseAddr("10.66.0.3")
	ip1 := netip.MustParseAddr("93.184.216.34")
	ip2 := netip.MustParseAddr("1.1.1.1")
	ip3 := netip.MustParseAddr("8.8.8.8")

	// TTL below min is clamped up to 30s.
	cache.Put(peerA, ip1, "Example.COM.", 1*time.Second)
	if dom, ok := cache.Lookup(peerA, ip1); !ok || dom != "example.com" {
		t.Fatalf("expected example.com, got %q ok=%v", dom, ok)
	}
	// Peer isolation: peerB must NOT see peerA's entry.
	if _, ok := cache.Lookup(peerB, ip1); ok {
		t.Fatal("peerB should not see peerA DNS cache entry")
	}

	// TTL above max is clamped down to 300s.
	cache.Put(peerA, ip2, "one.example", 24*time.Hour)
	// Touch ip1 so ip2 becomes LRU.
	_, _ = cache.Lookup(peerA, ip1)
	// Insert ip3 -> evicts ip2 (LRU).
	cache.Put(peerA, ip3, "dns.example", 60*time.Second)
	if cache.Len() != 2 {
		t.Fatalf("expected len=2 after LRU eviction, got %d", cache.Len())
	}
	if _, ok := cache.Lookup(peerA, ip2); ok {
		t.Fatal("expected LRU entry ip2 to be evicted")
	}

	// Advance 20s: clamped 30s entry for ip1 is still valid.
	now = now.Add(20 * time.Second)
	if dom, ok := cache.Lookup(peerA, ip1); !ok || dom != "example.com" {
		t.Fatalf("expected clamped entry alive at 20s, got %q ok=%v", dom, ok)
	}
	// Advance to 31s: ip1 expires.
	now = now.Add(11 * time.Second)
	if _, ok := cache.Lookup(peerA, ip1); ok {
		t.Fatal("expected ip1 to expire after clamped 30s TTL")
	}
	// Test max TTL clamping separately.
	cache.Put(peerB, ip2, "long.example", 10*time.Hour)
	now = now.Add(299 * time.Second)
	if _, ok := cache.Lookup(peerB, ip2); !ok {
		t.Fatal("expected max-clamped entry alive at 299s")
	}
	now = now.Add(2 * time.Second)
	if _, ok := cache.Lookup(peerB, ip2); ok {
		t.Fatal("expected max-clamped entry expired at 301s")
	}
}

func TestParseClientHelloSNIAndECHAndRobustness(t *testing.T) {
	valid := buildTestClientHello("API.Example.COM.", false)
	if sni, ok := ParseClientHelloSNI(valid); !ok || sni != "api.example.com" {
		t.Fatalf("valid ClientHello: got %q ok=%v", sni, ok)
	}

	// ECH present: must NOT return outer cover SNI.
	ech := buildTestClientHello("cover.example.com", true)
	if sni, ok := ParseClientHelloSNI(ech); ok || sni != "" {
		t.Fatalf("expected ECH ClientHello to be rejected, got %q ok=%v", sni, ok)
	}

	// Missing SNI.
	noSNI := buildTestClientHello("", false)
	if _, ok := ParseClientHelloSNI(noSNI); ok {
		t.Fatal("expected missing SNI to return false")
	}

	// IP literal in SNI is invalid per RFC 6066.
	ipSNI := buildTestClientHello("93.184.216.34", false)
	if _, ok := ParseClientHelloSNI(ipSNI); ok {
		t.Fatal("expected IP literal SNI to return false")
	}

	// Non-TLS payload.
	if _, ok := ParseClientHelloSNI([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); ok {
		t.Fatal("expected HTTP payload to return false")
	}

	// Every truncated prefix must return false without panicking.
	for i := 0; i < len(valid); i++ {
		if _, ok := ParseClientHelloSNI(valid[:i]); ok {
			t.Fatalf("truncated prefix of len %d unexpectedly succeeded", i)
		}
	}

	// Fuzz-like mutated and random buffers must never panic.
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 2000; i++ {
		n := rng.Intn(512)
		buf := make([]byte, n)
		rng.Read(buf)
		if i%4 == 0 && len(buf) >= 5 {
			buf[0] = 0x16
			buf[1] = 0x03
			buf[2] = 0x01
		}
		_, _ = ParseClientHelloSNI(buf)
	}
}

func TestPeekClientHelloSNIReplaysAllBytes(t *testing.T) {
	hello := buildTestClientHello("stream.example.org", false)
	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	go func() {
		_, _ = c1.Write(hello)
	}()
	peeked, sni, ok := PeekClientHelloSNI(c2, time.Second)
	if !ok || sni != "stream.example.org" {
		t.Fatalf("PeekClientHelloSNI: got %q ok=%v", sni, ok)
	}
	if string(peeked) != string(hello) {
		t.Fatalf("peeked bytes mismatch: got %d want %d", len(peeked), len(hello))
	}
}
