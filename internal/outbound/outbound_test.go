package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aspensors/splitgate/internal/rules"
)

// startFakeDNS starts a loopback UDP DNS server returning the configured IPs
// for every A/AAAA query without touching any external network.
func startFakeDNS(t *testing.T, answers []netip.Addr) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake dns: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := buildDNSResponse(buf[:n], answers)
			if resp != nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()

	dnsAddr := pc.LocalAddr().String()
	return &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", dnsAddr)
		},
	}
}

func buildDNSResponse(query []byte, answers []netip.Addr) []byte {
	if len(query) < 12 {
		return nil
	}
	pos := 12
	for {
		if pos >= len(query) {
			return nil
		}
		ln := int(query[pos])
		pos++
		if ln == 0 {
			break
		}
		if pos+ln > len(query) {
			return nil
		}
		pos += ln
	}
	if pos+4 > len(query) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(query[pos : pos+2])
	qend := pos + 4

	var matched []netip.Addr
	for _, a := range answers {
		switch qtype {
		case 1: // A
			if a.Is4() {
				matched = append(matched, a)
			}
		case 28: // AAAA
			if a.Is6() && !a.Is4In6() {
				matched = append(matched, a)
			}
		}
	}

	resp := make([]byte, 0, qend+len(matched)*28)
	var hdr [12]byte
	copy(hdr[0:2], query[0:2])
	binary.BigEndian.PutUint16(hdr[2:4], 0x8180) // standard response, no error
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(matched)))
	resp = append(resp, hdr[:]...)
	resp = append(resp, query[12:qend]...)

	for _, ip := range matched {
		resp = append(resp, 0xC0, 0x0C) // pointer to QNAME at offset 12
		var rrType [2]byte
		binary.BigEndian.PutUint16(rrType[:], qtype)
		resp = append(resp, rrType[:]...)
		resp = append(resp, 0x00, 0x01)             // IN
		resp = append(resp, 0x00, 0x00, 0x00, 0x3C) // TTL 60s
		raw := ip.AsSlice()
		var rdlen [2]byte
		binary.BigEndian.PutUint16(rdlen[:], uint16(len(raw)))
		resp = append(resp, rdlen[:]...)
		resp = append(resp, raw...)
	}
	return resp
}

func TestDirectDialerRejectsMixedDNSRebindingWithoutDialing(t *testing.T) {
	guard, err := rules.NewSSRFGuard(nil)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		answers []string
	}{
		{
			name:    "public IPv4 then loopback IPv4",
			answers: []string{"93.184.216.34", "127.0.0.1"},
		},
		{
			name:    "private RFC1918 IPv4 then public IPv4",
			answers: []string{"10.0.0.5", "93.184.216.34"},
		},
		{
			name:    "public IPv4 then cloud metadata IPv4",
			answers: []string{"1.1.1.1", "169.254.169.254"},
		},
		{
			name:    "public IPv4 and link-local IPv6",
			answers: []string{"93.184.216.34", "fe80::1"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var addrs []netip.Addr
			for _, s := range tc.answers {
				addrs = append(addrs, netip.MustParseAddr(s))
			}
			var dialCalls atomic.Int32
			d := &DirectDialer{
				Guard:    guard,
				Timeout:  2 * time.Second,
				Resolver: startFakeDNS(t, addrs),
				dialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					dialCalls.Add(1)
					return nil, errors.New("unexpected dial attempt")
				},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			conn, err := d.DialContext(ctx, "rebind.example.test", 443)
			if conn != nil {
				_ = conn.Close()
			}
			if !errors.Is(err, rules.ErrSSRFBlocked) {
				t.Fatalf("expected ErrSSRFBlocked, got conn=%v err=%v", conn, err)
			}
			if got := dialCalls.Load(); got != 0 {
				t.Fatalf("expected 0 dial calls for mixed DNS answer, got %d", got)
			}
		})
	}
}

func TestDirectDialerPinsAllPublicResolvedIP(t *testing.T) {
	guard, err := rules.NewSSRFGuard(nil)
	if err != nil {
		t.Fatal(err)
	}
	var dialed string
	var dialCalls atomic.Int32
	d := &DirectDialer{
		Guard:    guard,
		Timeout:  2 * time.Second,
		Resolver: startFakeDNS(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}),
		dialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialCalls.Add(1)
			dialed = address
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := d.DialContext(ctx, "clean.example.test", 443)
	if err != nil {
		t.Fatalf("expected public dial to succeed, got: %v", err)
	}
	_ = conn.Close()
	if got := dialCalls.Load(); got != 1 || dialed != "93.184.216.34:443" {
		t.Fatalf("expected 1 pinned dial to 93.184.216.34:443, got calls=%d addr=%q", got, dialed)
	}
}
