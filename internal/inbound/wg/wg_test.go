package wg

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/aspensors/splitgate/internal/inspect"
	"github.com/aspensors/splitgate/internal/meter"
	"github.com/aspensors/splitgate/internal/outbound"
	"github.com/aspensors/splitgate/internal/peers"
	"github.com/aspensors/splitgate/internal/router"
	"github.com/aspensors/splitgate/internal/rules"
	"github.com/aspensors/splitgate/internal/store"
)

func buildDNSQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func startFakeUpstreamDNS(t *testing.T, ip4 [4]byte, ttl uint32) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			rb := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:                 hdr.ID,
				Response:           true,
				RecursionDesired:   hdr.RecursionDesired,
				RecursionAvailable: true,
			})
			_ = rb.StartQuestions()
			_ = rb.Question(q)
			_ = rb.StartAnswers()
			if q.Type == dnsmessage.TypeA {
				_ = rb.AResource(dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   ttl,
				}, dnsmessage.AResource{A: ip4})
			}
			out, err := rb.Finish()
			if err == nil {
				_, _ = pc.WriteTo(out, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestDNSHandlerBlockCacheRateAndSize(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	guard, err := rules.NewSSRFGuard(nil)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := rules.Parse([]byte("block ads.example.com\ndirect good.example.com\n"), rules.ActionDirect, guard)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	mtr, err := meter.New(ctx, st, meter.Options{
		FlushInterval: time.Hour,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	rtr, err := router.New(router.Options{
		Matcher: matcher,
		Meter:   mtr,
		Direct:  &outbound.DirectDialer{Guard: guard},
	})
	if err != nil {
		t.Fatal(err)
	}
	cache := inspect.NewDNSCache(inspect.DNSCacheOptions{})
	upstream := startFakeUpstreamDNS(t, [4]byte{93, 184, 216, 34}, 120)

	h := NewDNSHandler(upstream, rtr, cache)
	h.MaxQPS = 3
	h.Now = func() time.Time { return now }

	peerA := netip.MustParseAddr("10.66.0.2")
	peerB := netip.MustParseAddr("10.66.0.3")

	// 1. Oversized query dropped.
	if resp, ok := h.HandleQuery(ctx, "phone-1", peerA, make([]byte, maxDNSQueryBytes+1)); ok || resp != nil {
		t.Fatalf("expected oversized query drop, got ok=%v len=%d", ok, len(resp))
	}

	// 2. Blocked rule returns NXDOMAIN and increments blocked counter.
	qBlock := buildDNSQuery(t, 1, "ads.example.com.", dnsmessage.TypeA)
	respBlock, ok := h.HandleQuery(ctx, "phone-1", peerA, qBlock)
	if !ok {
		t.Fatal("expected NXDOMAIN response for blocked domain")
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(respBlock)
	if err != nil || hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN (RCodeNameError), got rcode=%v err=%v", hdr.RCode, err)
	}

	// 3. SSRF hostname returns NXDOMAIN.
	qSSRF := buildDNSQuery(t, 2, "metadata.google.internal.", dnsmessage.TypeA)
	respSSRF, ok := h.HandleQuery(ctx, "phone-1", peerA, qSSRF)
	if !ok {
		t.Fatal("expected NXDOMAIN for metadata hostname")
	}
	hdr, err = p.Start(respSSRF)
	if err != nil || hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN for SSRF hostname, got rcode=%v err=%v", hdr.RCode, err)
	}

	// 4. Allowed query forwards to upstream DNS and populates DNSCache isolated per peerIP.
	qGood := buildDNSQuery(t, 3, "good.example.com.", dnsmessage.TypeA)
	respGood, ok := h.HandleQuery(ctx, "phone-1", peerA, qGood)
	if !ok {
		t.Fatal("expected forwarded response for good.example.com")
	}
	hdr, err = p.Start(respGood)
	if err != nil || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("expected NOERROR, got rcode=%v err=%v", hdr.RCode, err)
	}
	if dom, ok := cache.Lookup(peerA, netip.MustParseAddr("93.184.216.34")); !ok || dom != "good.example.com" {
		t.Fatalf("expected DNS cache entry for peerA, got %q ok=%v", dom, ok)
	}
	if _, ok := cache.Lookup(peerB, netip.MustParseAddr("93.184.216.34")); ok {
		t.Fatal("peerB should not see peerA DNS cache entry")
	}

	// 5. Rate limit drops 4th query within same second for peerA.
	if resp, ok := h.HandleQuery(ctx, "phone-1", peerA, qGood); ok || resp != nil {
		t.Fatal("expected 4th query in same second to be rate-limited")
	}

	// Check blocked metrics flushed with peer="phone-1".
	if err := mtr.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	start, end := store.PeriodBounds(now, 1)
	sum, err := st.Summary(ctx, start, end, "2026-12-29", 10)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Blocked != 2 {
		t.Fatalf("expected 2 blocked DNS queries, got %d", sum.Blocked)
	}
}

func TestWGServerStartSyncAndImmediateRevoke(t *testing.T) {
	dir := t.TempDir()
	peerStore, err := peers.Open(filepath.Join(dir, "peers.json"), "10.66.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	p1, _, err := peerStore.Add("phone-1", true)
	if err != nil {
		t.Fatal(err)
	}
	privKey, _, _, err := peers.LoadOrCreateServerPrivateKey(filepath.Join(dir, "wg.key"))
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := rules.Parse(nil, rules.ActionDirect, nil)
	if err != nil {
		t.Fatal(err)
	}
	rtr, err := router.New(router.Options{
		Matcher: matcher,
		Direct:  &outbound.DirectDialer{},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := New(Options{
		ListenAddr:       "127.0.0.1:51891",
		ServerPrivateKey: privKey,
		UpstreamDNS:      "127.0.0.1:53",
		MTU:              DefaultMTU,
		Peers:            peerStore,
		Router:           rtr,
		PeerSyncInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		srv.Serve(ctx)
		close(done)
	}()

	// Verify peer public key is active in WireGuard IPC config.
	pubHex, err := peers.KeyToHex(p1.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var ipcBuf bytes.Buffer
	if err := srv.wgDev.IpcGetOperation(&ipcBuf); err != nil {
		t.Fatalf("IpcGetOperation: %v", err)
	}
	if !strings.Contains(ipcBuf.String(), "public_key="+pubHex) {
		t.Fatalf("expected peer %s in active WG IPC config, got:\n%s", pubHex, ipcBuf.String())
	}

	// Track a dummy connection for phone-1 and revoke the peer -> IPC peer removed AND conn closed immediately.
	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()
	srv.trackConn(p1.PublicKey, c1)

	if _, err := peerStore.Revoke("phone-1"); err != nil {
		t.Fatal(err)
	}
	if err := srv.SyncPeers(); err != nil {
		t.Fatalf("SyncPeers after revoke: %v", err)
	}

	ipcBuf.Reset()
	if err := srv.wgDev.IpcGetOperation(&ipcBuf); err != nil {
		t.Fatalf("IpcGetOperation after revoke: %v", err)
	}
	if strings.Contains(ipcBuf.String(), "public_key="+pubHex) {
		t.Fatalf("revoked peer %s still present in WG IPC config:\n%s", pubHex, ipcBuf.String())
	}

	// Confirm tracked connection was closed immediately on revoke.
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := c2.Read(b[:]); err != io.EOF {
		t.Fatalf("expected revoked peer conn closed (EOF), got err=%v", err)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("wg server did not shut down cleanly")
	}
}

type fakeTCPOnlyUpstream struct {
	tcpCalls atomic.Int32
}

func (f *fakeTCPOnlyUpstream) DialContext(_ context.Context, _ string, _ int) (net.Conn, error) {
	f.tcpCalls.Add(1)
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

type fakeUDPUpstream struct {
	fakeTCPOnlyUpstream
	udpCalls atomic.Int32
	lastDst  netip.Addr
	lastPort int
}

func (f *fakeUDPUpstream) DialUDPContext(_ context.Context, dstIP netip.Addr, port int) (net.Conn, error) {
	f.udpCalls.Add(1)
	f.lastDst = dstIP
	f.lastPort = port
	c1, c2 := net.Pipe()
	go func() {
		defer func() { _ = c2.Close() }()
		buf := make([]byte, 128)
		n, err := c2.Read(buf)
		if err == nil && n > 0 {
			_, _ = c2.Write(buf[:n])
		}
	}()
	return c1, nil
}

func buildWGTestClientHello(sni string, withECH bool) []byte {
	var exts []byte
	if sni != "" {
		nameBytes := []byte(sni)
		sniEntry := make([]byte, 3+len(nameBytes))
		sniEntry[0] = 0x00
		binary.BigEndian.PutUint16(sniEntry[1:3], uint16(len(nameBytes)))
		copy(sniEntry[3:], nameBytes)

		sniList := make([]byte, 2+len(sniEntry))
		binary.BigEndian.PutUint16(sniList[0:2], uint16(len(sniEntry)))
		copy(sniList[2:], sniEntry)

		ext := make([]byte, 4+len(sniList))
		binary.BigEndian.PutUint16(ext[0:2], 0x0000)
		binary.BigEndian.PutUint16(ext[2:4], uint16(len(sniList)))
		copy(ext[4:], sniList)
		exts = append(exts, ext...)
	}
	if withECH {
		echPayload := []byte{0x00, 0x00, 0x01, 0x02}
		ext := make([]byte, 4+len(echPayload))
		binary.BigEndian.PutUint16(ext[0:2], 0xFE0D)
		binary.BigEndian.PutUint16(ext[2:4], uint16(len(echPayload)))
		copy(ext[4:], echPayload)
		exts = append(exts, ext...)
	}

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(len(exts)))
	body = append(body, extLen[:]...)
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestDecideResolvedCIDROnCachedDomainTCPAndUDP(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Allowlist TEST-NET-2/3 so the test verifies the CIDR rule (reason="rule"), not SSRF guard.
	guard, err := rules.NewSSRFGuard([]string{"198.51.100.0/24", "203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := rules.Parse([]byte("block 198.51.100.0/24\nupstream 203.0.113.0/24\n"), rules.ActionDirect, guard)
	if err != nil {
		t.Fatal(err)
	}
	mtr, err := meter.New(ctx, st, meter.Options{FlushInterval: time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	up := &fakeUDPUpstream{}
	rtr, err := router.New(router.Options{
		Matcher:  matcher,
		Meter:    mtr,
		Direct:   &outbound.DirectDialer{Guard: guard},
		Upstream: up,
	})
	if err != nil {
		t.Fatal(err)
	}
	cache := inspect.NewDNSCache(inspect.DNSCacheOptions{Now: func() time.Time { return now }})
	peerIP := netip.MustParseAddr("10.66.0.2")
	blockedIP := netip.MustParseAddr("198.51.100.10")
	upstreamIP := netip.MustParseAddr("203.0.113.20")
	cache.Put(peerIP, blockedIP, "cdn.example.com", time.Minute)
	cache.Put(peerIP, upstreamIP, "cdn-up.example.com", time.Minute)

	// TCP DialResolved must block cdn.example.com because its dstIP matches block 198.51.100.0/24.
	_, route, err := rtr.DialResolved(ctx, "phone-1", "cdn.example.com", blockedIP, 443)
	var be *router.BlockedError
	if route != rules.ActionBlock || !errors.As(err, &be) || be.Reason != "rule" {
		t.Fatalf("expected TCP CIDR rule block, got route=%s err=%v", route, err)
	}

	// UDP relayUDP must also block cdn.example.com via DecideResolved.
	dir := t.TempDir()
	peerStore, err := peers.Open(filepath.Join(dir, "peers.json"), "10.66.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	p1, _, err := peerStore.Add("phone-1", false)
	if err != nil {
		t.Fatal(err)
	}
	privKey, _, _, err := peers.LoadOrCreateServerPrivateKey(filepath.Join(dir, "wg.key"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		ListenAddr:       "127.0.0.1:51892",
		ServerPrivateKey: privKey,
		Peers:            peerStore,
		Router:           rtr,
		DNSCache:         cache,
	})
	if err != nil {
		t.Fatal(err)
	}

	c1, c2 := net.Pipe()
	_ = c1.Close()
	srv.relayUDP(ctx, c2, p1, peerIP, blockedIP, 443)
	_ = c2.Close()

	// UDP relayUDP to upstream CIDR must invoke the fake UDPDialer (and record under route="upstream").
	u1, u2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.relayUDP(ctx, u2, p1, peerIP, upstreamIP, 443)
	}()
	_ = u1.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := u1.Write([]byte("quic-ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 32)
	n, err := u1.Read(echo)
	if err != nil || string(echo[:n]) != "quic-ping" {
		t.Fatalf("expected UDP upstream echo, got %q err=%v", string(echo[:n]), err)
	}
	_ = u1.Close()
	<-done

	if up.udpCalls.Load() != 1 || up.lastDst != upstreamIP || up.lastPort != 443 {
		t.Fatalf("expected 1 UDP upstream dial to %s:443, got calls=%d dst=%s port=%d", upstreamIP, up.udpCalls.Load(), up.lastDst, up.lastPort)
	}

	if err := mtr.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	start, end := store.PeriodBounds(now, 1)
	sum, err := st.Summary(ctx, start, end, "2026-12-29", 10)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Blocked != 2 {
		t.Fatalf("expected 2 blocked (TCP+UDP CIDR rule), got %d", sum.Blocked)
	}
	if sum.Upstream.TXBytes != int64(len("quic-ping")) || sum.Upstream.RXBytes != int64(len("quic-ping")) {
		t.Fatalf("unexpected upstream UDP byte counts: %+v", sum.Upstream)
	}
}

func TestRelayTCPSNIOverridesPoisonedCacheAndECHFallsBack(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	guard, err := rules.NewSSRFGuard([]string{"203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	// Cache says "safe.example.com" (direct), real SNI says "blocked-sni.example.com" (block).
	matcher, err := rules.Parse([]byte("block blocked-sni.example.com\ndirect safe.example.com\n"), rules.ActionDirect, guard)
	if err != nil {
		t.Fatal(err)
	}
	mtr, err := meter.New(ctx, st, meter.Options{FlushInterval: time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	rtr, err := router.New(router.Options{
		Matcher: matcher,
		Meter:   mtr,
		Direct:  &outbound.DirectDialer{Guard: guard},
	})
	if err != nil {
		t.Fatal(err)
	}

	cache := inspect.NewDNSCache(inspect.DNSCacheOptions{Now: func() time.Time { return now }})
	peerIP := netip.MustParseAddr("10.66.0.2")
	dstIP := netip.MustParseAddr("203.0.113.55")
	cache.Put(peerIP, dstIP, "safe.example.com", time.Minute)

	dir := t.TempDir()
	peerStore, err := peers.Open(filepath.Join(dir, "peers.json"), "10.66.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	p1, _, err := peerStore.Add("phone-1", false)
	if err != nil {
		t.Fatal(err)
	}
	privKey, _, _, err := peers.LoadOrCreateServerPrivateKey(filepath.Join(dir, "wg.key"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		ListenAddr:       "127.0.0.1:51893",
		ServerPrivateKey: privKey,
		Peers:            peerStore,
		Router:           rtr,
		DNSCache:         cache,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: Poisoned cache claims safe.example.com, real non-ECH ClientHello carries blocked-sni.example.com -> MUST BLOCK.
	c1, c2 := net.Pipe()
	go func() {
		_, _ = c1.Write(buildWGTestClientHello("blocked-sni.example.com", false))
	}()
	srv.relayTCP(ctx, c2, p1, peerIP, dstIP, 443)
	_ = c1.Close()

	if err := mtr.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	start, end := store.PeriodBounds(now, 1)
	sum, err := st.Summary(ctx, start, end, "2026-12-29", 10)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Blocked != 1 {
		t.Fatalf("expected SNI override to block request (blocked=1), got %+v", sum)
	}

	// Case 2: ECH ClientHello carrying blocked-sni.example.com as outer cover name must NOT override cache;
	// fallback to DNSCache ("safe.example.com") should win (decides direct, NOT blocked).
	echHello := buildWGTestClientHello("blocked-sni.example.com", true)
	if parsed, valid := inspect.ParseClientHelloSNI(echHello); valid || parsed != "" {
		t.Fatalf("expected ECH ClientHello to return empty/false, got %q valid=%v", parsed, valid)
	}
	dec := rtr.DecideResolved("safe.example.com", dstIP)
	if dec.Action != rules.ActionDirect {
		t.Fatalf("expected cache fallback to decide direct, got %+v", dec)
	}
}

func TestRelayUDPFailClosedForTCPOnlyUpstream(t *testing.T) {
	ctx := context.Background()
	guard, err := rules.NewSSRFGuard([]string{"203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := rules.Parse([]byte("upstream 203.0.113.0/24\n"), rules.ActionDirect, guard)
	if err != nil {
		t.Fatal(err)
	}
	up := &fakeTCPOnlyUpstream{}
	rtr, err := router.New(router.Options{
		Matcher:  matcher,
		Direct:   &outbound.DirectDialer{Guard: guard},
		Upstream: up,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	peerStore, err := peers.Open(filepath.Join(dir, "peers.json"), "10.66.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	p1, _, err := peerStore.Add("phone-1", false)
	if err != nil {
		t.Fatal(err)
	}
	privKey, _, _, err := peers.LoadOrCreateServerPrivateKey(filepath.Join(dir, "wg.key"))
	if err != nil {
		t.Fatal(err)
	}
	var logged strings.Builder
	srv, err := New(Options{
		ListenAddr:       "127.0.0.1:51894",
		ServerPrivateKey: privKey,
		Peers:            peerStore,
		Router:           rtr,
		LogError:         func(msg string) { logged.WriteString(msg) },
	})
	if err != nil {
		t.Fatal(err)
	}

	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	srv.relayUDP(ctx, c2, p1, netip.MustParseAddr("10.66.0.2"), netip.MustParseAddr("203.0.113.30"), 443)
	_ = c2.Close()

	if up.tcpCalls.Load() != 0 {
		t.Fatalf("TCP-only upstream dialer must not be called for UDP, got %d calls", up.tcpCalls.Load())
	}
	if !strings.Contains(logged.String(), "UDP-capable upstream") {
		t.Fatalf("expected fail-closed upstream UDP log message, got %q", logged.String())
	}
}

func TestDNSHandlerForwardSemaphoreReturnsSERVFAIL(t *testing.T) {
	ctx := context.Background()
	h := NewDNSHandler("127.0.0.1:1", nil, nil)
	h.MaxConcurrentForwards = 1
	// Pre-fill the single semaphore slot to simulate saturation without spawning goroutines.
	sem := h.forwardSem()
	sem <- struct{}{}
	defer func() { <-sem }()

	q := buildDNSQuery(t, 42, "busy.example.com.", dnsmessage.TypeA)
	resp, ok := h.HandleQuery(ctx, "phone-1", netip.MustParseAddr("10.66.0.2"), q)
	if !ok {
		t.Fatal("expected SERVFAIL response when forward semaphore is full")
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil || hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL (RCodeServerFailure), got rcode=%v err=%v", hdr.RCode, err)
	}
}

type testTargetDialer struct {
	wantHost   string
	targetAddr string
	calls      atomic.Int32
}

func (d *testTargetDialer) DialContext(ctx context.Context, host string, _ int) (net.Conn, error) {
	if host != d.wantHost {
		return nil, fmt.Errorf("unexpected dialed host %q (want %q)", host, d.wantHost)
	}
	d.calls.Add(1)
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", d.targetAddr)
}

func TestFullEncryptedWGTunnelEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// Pick a free UDP port for the server WireGuard listener.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wgPort := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()

	// Local HTTP target reached via a synthetic non-loopback IP (203.0.113.10)
	// because gVisor drops loopback destination addresses as Martian packets.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "wg-e2e-ok")
	}))
	defer ts.Close()
	tsURL, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, httpPortStr, err := net.SplitHostPort(tsURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	httpPort, err := strconv.Atoi(httpPortStr)
	if err != nil {
		t.Fatal(err)
	}
	syntheticIP := netip.MustParseAddr("203.0.113.10")

	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "e2e.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	guard, err := rules.NewSSRFGuard([]string{"203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := rules.Parse([]byte("block ads.example.com\n"), rules.ActionDirect, guard)
	if err != nil {
		t.Fatal(err)
	}
	mtr, err := meter.New(ctx, st, meter.Options{
		FlushInterval: time.Hour,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	directDialer := &testTargetDialer{wantHost: syntheticIP.String(), targetAddr: tsURL.Host}
	rtr, err := router.New(router.Options{
		Matcher: matcher,
		Meter:   mtr,
		Direct:  directDialer,
	})
	if err != nil {
		t.Fatal(err)
	}

	peerStore, err := peers.Open(filepath.Join(dir, "peers.json"), "10.66.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	p1, clientPriv, err := peerStore.Add("phone-1", true)
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, serverPub, _, err := peers.LoadOrCreateServerPrivateKey(filepath.Join(dir, "wg.key"))
	if err != nil {
		t.Fatal(err)
	}

	fakeDNS := startFakeUpstreamDNS(t, syntheticIP.As4(), 60)
	srv, err := New(Options{
		ListenAddr:       fmt.Sprintf("127.0.0.1:%d", wgPort),
		ServerPrivateKey: serverPriv,
		UpstreamDNS:      fakeDNS,
		MTU:              DefaultMTU,
		Peers:            peerStore,
		Router:           rtr,
		DNSCache:         inspect.NewDNSCache(inspect.DNSCacheOptions{Now: func() time.Time { return now }}),
		PeerSyncInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("wg New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("wg Start: %v", err)
	}

	srvCtx, srvCancel := context.WithCancel(ctx)
	srvDone := make(chan struct{})
	go func() {
		srv.Serve(srvCtx)
		close(srvDone)
	}()
	defer func() {
		srvCancel()
		<-srvDone
	}()

	// Real encrypted WireGuard client (with PSK) connecting to wg.Server.
	clientGuard, err := rules.NewSSRFGuard([]string{"10.66.0.1/32", "203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	wgClient, err := outbound.NewWireGuardDialer(ctx, peers.ClientConfig{
		PrivateKey:          clientPriv,
		Address:             p1.IP,
		DNS:                 "10.66.0.1",
		MTU:                 DefaultMTU,
		ServerPublicKey:     serverPub,
		PresharedKey:        p1.PresharedKey,
		Endpoint:            fmt.Sprintf("127.0.0.1:%d", wgPort),
		AllowedIPs:          "0.0.0.0/0",
		PersistentKeepalive: 25,
	}, clientGuard, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewWireGuardDialer: %v", err)
	}
	defer func() { _ = wgClient.Close() }()

	dnsTarget := netip.MustParseAddr("10.66.0.1")

	// 1. Blocked domain DNS query -> NXDOMAIN.
	dnsBlockConn, err := wgClient.DialUDPContext(ctx, dnsTarget, 53)
	if err != nil {
		t.Fatalf("dial tunnel DNS for block test: %v", err)
	}
	_ = dnsBlockConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := dnsBlockConn.Write(buildDNSQuery(t, 101, "ads.example.com.", dnsmessage.TypeA)); err != nil {
		_ = dnsBlockConn.Close()
		t.Fatalf("write blocked DNS query: %v", err)
	}
	buf := make([]byte, 1500)
	n, err := dnsBlockConn.Read(buf)
	_ = dnsBlockConn.Close()
	if err != nil {
		t.Fatalf("read blocked DNS reply: %v", err)
	}
	var pBlock dnsmessage.Parser
	hdrBlock, err := pBlock.Start(buf[:n])
	if err != nil || hdrBlock.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN over encrypted WG tunnel, got rcode=%v err=%v", hdrBlock.RCode, err)
	}

	// 2. Allowed domain DNS query -> NOERROR returning syntheticIP (203.0.113.10).
	dnsOKConn, err := wgClient.DialUDPContext(ctx, dnsTarget, 53)
	if err != nil {
		t.Fatalf("dial tunnel DNS for allow test: %v", err)
	}
	_ = dnsOKConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := dnsOKConn.Write(buildDNSQuery(t, 102, "example.com.", dnsmessage.TypeA)); err != nil {
		_ = dnsOKConn.Close()
		t.Fatalf("write allowed DNS query: %v", err)
	}
	n, err = dnsOKConn.Read(buf)
	_ = dnsOKConn.Close()
	if err != nil {
		t.Fatalf("read allowed DNS reply: %v", err)
	}
	var pOK dnsmessage.Parser
	hdrOK, err := pOK.Start(buf[:n])
	if err != nil || hdrOK.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("expected NOERROR over encrypted WG tunnel, got rcode=%v err=%v", hdrOK.RCode, err)
	}
	if err := pOK.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	ah, err := pOK.AnswerHeader()
	if err != nil || ah.Type != dnsmessage.TypeA {
		t.Fatalf("expected A record answer, got hdr=%+v err=%v", ah, err)
	}
	ar, err := pOK.AResource()
	if err != nil || ar.A != syntheticIP.As4() {
		t.Fatalf("expected A=%s, got %v err=%v", syntheticIP, ar.A, err)
	}

	// 3. TCP HTTP GET to resolved IP through the encrypted WireGuard tunnel.
	tcpConn, err := wgClient.DialContext(ctx, syntheticIP.String(), httpPort)
	if err != nil {
		t.Fatalf("tunnel TCP dial %s:%d: %v", syntheticIP, httpPort, err)
	}
	_ = tcpConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(tcpConn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
		_ = tcpConn.Close()
		t.Fatalf("write HTTP GET: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tcpConn), nil)
	if err != nil {
		_ = tcpConn.Close()
		t.Fatalf("read HTTP response: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = tcpConn.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "wg-e2e-ok" {
		t.Fatalf("unexpected tunnel HTTP response: status=%d body=%q err=%v", resp.StatusCode, string(body), err)
	}
	if directDialer.calls.Load() != 1 {
		t.Fatalf("expected direct dialer called once with pinned IP %s, got %d", syntheticIP, directDialer.calls.Load())
	}

	// 4. Close client & server, flush meter, verify SQLite per-peer stats for "phone-1".
	_ = wgClient.Close()
	srvCancel()
	<-srvDone
	if err := mtr.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	start, end := store.PeriodBounds(now, 1)
	sum, err := st.Summary(ctx, start, end, "2026-12-30", 10)
	if err != nil {
		t.Fatal(err)
	}
	var phoneStat *store.PeerStat
	for i := range sum.Peers {
		if sum.Peers[i].Peer == "phone-1" {
			phoneStat = &sum.Peers[i]
			break
		}
	}
	if phoneStat == nil {
		t.Fatalf("missing phone-1 entry in SQLite summary peers: %+v", sum.Peers)
	}
	if phoneStat.Blocked < 1 {
		t.Fatalf("expected phone-1 blocked >= 1, got %+v", phoneStat)
	}
	if phoneStat.Direct.Requests < 1 || phoneStat.Direct.RXBytes <= 0 || phoneStat.Direct.TXBytes <= 0 {
		t.Fatalf("expected phone-1 direct rx/tx > 0 and requests >= 1, got %+v", phoneStat)
	}
}
