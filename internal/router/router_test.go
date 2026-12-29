package router

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aspensors/splitgate/internal/meter"
	"github.com/aspensors/splitgate/internal/rules"
)

type stubDialer struct {
	calls atomic.Int32
}

func (s *stubDialer) DialContext(_ context.Context, _ string, _ int) (net.Conn, error) {
	s.calls.Add(1)
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func TestHardCapBlocksUpstreamWhileDirectContinues(t *testing.T) {
	ctx := context.Background()
	matcher, err := rules.Parse([]byte("upstream up.example.com\ndirect direct.example.com\n"), rules.ActionDirect, nil)
	if err != nil {
		t.Fatal(err)
	}
	mtr, err := meter.New(ctx, nil, meter.Options{
		LimitBytes:    100,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	direct := &stubDialer{}
	upstream := &stubDialer{}

	rtr, err := New(Options{
		Matcher:  matcher,
		Meter:    mtr,
		Direct:   direct,
		Upstream: upstream,
		HardCap:  true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Below quota: upstream works.
	conn, route, err := rtr.Dial(ctx, "local", "up.example.com", 443)
	if err != nil || route != rules.ActionUpstream {
		t.Fatalf("expected upstream dial before hard cap, got route=%s err=%v", route, err)
	}
	_ = conn.Close()
	if got := upstream.calls.Load(); got != 1 {
		t.Fatalf("expected 1 upstream call, got %d", got)
	}

	// Exhaust monthly upstream quota.
	rtr.RecordBytes("local", rules.ActionUpstream, "up.example.com", 60, 40)
	if !mtr.IsHardCapExceeded() {
		t.Fatal("expected meter hard cap to be exceeded")
	}

	// After hard cap: upstream is blocked without dialing upstream again.
	conn, route, err = rtr.Dial(ctx, "local", "up.example.com", 443)
	if conn != nil {
		_ = conn.Close()
	}
	var blocked *BlockedError
	if route != rules.ActionBlock || !errors.As(err, &blocked) || blocked.Reason != "hard_cap" || !errors.Is(err, ErrHardCapExceeded) {
		t.Fatalf("expected hard_cap BlockedError, got route=%s err=%v", route, err)
	}
	if got := upstream.calls.Load(); got != 1 {
		t.Fatalf("upstream dialer should not be called after hard cap, got %d calls", got)
	}

	// Direct explicit rule continues to work.
	conn, route, err = rtr.Dial(ctx, "local", "direct.example.com", 443)
	if err != nil || route != rules.ActionDirect {
		t.Fatalf("expected direct rule to keep working under hard cap, got route=%s err=%v", route, err)
	}
	_ = conn.Close()

	// Default-direct host continues to work.
	conn, route, err = rtr.Dial(ctx, "local", "other.example.com", 443)
	if err != nil || route != rules.ActionDirect {
		t.Fatalf("expected default direct route to keep working under hard cap, got route=%s err=%v", route, err)
	}
	_ = conn.Close()
	if got := direct.calls.Load(); got != 2 {
		t.Fatalf("expected 2 direct calls, got %d", got)
	}
}

func TestReloadErrorKeepsPreviousRules(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.txt")
	if err := os.WriteFile(rulesPath, []byte("upstream up.example.com\ndirect direct.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reloader, err := rules.NewReloader(rulesPath, rules.ActionDirect, nil)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var lastCount int
	var lastErr error
	var reloadEvents int

	rtr, err := New(Options{
		Reloader:  reloader,
		Direct:    &stubDialer{},
		Upstream:  &stubDialer{},
		CheckFreq: 5 * time.Millisecond,
		OnReload: func(count int, reloadErr error) {
			mu.Lock()
			reloadEvents++
			lastCount = count
			lastErr = reloadErr
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if got := rtr.Decide("up.example.com").Action; got != rules.ActionUpstream {
		t.Fatalf("initial decision = %s, want upstream", got)
	}

	// Write invalid rules with bumped mtime and size.
	t1 := time.Now().Add(2 * time.Second)
	if err := os.WriteFile(rulesPath, []byte("invalid-syntax-line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(rulesPath, t1, t1); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)

	if got := rtr.Decide("up.example.com").Action; got != rules.ActionUpstream {
		t.Fatalf("expected previous upstream rule to remain active after reload error, got %s", got)
	}
	if got := rtr.Decide("direct.example.com").Action; got != rules.ActionDirect {
		t.Fatalf("expected previous direct rule to remain active after reload error, got %s", got)
	}

	mu.Lock()
	eventsAfterBad, errAfterBad := reloadEvents, lastErr
	mu.Unlock()
	if eventsAfterBad != 1 || errAfterBad == nil {
		t.Fatalf("expected 1 failed reload callback, got events=%d err=%v", eventsAfterBad, errAfterBad)
	}

	// Replace with valid rules and confirm hot-reload resumes cleanly.
	t2 := t1.Add(2 * time.Second)
	if err := os.WriteFile(rulesPath, []byte("block up.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(rulesPath, t2, t2); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)

	if got := rtr.Decide("up.example.com").Action; got != rules.ActionBlock {
		t.Fatalf("expected updated block rule after valid reload, got %s", got)
	}
	mu.Lock()
	eventsAfterGood, countAfterGood, errAfterGood := reloadEvents, lastCount, lastErr
	mu.Unlock()
	if eventsAfterGood != 2 || errAfterGood != nil || countAfterGood != 1 {
		t.Fatalf("expected successful reload callback (events=2, count=1, err=nil), got events=%d count=%d err=%v", eventsAfterGood, countAfterGood, errAfterGood)
	}
}

type dnsAwareDialer struct {
	hasDNS   bool
	lastHost string
}

func (d *dnsAwareDialer) HasDNS() bool { return d.hasDNS }

func (d *dnsAwareDialer) DialContext(_ context.Context, host string, _ int) (net.Conn, error) {
	d.lastHost = host
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func TestDialResolvedUsesDstIPWhenUpstreamHasNoDNS(t *testing.T) {
	ctx := context.Background()
	guard, err := rules.NewSSRFGuard([]string{"203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := rules.Parse([]byte("upstream cdn.example.com\n"), rules.ActionDirect, guard)
	if err != nil {
		t.Fatal(err)
	}
	dstIP := netip.MustParseAddr("203.0.113.10")

	upNoDNS := &dnsAwareDialer{hasDNS: false}
	rtrNoDNS, err := New(Options{Matcher: matcher, Direct: &stubDialer{}, Upstream: upNoDNS})
	if err != nil {
		t.Fatal(err)
	}
	conn, route, err := rtrNoDNS.DialResolved(ctx, "phone-1", "cdn.example.com", dstIP, 443)
	if err != nil || route != rules.ActionUpstream {
		t.Fatalf("DialResolved (no DNS): route=%s err=%v", route, err)
	}
	_ = conn.Close()
	if upNoDNS.lastHost != "203.0.113.10" {
		t.Fatalf("expected dstIP passed when HasDNS()==false, got %q", upNoDNS.lastHost)
	}

	upWithDNS := &dnsAwareDialer{hasDNS: true}
	rtrWithDNS, err := New(Options{Matcher: matcher, Direct: &stubDialer{}, Upstream: upWithDNS})
	if err != nil {
		t.Fatal(err)
	}
	conn2, route2, err := rtrWithDNS.DialResolved(ctx, "phone-1", "cdn.example.com", dstIP, 443)
	if err != nil || route2 != rules.ActionUpstream {
		t.Fatalf("DialResolved (with DNS): route=%s err=%v", route2, err)
	}
	_ = conn2.Close()
	if upWithDNS.lastHost != "cdn.example.com" {
		t.Fatalf("expected hostname passed when HasDNS()==true, got %q", upWithDNS.lastHost)
	}
}
