package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aspensors/splitgate/internal/meter"
	"github.com/aspensors/splitgate/internal/outbound"
	"github.com/aspensors/splitgate/internal/rules"
)

var (
	ErrHardCapExceeded = errors.New("monthly upstream quota exceeded (hard cap enabled)")
	ErrNoUpstream      = errors.New("route requires upstream, but no upstream is configured")
)

// BlockedError wraps a policy, SSRF, or hard-cap refusal.
type BlockedError struct {
	Reason string
	Err    error
}

func (e *BlockedError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("blocked (%s): %v", e.Reason, e.Err)
	}
	return fmt.Sprintf("blocked (%s)", e.Reason)
}

func (e *BlockedError) Unwrap() error {
	return e.Err
}

// DefaultRelayFlushFreq controls how often active TCP/UDP relays flush rx/tx deltas to Meter.
const DefaultRelayFlushFreq = 5 * time.Second

// Options configures a Router.
type Options struct {
	Reloader       *rules.Reloader
	Matcher        *rules.Matcher
	Meter          *meter.Meter
	Direct         outbound.Dialer
	Upstream       outbound.Dialer
	HardCap        bool
	OnReload       func(count int, err error)
	CheckFreq      time.Duration
	RelayFlushFreq time.Duration
}

// Router evaluates traffic policy, enforces hard quota caps, dials outbounds, and counts relayed bytes.
type Router struct {
	reloader       *rules.Reloader
	matcher        *rules.Matcher
	meter          *meter.Meter
	direct         outbound.Dialer
	upstream       outbound.Dialer
	hardCap        bool
	onReload       func(count int, err error)
	checkFreq      time.Duration
	relayFlushFreq time.Duration

	lastReloadCheck atomic.Int64
}

func New(opts Options) (*Router, error) {
	if opts.Reloader == nil && opts.Matcher == nil {
		return nil, errors.New("router requires either Reloader or Matcher")
	}
	if opts.Direct == nil {
		return nil, errors.New("router requires Direct dialer")
	}
	freq := opts.CheckFreq
	if freq <= 0 {
		freq = 2 * time.Second
	}
	flushFreq := opts.RelayFlushFreq
	if flushFreq <= 0 {
		flushFreq = DefaultRelayFlushFreq
	}
	return &Router{
		reloader:       opts.Reloader,
		matcher:        opts.Matcher,
		meter:          opts.Meter,
		direct:         opts.Direct,
		upstream:       opts.Upstream,
		hardCap:        opts.HardCap,
		onReload:       opts.OnReload,
		checkFreq:      freq,
		relayFlushFreq: flushFreq,
	}, nil
}

// RelayFlushFreq returns the periodic rx/tx accounting flush interval for active relays.
func (r *Router) RelayFlushFreq() time.Duration {
	if r.relayFlushFreq <= 0 {
		return DefaultRelayFlushFreq
	}
	return r.relayFlushFreq
}

func (r *Router) currentMatcher() *rules.Matcher {
	if r.reloader == nil {
		return r.matcher
	}
	now := time.Now().UnixNano()
	last := r.lastReloadCheck.Load()
	if now-last >= int64(r.checkFreq) && r.lastReloadCheck.CompareAndSwap(last, now) {
		changed, err := r.reloader.ReloadIfChanged()
		if err != nil {
			if r.onReload != nil {
				r.onReload(0, err)
			}
		} else if changed && r.onReload != nil {
			r.onReload(r.reloader.Current().Count(), nil)
		}
	}
	return r.reloader.Current()
}

// Decide evaluates the route for host without opening a connection.
func (r *Router) Decide(host string) rules.Decision {
	return r.DecideResolved(host, netip.Addr{})
}

// DecideResolved evaluates the route for host and resolved dstIP (so CIDR rules match
// even when host is a cached domain or SNI), preserving hard_cap and no_upstream checks.
func (r *Router) DecideResolved(host string, dstIP netip.Addr) rules.Decision {
	d := r.currentMatcher().Decide(host, dstIP)
	if d.Action == rules.ActionUpstream {
		if r.hardCap && r.meter != nil && r.meter.IsHardCapExceeded() {
			return rules.Decision{
				Action: rules.ActionBlock,
				Reason: "hard_cap",
				Rule:   d.Rule,
				Err:    ErrHardCapExceeded,
			}
		}
		if r.upstream == nil {
			return rules.Decision{
				Action: rules.ActionBlock,
				Reason: "no_upstream",
				Rule:   d.Rule,
				Err:    ErrNoUpstream,
			}
		}
	}
	return d
}

// Dial evaluates policy and opens the chosen outbound connection.
func (r *Router) Dial(ctx context.Context, peer, host string, port int) (net.Conn, rules.Action, error) {
	norm := rules.NormalizeHost(host)
	d := r.Decide(norm)
	if d.Action == rules.ActionBlock {
		if r.meter != nil {
			r.meter.Add(peer, string(rules.ActionBlock), norm, 0, 0, 1)
		}
		return nil, rules.ActionBlock, &BlockedError{Reason: d.Reason, Err: d.Err}
	}

	var dialer outbound.Dialer
	if d.Action == rules.ActionUpstream {
		dialer = r.upstream
	} else {
		dialer = r.direct
	}
	conn, err := dialer.DialContext(ctx, norm, port)
	if err != nil {
		if errors.Is(err, rules.ErrSSRFBlocked) {
			if r.meter != nil {
				r.meter.Add(peer, string(rules.ActionBlock), norm, 0, 0, 1)
			}
			return nil, rules.ActionBlock, &BlockedError{Reason: "ssrf", Err: err}
		}
		return nil, d.Action, err
	}
	return conn, d.Action, nil
}

// DialResolved evaluates policy for domain and dstIP (including CIDR rules and SSRF checks),
// and dials dstIP directly on direct routes to prevent re-resolution.
func (r *Router) DialResolved(ctx context.Context, peer, domain string, dstIP netip.Addr, port int) (net.Conn, rules.Action, error) {
	label := rules.NormalizeHost(domain)
	if label == "" {
		if dstIP.IsValid() {
			label = dstIP.Unmap().String()
		} else {
			label = "unknown"
		}
	}
	d := r.DecideResolved(label, dstIP)
	if d.Action == rules.ActionBlock {
		if r.meter != nil {
			r.meter.Add(peer, string(rules.ActionBlock), label, 0, 0, 1)
		}
		return nil, rules.ActionBlock, &BlockedError{Reason: d.Reason, Err: d.Err}
	}
	if dstIP.IsValid() {
		if g := r.currentMatcher().Guard(); g != nil {
			if err := g.CheckIP(dstIP); err != nil {
				if r.meter != nil {
					r.meter.Add(peer, string(rules.ActionBlock), label, 0, 0, 1)
				}
				return nil, rules.ActionBlock, &BlockedError{Reason: "ssrf", Err: err}
			}
		}
	}

	var (
		conn net.Conn
		err  error
	)
	if d.Action == rules.ActionUpstream {
		target := label
		if hd, ok := r.upstream.(interface{ HasDNS() bool }); ok && !hd.HasDNS() && dstIP.IsValid() {
			target = dstIP.Unmap().String()
		} else if label == "unknown" && dstIP.IsValid() {
			target = dstIP.Unmap().String()
		}
		conn, err = r.upstream.DialContext(ctx, target, port)
	} else {
		target := label
		if dstIP.IsValid() {
			target = dstIP.Unmap().String()
		}
		conn, err = r.direct.DialContext(ctx, target, port)
	}
	if err != nil {
		if errors.Is(err, rules.ErrSSRFBlocked) {
			if r.meter != nil {
				r.meter.Add(peer, string(rules.ActionBlock), label, 0, 0, 1)
			}
			return nil, rules.ActionBlock, &BlockedError{Reason: "ssrf", Err: err}
		}
		return nil, d.Action, err
	}
	return conn, d.Action, nil
}

// CheckIP validates dstIP against the active SSRFGuard (if configured).
func (r *Router) CheckIP(dstIP netip.Addr) error {
	if g := r.currentMatcher().Guard(); g != nil {
		return g.CheckIP(dstIP)
	}
	return nil
}

// UpstreamUDPDialer returns the configured upstream UDPDialer when supported (e.g. WireGuard upstream).
func (r *Router) UpstreamUDPDialer() outbound.UDPDialer {
	if u, ok := r.upstream.(outbound.UDPDialer); ok {
		return u
	}
	return nil
}

// ReloadRules immediately reloads rules from disk when a Reloader is configured.
func (r *Router) ReloadRules() error {
	if r.reloader == nil {
		return nil
	}
	return r.reloader.ForceReload()
}

// RecordFlow records a completed non-Relay flow (such as a relayed UDP session) and increments request count by 1.
func (r *Router) RecordFlow(peer string, route rules.Action, domain string, rx, tx int64) {
	if r.meter != nil {
		r.meter.Add(peer, string(route), rules.NormalizeHost(domain), rx, tx, 1)
	}
}

// Relay bidirectionally copies bytes between client and remote and streams rx/tx deltas to Meter.
// requests=1 is recorded once on start; accumulated rx/tx bytes flush periodically and on close.
// tx = bytes sent from client to remote; rx = bytes received from remote to client.
func (r *Router) Relay(ctx context.Context, client, remote net.Conn, peer string, route rules.Action, domain string) (rx, tx int64, err error) {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = remote.Close()
	})
	defer stopCancel()

	normDomain := rules.NormalizeHost(domain)
	if r.meter != nil {
		r.meter.Add(peer, string(route), normDomain, 0, 0, 1)
	}

	var rxPending, txPending atomic.Int64
	var rxTotal, txTotal atomic.Int64
	flush := func() {
		drx := rxPending.Swap(0)
		dtx := txPending.Swap(0)
		if drx > 0 || dtx > 0 {
			rxTotal.Add(drx)
			txTotal.Add(dtx)
			r.RecordBytes(peer, route, normDomain, drx, dtx)
		}
	}

	stopFlush := make(chan struct{})
	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		ticker := time.NewTicker(r.RelayFlushFreq())
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				flush()
			case <-stopFlush:
				return
			}
		}
	}()

	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error
	setErr := func(e error) {
		if e == nil || errors.Is(e, io.EOF) || errors.Is(e, net.ErrClosed) {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
		}
		errMu.Unlock()
	}

	wg.Add(2)
	// client -> remote (tx)
	go func() {
		defer wg.Done()
		_, copyErr := io.Copy(&accountingWriter{w: remote, counter: &txPending}, client)
		setErr(copyErr)
		if !closeWrite(remote) {
			_ = remote.Close()
		}
	}()
	// remote -> client (rx)
	go func() {
		defer wg.Done()
		_, copyErr := io.Copy(&accountingWriter{w: client, counter: &rxPending}, remote)
		setErr(copyErr)
		if !closeWrite(client) {
			_ = client.Close()
		}
	}()

	wg.Wait()
	close(stopFlush)
	<-flushDone
	flush()
	_ = remote.Close()
	_ = client.Close()

	return rxTotal.Load(), txTotal.Load(), firstErr
}

type accountingWriter struct {
	w       io.Writer
	counter *atomic.Int64
}

func (a *accountingWriter) Write(p []byte) (int, error) {
	n, err := a.w.Write(p)
	if n > 0 {
		a.counter.Add(int64(n))
	}
	return n, err
}

// RecordBlocked increments the blocked request counter directly.
func (r *Router) RecordBlocked(peer, domain string) {
	if r.meter != nil {
		r.meter.Add(peer, string(rules.ActionBlock), rules.NormalizeHost(domain), 0, 0, 1)
	}
}

// RecordBytes records extra pre-relayed bytes (for example serialized plain-HTTP request headers/body) without incrementing request count.
func (r *Router) RecordBytes(peer string, route rules.Action, domain string, rx, tx int64) {
	if r.meter != nil && (rx > 0 || tx > 0) {
		r.meter.Add(peer, string(route), rules.NormalizeHost(domain), rx, tx, 0)
	}
}

func closeWrite(c net.Conn) bool {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return true
	}
	return false
}
