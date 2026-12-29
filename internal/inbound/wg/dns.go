package wg

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/aspensors/splitgate/internal/inspect"
	"github.com/aspensors/splitgate/internal/router"
	"github.com/aspensors/splitgate/internal/rules"
)

const (
	// maxDNSQueryBytes limits accepted DNS UDP queries (RFC 9132 / WireGuard-safe EDNS size).
	maxDNSQueryBytes = 1232
	// maxDNSResponseBytes bounds upstream DNS UDP responses.
	maxDNSResponseBytes = 4096
	// DefaultDNSRateLimitPerSec caps DNS queries per second per peer IP.
	DefaultDNSRateLimitPerSec = 60
	// DefaultMaxConcurrentDNSForwards bounds concurrent upstream UDP DNS queries.
	DefaultMaxConcurrentDNSForwards = 64
	maxRateLimitPeers               = 4096
	defaultDNSTimeout               = 3 * time.Second
)

// DNSHandler resolves tunnel DNS queries: enforces block/SSRF rules (returning NXDOMAIN and
// incrementing blocked metrics), forwards allowed queries to UpstreamAddr, and populates DNSCache.
type DNSHandler struct {
	UpstreamAddr          string
	Router                *router.Router
	Cache                 *inspect.DNSCache
	Timeout               time.Duration
	MaxQPS                int
	MaxConcurrentForwards int
	Now                   func() time.Time

	fwdOnce sync.Once
	fwdSem  chan struct{}

	rlMu  sync.Mutex
	peers map[netip.Addr]dnsWindow
}

type dnsWindow struct {
	sec   int64
	count int
}

// NewDNSHandler constructs a DNSHandler with safe rate-limit and timeout defaults.
func NewDNSHandler(upstreamAddr string, rtr *router.Router, cache *inspect.DNSCache) *DNSHandler {
	return &DNSHandler{
		UpstreamAddr:          upstreamAddr,
		Router:                rtr,
		Cache:                 cache,
		Timeout:               defaultDNSTimeout,
		MaxQPS:                DefaultDNSRateLimitPerSec,
		MaxConcurrentForwards: DefaultMaxConcurrentDNSForwards,
		Now:                   time.Now,
		peers:                 make(map[netip.Addr]dnsWindow),
	}
}

func (h *DNSHandler) forwardSem() chan struct{} {
	h.fwdOnce.Do(func() {
		capSize := h.MaxConcurrentForwards
		if capSize <= 0 {
			capSize = DefaultMaxConcurrentDNSForwards
		}
		h.fwdSem = make(chan struct{}, capSize)
	})
	return h.fwdSem
}

func (h *DNSHandler) allowRate(peerIP netip.Addr) bool {
	if h.MaxQPS <= 0 {
		return true
	}
	nowFn := h.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	sec := nowFn().Unix()
	ip := peerIP.Unmap()

	h.rlMu.Lock()
	defer h.rlMu.Unlock()

	if len(h.peers) >= maxRateLimitPeers {
		// Evict stale windows so memory stays bounded.
		for k, w := range h.peers {
			if w.sec != sec {
				delete(h.peers, k)
			}
		}
		if len(h.peers) >= maxRateLimitPeers {
			return false
		}
	}
	w := h.peers[ip]
	if w.sec != sec {
		w.sec = sec
		w.count = 1
		h.peers[ip] = w
		return true
	}
	if w.count >= h.MaxQPS {
		return false
	}
	w.count++
	h.peers[ip] = w
	return true
}

// HandleQuery processes a single wire-format DNS query from peerName/peerIP and returns the wire-format response.
// Returns (nil, false) when the query should be dropped (oversized, rate-limited, or upstream failure).
func (h *DNSHandler) HandleQuery(ctx context.Context, peerName string, peerIP netip.Addr, query []byte) ([]byte, bool) {
	if len(query) == 0 || len(query) > maxDNSQueryBytes {
		return nil, false
	}
	if !h.allowRate(peerIP) {
		return nil, false
	}

	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, false
	}
	if hdr.Response {
		return nil, false
	}
	q, err := p.Question()
	if err != nil {
		resp, ok := buildErrorResponse(hdr, dnsmessage.Question{}, dnsmessage.RCodeFormatError)
		return resp, ok
	}

	qname := rules.NormalizeHost(q.Name.String())
	if h.Router != nil && qname != "" {
		dec := h.Router.Decide(qname)
		// Block explicit policy rules and SSRF hostnames at DNS layer with NXDOMAIN.
		// Do not poison DNS cache with NXDOMAIN for temporary hard_cap or no_upstream conditions.
		if dec.Action == rules.ActionBlock && (dec.Reason == "rule" || dec.Reason == "ssrf") {
			h.Router.RecordBlocked(peerName, qname)
			resp, ok := buildErrorResponse(hdr, q, dnsmessage.RCodeNameError)
			return resp, ok
		}
	}

	sem := h.forwardSem()
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	default:
		errResp, ok := buildErrorResponse(hdr, q, dnsmessage.RCodeServerFailure)
		return errResp, ok
	}

	resp, err := h.forwardUDP(ctx, query)
	if err != nil || len(resp) == 0 {
		errResp, ok := buildErrorResponse(hdr, q, dnsmessage.RCodeServerFailure)
		return errResp, ok
	}

	if h.Cache != nil && qname != "" {
		h.recordResponseIPs(peerIP, qname, resp)
	}
	return resp, true
}

func (h *DNSHandler) forwardUDP(ctx context.Context, query []byte) ([]byte, error) {
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = defaultDNSTimeout
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", h.UpstreamAddr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, maxDNSResponseBytes)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (h *DNSHandler) recordResponseIPs(peerIP netip.Addr, qname string, resp []byte) {
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		return
	}
	if err := p.SkipAllQuestions(); err != nil {
		return
	}
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			break
		}
		ttl := time.Duration(ah.TTL) * time.Second
		switch ah.Type {
		case dnsmessage.TypeA:
			ar, err := p.AResource()
			if err != nil {
				return
			}
			h.Cache.Put(peerIP, netip.AddrFrom4(ar.A), qname, ttl)
		case dnsmessage.TypeAAAA:
			ar, err := p.AAAAResource()
			if err != nil {
				return
			}
			h.Cache.Put(peerIP, netip.AddrFrom16(ar.AAAA), qname, ttl)
		default:
			if err := p.SkipAnswer(); err != nil {
				return
			}
		}
	}
}

func buildErrorResponse(reqHdr dnsmessage.Header, q dnsmessage.Question, rcode dnsmessage.RCode) ([]byte, bool) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 reqHdr.ID,
		Response:           true,
		RecursionDesired:   reqHdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	if q.Name.Length > 0 {
		if err := b.StartQuestions(); err != nil {
			return nil, false
		}
		if err := b.Question(q); err != nil {
			return nil, false
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil, false
	}
	return out, true
}
