package inspect

import (
	"container/list"
	"net/netip"
	"sync"
	"time"

	"github.com/aspensors/splitgate/internal/rules"
)

const (
	// DefaultDNSCacheMaxEntries bounds memory usage for peer/destination DNS mappings.
	DefaultDNSCacheMaxEntries = 8192
	// DefaultDNSCacheMinTTL prevents zero/ultra-short TTLs from breaking flows immediately after lookup.
	DefaultDNSCacheMinTTL = 30 * time.Second
	// DefaultDNSCacheMaxTTL caps long DNS TTLs to avoid stale IP-to-domain attribution.
	DefaultDNSCacheMaxTTL = 3600 * time.Second
)

// DNSCacheOptions configures DNSCache limits and clock.
type DNSCacheOptions struct {
	MaxEntries int
	MinTTL     time.Duration
	MaxTTL     time.Duration
	Now        func() time.Time
}

type dnsCacheKey struct {
	peerIP netip.Addr
	dstIP  netip.Addr
}

type dnsCacheEntry struct {
	key     dnsCacheKey
	domain  string
	expires time.Time
}

// DNSCache is a thread-safe bounded LRU TTL cache mapping (peerIP, dstIP) -> domain.
// Entries are isolated per peerIP so one client's DNS lookups cannot attribute another peer's traffic.
type DNSCache struct {
	maxEntries int
	minTTL     time.Duration
	maxTTL     time.Duration
	now        func() time.Time

	mu      sync.Mutex
	entries map[dnsCacheKey]*list.Element
	order   *list.List // front = most recently used, back = least recently used
}

// NewDNSCache creates a bounded LRU TTL cache with safe defaults.
func NewDNSCache(opts DNSCacheOptions) *DNSCache {
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultDNSCacheMaxEntries
	}
	minTTL := opts.MinTTL
	if minTTL <= 0 {
		minTTL = DefaultDNSCacheMinTTL
	}
	maxTTL := opts.MaxTTL
	if maxTTL <= 0 {
		maxTTL = DefaultDNSCacheMaxTTL
	}
	if maxTTL < minTTL {
		maxTTL = minTTL
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &DNSCache{
		maxEntries: maxEntries,
		minTTL:     minTTL,
		maxTTL:     maxTTL,
		now:        nowFn,
		entries:    make(map[dnsCacheKey]*list.Element, min(maxEntries, 256)),
		order:      list.New(),
	}
}

// Put stores a (peerIP, dstIP) -> domain mapping clamped to [minTTL, maxTTL].
func (c *DNSCache) Put(peerIP, dstIP netip.Addr, domain string, ttl time.Duration) {
	if !peerIP.IsValid() || !dstIP.IsValid() {
		return
	}
	norm := rules.NormalizeHost(domain)
	if norm == "" {
		return
	}
	if ttl < c.minTTL {
		ttl = c.minTTL
	}
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}

	k := dnsCacheKey{peerIP: peerIP.Unmap(), dstIP: dstIP.Unmap()}
	expires := c.now().Add(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.entries[k]; ok {
		ent := el.Value.(*dnsCacheEntry)
		ent.domain = norm
		ent.expires = expires
		c.order.MoveToFront(el)
		return
	}

	el := c.order.PushFront(&dnsCacheEntry{
		key:     k,
		domain:  norm,
		expires: expires,
	})
	c.entries[k] = el

	for c.order.Len() > c.maxEntries {
		tail := c.order.Back()
		if tail == nil {
			break
		}
		ent := tail.Value.(*dnsCacheEntry)
		c.order.Remove(tail)
		delete(c.entries, ent.key)
	}
}

// Lookup returns the cached domain for (peerIP, dstIP) if present and unexpired.
func (c *DNSCache) Lookup(peerIP, dstIP netip.Addr) (string, bool) {
	if !peerIP.IsValid() || !dstIP.IsValid() {
		return "", false
	}
	k := dnsCacheKey{peerIP: peerIP.Unmap(), dstIP: dstIP.Unmap()}
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.entries[k]
	if !ok {
		return "", false
	}
	ent := el.Value.(*dnsCacheEntry)
	if !now.Before(ent.expires) {
		c.order.Remove(el)
		delete(c.entries, k)
		return "", false
	}
	c.order.MoveToFront(el)
	return ent.domain, true
}

// Len returns the current number of stored entries (including not-yet-evicted expired entries).
func (c *DNSCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
