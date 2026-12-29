package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

var (
	// ErrSSRFBlocked is returned when a destination violates default-deny private/internal IP policy.
	ErrSSRFBlocked = errors.New("destination blocked by SSRF guard")

	defaultBlockedPrefixes = mustParsePrefixes(
		"0.0.0.0/8",       // This network / unspecified
		"10.0.0.0/8",      // RFC 1918
		"100.64.0.0/10",   // RFC 6598 CGNAT
		"127.0.0.0/8",     // IPv4 loopback
		"169.254.0.0/16",  // Link-local & cloud metadata (169.254.169.254)
		"172.16.0.0/12",   // RFC 1918
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1
		"192.168.0.0/16",  // RFC 1918
		"198.18.0.0/15",   // Benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"224.0.0.0/4",     // Multicast
		"240.0.0.0/4",     // Reserved / broadcast
		"::/128",          // IPv6 unspecified
		"::1/128",         // IPv6 loopback
		"100::/64",        // Discard-only
		"2001:db8::/32",   // Documentation
		"64:ff9b:1::/48",  // Local NAT64
		"fc00::/7",        // IPv6 ULA
		"fe80::/10",       // IPv6 link-local
		"ff00::/8",        // IPv6 multicast
	)
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// SSRFGuard enforces default-deny routing to loopback, link-local, metadata, and private IP ranges.
type SSRFGuard struct {
	allow []netip.Prefix
}

// NewSSRFGuard creates an SSRFGuard with optional explicit opt-in CIDR allowlist entries.
func NewSSRFGuard(allowCIDRs []string) (*SSRFGuard, error) {
	allow := make([]netip.Prefix, 0, len(allowCIDRs))
	for _, raw := range allowCIDRs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid allow_private_cidrs entry %q: %w", raw, err)
		}
		allow = append(allow, normalizePrefix(p))
	}
	return &SSRFGuard{allow: allow}, nil
}

func normalizePrefix(p netip.Prefix) netip.Prefix {
	addr := p.Addr()
	if addr.Is4In6() {
		unmapped := addr.Unmap()
		bits := p.Bits() - 96
		if bits < 0 {
			bits = 0
		}
		return netip.PrefixFrom(unmapped, bits).Masked()
	}
	return p.Masked()
}

// CheckHost validates a raw hostname or literal IP before routing/DNS lookup.
func (g *SSRFGuard) CheckHost(host string) error {
	h := NormalizeHost(host)
	if h == "" {
		return fmt.Errorf("%w: empty host", ErrSSRFBlocked)
	}
	if strings.Contains(h, "%") {
		return fmt.Errorf("%w: zoned address %q is disallowed", ErrSSRFBlocked, h)
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return g.CheckIP(ip)
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		if g.allowsLoopbackHostname() {
			return nil
		}
		return fmt.Errorf("%w: %s", ErrSSRFBlocked, h)
	}
	if h == "metadata.google.internal" || h == "metadata.internal" {
		return fmt.Errorf("%w: %s", ErrSSRFBlocked, h)
	}
	return nil
}

func (g *SSRFGuard) allowsLoopbackHostname() bool {
	if g == nil {
		return false
	}
	v4 := netip.MustParseAddr("127.0.0.1")
	v6 := netip.MustParseAddr("::1")
	for _, p := range g.allow {
		if p.Contains(v4) || p.Contains(v6) {
			return true
		}
	}
	return false
}

// CheckIP rejects loopback, link-local, metadata, private, multicast, and reserved IPs unless allowlisted.
func (g *SSRFGuard) CheckIP(addr netip.Addr) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP", ErrSSRFBlocked)
	}
	if addr.Zone() != "" {
		return fmt.Errorf("%w: zoned IP %s", ErrSSRFBlocked, addr)
	}
	ip := addr.Unmap()
	if g != nil {
		for _, p := range g.allow {
			if p.Contains(ip) {
				return nil
			}
		}
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("%w: %s", ErrSSRFBlocked, ip)
	}
	for _, p := range defaultBlockedPrefixes {
		if p.Contains(ip) {
			return fmt.Errorf("%w: %s", ErrSSRFBlocked, ip)
		}
	}
	return nil
}
