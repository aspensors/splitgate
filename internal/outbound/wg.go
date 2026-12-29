package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/aspensors/splitgate/internal/peers"
	"github.com/aspensors/splitgate/internal/rules"
)

const defaultWGUpstreamMTU = 1420

// WireGuardDialer connects TCP and UDP traffic through a userspace WireGuard tunnel
// backed by gVisor netstack (no wg-quick, shell execution, or OS route changes).
// Secret keys are never logged.
type WireGuardDialer struct {
	guard   *rules.SSRFGuard
	timeout time.Duration
	hasDNS  bool

	wgDev     *device.Device
	tnet      *netstack.Net
	closeOnce sync.Once
}

// HasDNS reports whether the WireGuard upstream config defined tunnel DNS server(s).
func (d *WireGuardDialer) HasDNS() bool {
	return d != nil && d.hasDNS
}

// LoadWireGuardDialer reads and strictly validates a standard WireGuard client .conf file
// (enforcing 64 KiB cap, single [Interface]/[Peer], no duplicate or script keys), then
// brings up the userspace WireGuard outbound tunnel.
func LoadWireGuardDialer(ctx context.Context, confPath string, guard *rules.SSRFGuard, timeout time.Duration, logErr func(string)) (*WireGuardDialer, error) {
	if strings.TrimSpace(confPath) == "" {
		return nil, errors.New("wireguard config path is empty")
	}
	absPath, err := filepath.Abs(confPath)
	if err != nil {
		return nil, fmt.Errorf("resolve wireguard config path: %w", err)
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("stat wireguard config: %w", err)
	}
	if info.Size() > peers.MaxClientConfigBytes {
		return nil, fmt.Errorf("wireguard config exceeds %d bytes limit (%d bytes)", peers.MaxClientConfigBytes, info.Size())
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("read wireguard config: %w", err)
	}
	cfg, err := peers.ParseClientConfig(string(data))
	if err != nil {
		return nil, fmt.Errorf("parse wireguard config %s: %w", absPath, err)
	}
	return NewWireGuardDialer(ctx, cfg, guard, timeout, logErr)
}

// NewWireGuardDialer initializes a userspace WireGuard outbound dialer from a parsed ClientConfig.
// Local endpoints (e.g. 127.0.0.1) are allowed as explicit owner configuration; target destinations
// are still checked against guard before dialing.
func NewWireGuardDialer(ctx context.Context, cfg peers.ClientConfig, guard *rules.SSRFGuard, timeout time.Duration, logErr func(string)) (*WireGuardDialer, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	privHex, err := peers.KeyToHex(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("wireguard PrivateKey: %w", err)
	}
	pubHex, err := peers.KeyToHex(cfg.ServerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("wireguard PublicKey: %w", err)
	}
	var pskHex string
	if cfg.PresharedKey != "" {
		pskHex, err = peers.KeyToHex(cfg.PresharedKey)
		if err != nil {
			return nil, fmt.Errorf("wireguard PresharedKey: %w", err)
		}
	}

	localAddrs, err := parseAddressList(cfg.Address)
	if err != nil {
		return nil, fmt.Errorf("wireguard Address: %w", err)
	}
	dnsAddrs, err := parseIPList(cfg.DNS)
	if err != nil {
		return nil, fmt.Errorf("wireguard DNS: %w", err)
	}
	allowedPrefixes, err := parsePrefixList(cfg.AllowedIPs)
	if err != nil {
		return nil, fmt.Errorf("wireguard AllowedIPs: %w", err)
	}
	endpointAddr, err := resolveWGEndpoint(ctx, cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("wireguard Endpoint: %w", err)
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = defaultWGUpstreamMTU
	}
	if mtu < 1280 || mtu > 9000 {
		return nil, fmt.Errorf("wireguard MTU %d out of range [1280, 9000]", mtu)
	}
	if cfg.PersistentKeepalive < 0 || cfg.PersistentKeepalive > 65535 {
		return nil, fmt.Errorf("wireguard PersistentKeepalive %d out of range [0, 65535]", cfg.PersistentKeepalive)
	}

	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, fmt.Errorf("create wireguard netstack TUN: %w", err)
	}

	wgLogger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf: func(format string, args ...any) {
			if logErr != nil {
				logErr(fmt.Sprintf("wg upstream: "+format, args...))
			}
		},
	}
	wgDev := device.NewDevice(tunDev, conn.NewDefaultBind(), wgLogger)

	var uapi strings.Builder
	fmt.Fprintf(&uapi, "private_key=%s\n", privHex)
	fmt.Fprintf(&uapi, "public_key=%s\n", pubHex)
	fmt.Fprintf(&uapi, "endpoint=%s\n", endpointAddr.String())
	if pskHex != "" {
		fmt.Fprintf(&uapi, "preshared_key=%s\n", pskHex)
	}
	for _, pref := range allowedPrefixes {
		fmt.Fprintf(&uapi, "allowed_ip=%s\n", pref.String())
	}
	if cfg.PersistentKeepalive > 0 {
		fmt.Fprintf(&uapi, "persistent_keepalive_interval=%d\n", cfg.PersistentKeepalive)
	}

	if err := wgDev.IpcSet(uapi.String()); err != nil {
		wgDev.Close()
		return nil, fmt.Errorf("configure wireguard upstream device: %w", err)
	}
	if err := wgDev.Up(); err != nil {
		wgDev.Close()
		return nil, fmt.Errorf("start wireguard upstream device: %w", err)
	}

	return &WireGuardDialer{
		guard:   guard,
		timeout: timeout,
		hasDNS:  len(dnsAddrs) > 0,
		wgDev:   wgDev,
		tnet:    tnet,
	}, nil
}

// DialContext opens a TCP connection to host:port through the WireGuard tunnel.
func (d *WireGuardDialer) DialContext(ctx context.Context, host string, port int) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %d", port)
	}
	norm := rules.NormalizeHost(host)
	if d.guard != nil {
		if err := d.guard.CheckHost(norm); err != nil {
			return nil, err
		}
	}
	dialCtx, cancel := withTimeout(ctx, d.timeout)
	defer cancel()

	if ip, err := netip.ParseAddr(norm); err == nil {
		ip = ip.Unmap()
		if d.guard != nil {
			if err := d.guard.CheckIP(ip); err != nil {
				return nil, err
			}
		}
		return d.tnet.DialContextTCPAddrPort(dialCtx, netip.AddrPortFrom(ip, uint16(port)))
	}

	rawAddrs, err := d.tnet.LookupContextHost(dialCtx, norm)
	if err != nil {
		return nil, fmt.Errorf("resolve %s via wireguard upstream: %w", norm, err)
	}
	if len(rawAddrs) == 0 {
		return nil, fmt.Errorf("no IP addresses for %s via wireguard upstream", norm)
	}

	var v4, v6 []netip.Addr
	for _, s := range rawAddrs {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if d.guard != nil {
			if err := d.guard.CheckIP(ip); err != nil {
				return nil, fmt.Errorf("resolved IP for %s rejected: %w", norm, err)
			}
		}
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	ordered := append(v4, v6...)
	if len(ordered) == 0 {
		return nil, fmt.Errorf("no valid IP addresses for %s via wireguard upstream", norm)
	}

	var lastErr error
	for _, ip := range ordered {
		c, err := d.tnet.DialContextTCPAddrPort(dialCtx, netip.AddrPortFrom(ip, uint16(port)))
		if err == nil {
			return c, nil
		}
		lastErr = err
		if dialCtx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// DialUDPContext opens a connected UDP socket to dstIP:port through the WireGuard tunnel.
func (d *WireGuardDialer) DialUDPContext(ctx context.Context, dstIP netip.Addr, port int) (net.Conn, error) {
	if !dstIP.IsValid() {
		return nil, errors.New("invalid destination IP for UDP dial")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %d", port)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ip := dstIP.Unmap()
	if d.guard != nil {
		if err := d.guard.CheckIP(ip); err != nil {
			return nil, err
		}
	}
	return d.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(ip, uint16(port)))
}

// Close shuts down the WireGuard device and its underlying gVisor netstack TUN cleanly.
func (d *WireGuardDialer) Close() error {
	d.closeOnce.Do(func() {
		if d.wgDev != nil {
			d.wgDev.Close()
		}
	})
	return nil
}

func withTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

func parseAddressList(raw string) ([]netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("address is required")
	}
	var addrs []netip.Addr
	for _, tok := range strings.Split(s, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(tok))
		if err != nil {
			return nil, fmt.Errorf("invalid prefix %q: %w", tok, err)
		}
		addrs = append(addrs, p.Addr().Unmap())
	}
	return addrs, nil
}

func parseIPList(raw string) ([]netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	var addrs []netip.Addr
	for _, tok := range strings.Split(s, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(tok))
		if err != nil {
			return nil, fmt.Errorf("invalid IP %q: %w", tok, err)
		}
		addrs = append(addrs, ip.Unmap())
	}
	return addrs, nil
}

func parsePrefixList(raw string) ([]netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("allowed_ips is required")
	}
	var out []netip.Prefix
	for _, tok := range strings.Split(s, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(tok))
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", tok, err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func resolveWGEndpoint(ctx context.Context, raw string) (netip.AddrPort, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.AddrPort{}, errors.New("endpoint is required")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil || strings.TrimSpace(host) == "" {
		return netip.AddrPort{}, fmt.Errorf("invalid endpoint %q (expected host:port)", s)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("invalid endpoint port %q", portStr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil
	}
	resolveCtx, cancel := withTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve endpoint %q: %w", host, err)
	}
	if len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("no IP addresses for endpoint %q", host)
	}
	// Prefer IPv4 when available.
	for _, ip := range ips {
		u := ip.Unmap()
		if u.Is4() {
			return netip.AddrPortFrom(u, uint16(port)), nil
		}
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(port)), nil
}
