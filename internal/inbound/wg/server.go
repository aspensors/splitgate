package wg

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/aspensors/splitgate/internal/inspect"
	"github.com/aspensors/splitgate/internal/peers"
	"github.com/aspensors/splitgate/internal/router"
	"github.com/aspensors/splitgate/internal/rules"
)

const (
	// DefaultMTU is the standard WireGuard tunnel MTU.
	DefaultMTU = 1420
	// DefaultMaxStreamsPerPeer limits concurrent TCP/UDP flows per peer.
	DefaultMaxStreamsPerPeer = 128
	defaultPeerSyncInterval  = 2 * time.Second
	defaultSNIPeekTimeout    = 300 * time.Millisecond
	defaultUDPIdleTimeout    = 30 * time.Second
	maxLogInterval           = 5 * time.Second
	maxTCPInFlight           = 512
	tcpRcvWnd                = 1 << 20
)

// Options configures the userspace WireGuard inbound server.
type Options struct {
	ListenAddr         string // e.g. "0.0.0.0:51820"
	ServerPrivateKey   string // base64 WireGuard private key (never logged)
	UpstreamDNS        string // e.g. "1.1.1.1:53"
	MTU                int
	MaxStreamsPerPeer  int
	PeerSyncInterval   time.Duration
	Peers              *peers.Store
	Router             *router.Router
	DNSCache           *inspect.DNSCache
	LogError           func(msg string)
}

type appliedPeer struct {
	pubHex string
	pskHex string
	ip     string
}

// Server runs a userspace WireGuard device backed by gVisor netstack with zero OS route/firewall changes.
type Server struct {
	opts              Options
	serverIP          netip.Addr
	listenPort        int
	maxStreamsPerPeer int
	syncInterval      time.Duration
	dns               *DNSHandler

	tunDev    *netstackTUN
	wgDev     *device.Device
	runCtx    context.Context
	runCancel context.CancelFunc

	peerStateMu sync.Mutex
	applied     map[string]appliedPeer // keyed by base64 public key

	streamsMu   sync.Mutex
	peerStreams map[string]int
	peerConns   map[string]map[io.Closer]struct{}

	logMu       sync.Mutex
	lastLogTime map[string]time.Time
	suppressed  map[string]uint64

	wg sync.WaitGroup
}

// New validates options and builds a Server ready for Start().
func New(opts Options) (*Server, error) {
	if opts.Peers == nil {
		return nil, errors.New("wg server requires a peers store")
	}
	if opts.Router == nil {
		return nil, errors.New("wg server requires a router")
	}
	if strings.TrimSpace(opts.ServerPrivateKey) == "" {
		return nil, errors.New("wg server requires server private key")
	}
	if _, err := peers.KeyToHex(opts.ServerPrivateKey); err != nil {
		return nil, fmt.Errorf("invalid server private key: %w", err)
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(opts.ListenAddr))
	if err != nil || strings.TrimSpace(host) == "" {
		return nil, fmt.Errorf("invalid wg listen_addr %q", opts.ListenAddr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid wg listen port %q", portStr)
	}
	if strings.TrimSpace(opts.UpstreamDNS) == "" {
		opts.UpstreamDNS = "1.1.1.1:53"
	}
	if opts.MTU <= 0 {
		opts.MTU = DefaultMTU
	}
	maxStreams := opts.MaxStreamsPerPeer
	if maxStreams <= 0 {
		maxStreams = DefaultMaxStreamsPerPeer
	}
	syncInterval := opts.PeerSyncInterval
	if syncInterval <= 0 {
		syncInterval = defaultPeerSyncInterval
	}
	cache := opts.DNSCache
	if cache == nil {
		cache = inspect.NewDNSCache(inspect.DNSCacheOptions{})
	}
	opts.DNSCache = cache

	return &Server{
		opts:              opts,
		serverIP:          opts.Peers.ServerIP(),
		listenPort:        port,
		maxStreamsPerPeer: maxStreams,
		syncInterval:      syncInterval,
		dns:               NewDNSHandler(opts.UpstreamDNS, opts.Router, cache),
		applied:           make(map[string]appliedPeer),
		peerStreams:       make(map[string]int),
		peerConns:         make(map[string]map[io.Closer]struct{}),
		lastLogTime:       make(map[string]time.Time),
		suppressed:        make(map[string]uint64),
	}, nil
}

// Start creates the gVisor netstack TUN, attaches TCP/UDP forwarders before any peer
// goroutines start, configures the userspace WireGuard device, and opens the UDP listener.
func (s *Server) Start() error {
	tunDev, err := newNetstackTUN(s.serverIP, s.opts.MTU)
	if err != nil {
		return err
	}
	s.tunDev = tunDev
	s.runCtx, s.runCancel = context.WithCancel(context.Background())

	// Register transport protocol handlers before starting WireGuard peer goroutines
	// to avoid racing packet delivery against handler registration in Serve().
	tcpFwd := tcp.NewForwarder(s.tunDev.stack, tcpRcvWnd, maxTCPInFlight, func(r *tcp.ForwarderRequest) {
		s.handleTCPForward(s.runCtx, r)
	})
	s.tunDev.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s.tunDev.stack, func(r *udp.ForwarderRequest) {
		s.handleUDPForward(s.runCtx, r)
	})
	s.tunDev.stack.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		// Drop traffic from unknown/revoked peers before udp.Forwarder clones the packet.
		srcIP := tcpipAddrToNetip(id.RemoteAddress)
		if _, ok := s.opts.Peers.LookupByIP(srcIP); !ok {
			return true
		}
		return udpFwd.HandlePacket(id, pkt)
	})

	wgLogger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf: func(format string, args ...any) {
			// Keep errors concise and never expose secrets.
			s.logRateLimited("wg-device", fmt.Sprintf("wg device: "+format, args...))
		},
	}

	bind := conn.NewDefaultBind()
	wgDev := device.NewDevice(tunDev, bind, wgLogger)
	s.wgDev = wgDev

	privHex, err := peers.KeyToHex(s.opts.ServerPrivateKey)
	if err != nil {
		s.closeResources()
		return err
	}
	var conf strings.Builder
	fmt.Fprintf(&conf, "private_key=%s\nlisten_port=%d\n", privHex, s.listenPort)
	if err := wgDev.IpcSet(conf.String()); err != nil {
		s.closeResources()
		return fmt.Errorf("configure wg device: %w", err)
	}
	if err := s.SyncPeers(); err != nil {
		s.closeResources()
		return fmt.Errorf("sync initial wg peers: %w", err)
	}
	if err := wgDev.Up(); err != nil {
		s.closeResources()
		return fmt.Errorf("start wg device: %w", err)
	}
	return nil
}

// Serve runs live peer synchronization until ctx is canceled, then shuts down cleanly.
func (s *Server) Serve(ctx context.Context) {
	ticker := time.NewTicker(s.syncInterval)
	defer ticker.Stop()

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-ticker.C:
			if _, err := s.opts.Peers.ReloadIfChanged(); err != nil {
				s.logRateLimited("peer-reload", fmt.Sprintf("wg peers reload failed (keeping previous peers): %v", err))
				continue
			}
			if err := s.SyncPeers(); err != nil {
				s.logRateLimited("peer-sync", fmt.Sprintf("wg peer sync failed: %v", err))
			}
		}
	}

	s.closeResources()
	s.wg.Wait()
}

func (s *Server) closeResources() {
	if s.runCancel != nil {
		s.runCancel()
	}
	s.streamsMu.Lock()
	var closers []io.Closer
	for _, m := range s.peerConns {
		for c := range m {
			closers = append(closers, c)
		}
	}
	s.streamsMu.Unlock()
	for _, c := range closers {
		_ = c.Close()
	}
	if s.wgDev != nil {
		s.wgDev.Close()
	}
	if s.tunDev != nil {
		_ = s.tunDev.Close()
	}
}

// SyncPeers diffs active peers in Peers store against the active WireGuard IPC config,
// immediately removing revoked peers and closing their active TCP/UDP connections.
func (s *Server) SyncPeers() error {
	if s.wgDev == nil {
		return nil
	}
	active := s.opts.Peers.ActivePeers()
	desired := make(map[string]peers.Peer, len(active))
	for _, p := range active {
		desired[p.PublicKey] = p
	}

	var uapi strings.Builder
	var removedKeys []string

	s.peerStateMu.Lock()
	defer s.peerStateMu.Unlock()

	nextApplied := make(map[string]appliedPeer, len(desired))
	for k, v := range s.applied {
		nextApplied[k] = v
	}

	for pub, old := range s.applied {
		if _, stillActive := desired[pub]; !stillActive {
			fmt.Fprintf(&uapi, "public_key=%s\nremove=true\n", old.pubHex)
			delete(nextApplied, pub)
			removedKeys = append(removedKeys, pub)
		}
	}

	for pub, p := range desired {
		pubHex, err := peers.KeyToHex(p.PublicKey)
		if err != nil {
			continue
		}
		var pskHex string
		if p.PresharedKey != "" {
			pskHex, err = peers.KeyToHex(p.PresharedKey)
			if err != nil {
				continue
			}
		}
		prev, exists := s.applied[pub]
		if exists && prev.ip == p.IP && prev.pskHex == pskHex {
			continue
		}
		fmt.Fprintf(&uapi, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s\n", pubHex, p.IP)
		if pskHex != "" {
			fmt.Fprintf(&uapi, "preshared_key=%s\n", pskHex)
		}
		nextApplied[pub] = appliedPeer{pubHex: pubHex, pskHex: pskHex, ip: p.IP}
	}

	if uapi.Len() > 0 {
		if err := s.wgDev.IpcSet(uapi.String()); err != nil {
			return err
		}
	}
	s.applied = nextApplied
	if len(removedKeys) > 0 {
		s.closePeerConnsByKey(removedKeys)
	}
	return nil
}

func (s *Server) closePeerConnsByKey(pubKeys []string) {
	s.streamsMu.Lock()
	var closers []io.Closer
	for _, pub := range pubKeys {
		for c := range s.peerConns[pub] {
			closers = append(closers, c)
		}
		delete(s.peerConns, pub)
	}
	s.streamsMu.Unlock()
	for _, c := range closers {
		_ = c.Close()
	}
}

func (s *Server) acquireStream(peerKey string) bool {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	if s.peerStreams[peerKey] >= s.maxStreamsPerPeer {
		return false
	}
	s.peerStreams[peerKey]++
	return true
}

func (s *Server) releaseStream(peerKey string) {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	if s.peerStreams[peerKey] > 0 {
		s.peerStreams[peerKey]--
	}
	if s.peerStreams[peerKey] == 0 {
		delete(s.peerStreams, peerKey)
	}
}

func (s *Server) trackConn(peerKey string, c io.Closer) {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	m := s.peerConns[peerKey]
	if m == nil {
		m = make(map[io.Closer]struct{})
		s.peerConns[peerKey] = m
	}
	m[c] = struct{}{}
}

func (s *Server) untrackConn(peerKey string, c io.Closer) {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	if m := s.peerConns[peerKey]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(s.peerConns, peerKey)
		}
	}
}

func (s *Server) handleTCPForward(ctx context.Context, r *tcp.ForwarderRequest) {
	id := r.ID()
	srcIP := tcpipAddrToNetip(id.RemoteAddress)
	dstIP := tcpipAddrToNetip(id.LocalAddress)
	dstPort := int(id.LocalPort)

	peer, ok := s.opts.Peers.LookupByIP(srcIP)
	if !ok {
		r.Complete(true)
		return
	}
	if !s.acquireStream(peer.PublicKey) {
		s.logRateLimited("stream-limit-"+peer.Name, fmt.Sprintf("wg peer %s hit max_streams=%d", peer.Name, s.maxStreamsPerPeer))
		r.Complete(true)
		return
	}

	if dstIP == s.serverIP && dstPort != 53 {
		s.releaseStream(peer.PublicKey)
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		s.releaseStream(peer.PublicKey)
		r.Complete(true)
		return
	}
	r.Complete(false)

	clientConn := gonet.NewTCPConn(&wq, ep)
	s.trackConn(peer.PublicKey, clientConn)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.releaseStream(peer.PublicKey)
		defer s.untrackConn(peer.PublicKey, clientConn)

		if dstIP == s.serverIP && dstPort == 53 {
			s.serveTCPDNS(ctx, clientConn, peer.Name, srcIP)
			return
		}
		s.relayTCP(ctx, clientConn, peer, srcIP, dstIP, dstPort)
	}()
}

func (s *Server) serveTCPDNS(ctx context.Context, conn net.Conn, peerName string, srcIP netip.Addr) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	qlen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if qlen == 0 || qlen > maxDNSQueryBytes {
		return
	}
	query := make([]byte, qlen)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}
	resp, ok := s.dns.HandleQuery(ctx, peerName, srcIP, query)
	if !ok || len(resp) > 65535 {
		return
	}
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
	_, _ = conn.Write(lenBuf[:])
	_, _ = conn.Write(resp)
}

func (s *Server) relayTCP(ctx context.Context, clientConn net.Conn, peer peers.Peer, srcIP, dstIP netip.Addr, dstPort int) {
	domain, _ := s.opts.DNSCache.Lookup(srcIP, dstIP)
	var stream net.Conn = clientConn
	if dstPort == 443 {
		// Always peek TLS ClientHello on TCP/443 even on DNS cache hit:
		// a valid non-ECH SNI overrides the cache; ECH/non-TLS/missing SNI falls back to cache -> dstIP.
		peeked, sni, ok := inspect.PeekClientHelloSNI(clientConn, defaultSNIPeekTimeout)
		if len(peeked) > 0 {
			stream = &prefixedConn{Conn: clientConn, prefix: peeked}
		}
		if ok {
			domain = sni
		}
	}
	if domain == "" {
		if dstIP.IsValid() {
			domain = dstIP.String()
		} else {
			domain = "unknown"
		}
	}

	remote, route, err := s.opts.Router.DialResolved(ctx, peer.Name, domain, dstIP, dstPort)
	if err != nil {
		var blocked *router.BlockedError
		if !errors.As(err, &blocked) {
			s.logRateLimited("tcp-dial", fmt.Sprintf("wg tcp dial %s:%d (peer=%s) failed: %v", domain, dstPort, peer.Name, err))
		}
		_ = clientConn.Close()
		return
	}
	s.trackConn(peer.PublicKey, remote)
	defer s.untrackConn(peer.PublicKey, remote)

	_, _, _ = s.opts.Router.Relay(ctx, stream, remote, peer.Name, route, domain)
}

func (s *Server) handleUDPForward(ctx context.Context, r *udp.ForwarderRequest) {
	id := r.ID()
	srcIP := tcpipAddrToNetip(id.RemoteAddress)
	dstIP := tcpipAddrToNetip(id.LocalAddress)
	dstPort := int(id.LocalPort)

	peer, ok := s.opts.Peers.LookupByIP(srcIP)
	if !ok {
		return
	}
	if !s.acquireStream(peer.PublicKey) {
		s.logRateLimited("stream-limit-"+peer.Name, fmt.Sprintf("wg peer %s hit max_streams=%d", peer.Name, s.maxStreamsPerPeer))
		return
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		s.releaseStream(peer.PublicKey)
		return
	}
	clientUDP := gonet.NewUDPConn(&wq, ep)
	s.trackConn(peer.PublicKey, clientUDP)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.releaseStream(peer.PublicKey)
		defer s.untrackConn(peer.PublicKey, clientUDP)
		defer func() { _ = clientUDP.Close() }()

		if dstIP == s.serverIP && dstPort == 53 {
			s.serveUDPDNS(ctx, clientUDP, peer.Name, srcIP)
			return
		}
		if dstIP == s.serverIP {
			return
		}
		s.relayUDP(ctx, clientUDP, peer, srcIP, dstIP, dstPort)
	}()
}

func (s *Server) serveUDPDNS(ctx context.Context, clientUDP *gonet.UDPConn, peerName string, srcIP netip.Addr) {
	buf := make([]byte, maxDNSQueryBytes+1)
	for {
		_ = clientUDP.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, err := clientUDP.Read(buf)
		if err != nil || n == 0 || n > maxDNSQueryBytes {
			return
		}
		resp, ok := s.dns.HandleQuery(ctx, peerName, srcIP, buf[:n])
		if ok {
			_, _ = clientUDP.Write(resp)
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func (s *Server) relayUDP(ctx context.Context, clientUDP net.Conn, peer peers.Peer, srcIP, dstIP netip.Addr, dstPort int) {
	if !dstIP.IsValid() || !dstIP.Is4() {
		return
	}
	domain, found := s.opts.DNSCache.Lookup(srcIP, dstIP)
	if !found {
		domain = dstIP.String()
	}

	dec := s.opts.Router.DecideResolved(domain, dstIP)
	if dec.Action == rules.ActionBlock {
		s.opts.Router.RecordBlocked(peer.Name, domain)
		return
	}
	if err := s.opts.Router.CheckIP(dstIP); err != nil {
		s.opts.Router.RecordBlocked(peer.Name, domain)
		return
	}

	var (
		remote net.Conn
		err    error
	)
	if dec.Action == rules.ActionUpstream {
		upUDP := s.opts.Router.UpstreamUDPDialer()
		if upUDP == nil {
			// Fail closed when upstream does not support UDP (socks5/http/none): never leak via direct.
			s.logRateLimited("udp-upstream", fmt.Sprintf("wg udp to %s:%d requires UDP-capable upstream (wireguard); dropped", domain, dstPort))
			return
		}
		remote, err = upUDP.DialUDPContext(ctx, dstIP, dstPort)
	} else {
		target := &net.UDPAddr{IP: dstIP.AsSlice(), Port: dstPort}
		remote, err = net.DialUDP("udp", nil, target)
	}
	if err != nil {
		s.logRateLimited("udp-dial", fmt.Sprintf("wg udp dial %s:%d (peer=%s, route=%s) failed: %v", domain, dstPort, peer.Name, dec.Action, err))
		return
	}
	s.trackConn(peer.PublicKey, remote)
	defer s.untrackConn(peer.PublicKey, remote)
	defer func() { _ = remote.Close() }()

	stop := context.AfterFunc(ctx, func() {
		_ = clientUDP.Close()
		_ = remote.Close()
	})
	defer stop()

	// Record requests=1 once; flush accumulated rx/tx deltas periodically and finally on close.
	s.opts.Router.RecordFlow(peer.Name, dec.Action, domain, 0, 0)

	var rxPending, txPending atomic.Int64
	flush := func() {
		drx := rxPending.Swap(0)
		dtx := txPending.Swap(0)
		if drx > 0 || dtx > 0 {
			s.opts.Router.RecordBytes(peer.Name, dec.Action, domain, drx, dtx)
		}
	}
	stopFlush := make(chan struct{})
	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		ticker := time.NewTicker(s.opts.Router.RelayFlushFreq())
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
	wg.Add(2)

	// client -> remote (tx)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			_ = clientUDP.SetReadDeadline(time.Now().Add(defaultUDPIdleTimeout))
			n, rerr := clientUDP.Read(buf)
			if n > 0 {
				w, werr := remote.Write(buf[:n])
				if w > 0 {
					txPending.Add(int64(w))
				}
				if werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		_ = remote.Close()
	}()

	// remote -> client (rx)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			_ = remote.SetReadDeadline(time.Now().Add(defaultUDPIdleTimeout))
			n, rerr := remote.Read(buf)
			if n > 0 {
				w, werr := clientUDP.Write(buf[:n])
				if w > 0 {
					rxPending.Add(int64(w))
				}
				if werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		_ = clientUDP.Close()
	}()

	wg.Wait()
	close(stopFlush)
	<-flushDone
	flush()
}

func (s *Server) logRateLimited(key, msg string) {
	if s.opts.LogError == nil {
		return
	}
	now := time.Now()
	s.logMu.Lock()
	last := s.lastLogTime[key]
	if !last.IsZero() && now.Sub(last) < maxLogInterval {
		s.suppressed[key]++
		s.logMu.Unlock()
		return
	}
	extra := s.suppressed[key]
	s.suppressed[key] = 0
	s.lastLogTime[key] = now
	s.logMu.Unlock()

	if extra > 0 {
		s.opts.LogError(fmt.Sprintf("%s (+%d suppressed)", msg, extra))
		return
	}
	s.opts.LogError(msg)
}

func tcpipAddrToNetip(a tcpip.Address) netip.Addr {
	addr, ok := netip.AddrFromSlice(a.AsSlice())
	if !ok {
		return netip.Addr{}
	}
	return addr.Unmap()
}

type prefixedConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixedConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func (p *prefixedConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
