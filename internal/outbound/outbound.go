package outbound

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/aspensors/splitgate/internal/rules"
)

// Dialer opens an outbound TCP connection to host:port.
type Dialer interface {
	DialContext(ctx context.Context, host string, port int) (net.Conn, error)
}

// UDPDialer opens a connected outbound UDP socket to dstIP:port.
type UDPDialer interface {
	DialUDPContext(ctx context.Context, dstIP netip.Addr, port int) (net.Conn, error)
}

// DirectDialer connects directly from the host after verifying resolved IPs against SSRFGuard.
type DirectDialer struct {
	Guard    *rules.SSRFGuard
	Timeout  time.Duration
	Resolver *net.Resolver

	dialContext func(ctx context.Context, network, address string) (net.Conn, error)
}

func (d *DirectDialer) DialContext(ctx context.Context, host string, port int) (net.Conn, error) {
	norm := rules.NormalizeHost(host)
	if d.Guard != nil {
		if err := d.Guard.CheckHost(norm); err != nil {
			return nil, err
		}
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialFn := d.dialContext
	if dialFn == nil {
		dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		dialFn = dialer.DialContext
	}

	if ip, err := netip.ParseAddr(norm); err == nil {
		if d.Guard != nil {
			if err := d.Guard.CheckIP(ip); err != nil {
				return nil, err
			}
		}
		target := net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(port))
		return dialFn(ctx, "tcp", target)
	}

	resolver := d.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addrs, err := resolver.LookupNetIP(ctx, "ip", norm)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", norm, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IP addresses for %s", norm)
	}

	// Verify every resolved IP before dialing any of them to defeat DNS rebinding / split responses.
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		ip := a.Unmap()
		if d.Guard != nil {
			if err := d.Guard.CheckIP(ip); err != nil {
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

	var lastErr error
	for _, ip := range ordered {
		target := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		conn, err := dialFn(ctx, "tcp", target)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// SOCKS5Dialer connects to targets via an upstream RFC 1928 / RFC 1929 SOCKS5 proxy.
type SOCKS5Dialer struct {
	Address  string
	Username string
	Password string
	Timeout  time.Duration
}

func (s *SOCKS5Dialer) DialContext(ctx context.Context, host string, port int) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %d", port)
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", s.Address)
	if err != nil {
		return nil, fmt.Errorf("connect upstream socks5: %w", err)
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}

	useAuth := s.Username != "" || s.Password != ""
	var greet []byte
	if useAuth {
		if len(s.Username) > 255 || len(s.Password) > 255 {
			return fail(errors.New("upstream socks5 credentials exceed 255 bytes"))
		}
		greet = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greet = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greet); err != nil {
		return fail(fmt.Errorf("socks5 greeting: %w", err))
	}

	var choice [2]byte
	if _, err := io.ReadFull(conn, choice[:]); err != nil {
		return fail(fmt.Errorf("socks5 method reply: %w", err))
	}
	if choice[0] != 0x05 {
		return fail(fmt.Errorf("socks5 unexpected version %d", choice[0]))
	}
	switch choice[1] {
	case 0x00:
		// No auth accepted.
	case 0x02:
		if !useAuth {
			return fail(errors.New("upstream socks5 requires authentication"))
		}
		authReq := make([]byte, 0, 3+len(s.Username)+len(s.Password))
		authReq = append(authReq, 0x01, byte(len(s.Username)))
		authReq = append(authReq, s.Username...)
		authReq = append(authReq, byte(len(s.Password)))
		authReq = append(authReq, s.Password...)
		if _, err := conn.Write(authReq); err != nil {
			return fail(fmt.Errorf("socks5 auth write: %w", err))
		}
		var authReply [2]byte
		if _, err := io.ReadFull(conn, authReply[:]); err != nil {
			return fail(fmt.Errorf("socks5 auth reply: %w", err))
		}
		if authReply[1] != 0x00 {
			return fail(errors.New("upstream socks5 authentication rejected"))
		}
	default:
		return fail(fmt.Errorf("upstream socks5 unsupported auth method 0x%02x", choice[1]))
	}

	norm := rules.NormalizeHost(host)
	req := make([]byte, 0, 6+len(norm))
	req = append(req, 0x05, 0x01, 0x00)
	if ip, err := netip.ParseAddr(norm); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			req = append(req, 0x01)
			req = append(req, ip.AsSlice()...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.AsSlice()...)
		}
	} else {
		if len(norm) == 0 || len(norm) > 255 {
			return fail(fmt.Errorf("socks5 invalid domain length %d", len(norm)))
		}
		req = append(req, 0x03, byte(len(norm)))
		req = append(req, norm...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return fail(fmt.Errorf("socks5 connect write: %w", err))
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fail(fmt.Errorf("socks5 connect reply: %w", err))
	}
	if hdr[0] != 0x05 {
		return fail(fmt.Errorf("socks5 invalid reply version %d", hdr[0]))
	}
	if hdr[1] != 0x00 {
		return fail(fmt.Errorf("upstream socks5 connect failed (rep=0x%02x)", hdr[1]))
	}
	var discard int
	switch hdr[3] {
	case 0x01:
		discard = 4 + 2
	case 0x04:
		discard = 16 + 2
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(conn, ln[:]); err != nil {
			return fail(fmt.Errorf("socks5 reply addr len: %w", err))
		}
		discard = int(ln[0]) + 2
	default:
		return fail(fmt.Errorf("socks5 unknown reply atyp 0x%02x", hdr[3]))
	}
	if _, err := io.CopyN(io.Discard, conn, int64(discard)); err != nil {
		return fail(fmt.Errorf("socks5 discard reply addr: %w", err))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// HTTPConnectDialer connects to targets via an upstream HTTP CONNECT proxy.
type HTTPConnectDialer struct {
	Address  string
	Username string
	Password string
	Timeout  time.Duration
}

func (h *HTTPConnectDialer) DialContext(ctx context.Context, host string, port int) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %d", port)
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", h.Address)
	if err != nil {
		return nil, fmt.Errorf("connect upstream http proxy: %w", err)
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	target := net.JoinHostPort(rules.NormalizeHost(host), strconv.Itoa(port))
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if h.Username != "" || h.Password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(h.Username + ":" + h.Password))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")

	if _, err := io.WriteString(conn, b.String()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("http connect write: %w", err)
	}

	br := bufio.NewReaderSize(io.LimitReader(conn, 16*1024), 16*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("http connect response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream http proxy rejected CONNECT (%d)", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})

	// Preserve any bytes buffered past the HTTP response headers without keeping the LimitReader cap.
	if br.Buffered() > 0 {
		leftover := make([]byte, br.Buffered())
		if _, err := io.ReadFull(br, leftover); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read buffered connect bytes: %w", err)
		}
		return &prefixedConn{Conn: conn, prefix: leftover}, nil
	}
	return conn, nil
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
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := p.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}
