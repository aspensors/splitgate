package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aspensors/splitgate/internal/router"
)

const maxHTTPHeaderBytes = 64 * 1024

var errHeaderTooLarge = errors.New("http request headers exceed limit")

func (s *Server) handleHTTP(ctx context.Context, conn net.Conn) {
	closedByRelay := false
	defer func() {
		if !closedByRelay {
			_ = conn.Close()
		}
	}()

	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	raw, err := readHTTPHeaderBlock(conn, maxHTTPHeaderBytes)
	if err != nil {
		if errors.Is(err, errHeaderTooLarge) {
			writeHTTPStatus(conn, http.StatusRequestHeaderFieldsTooLarge, "", "Request header fields too large\n")
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
		return
	}
	clientSource := &bufferedConn{Conn: conn, prefix: raw}
	br := bufio.NewReader(clientSource)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer func() { _ = req.Body.Close() }()

	if s.opts.Auth.Enabled() && !s.checkProxyAuth(req.Header.Get("Proxy-Authorization")) {
		writeHTTPStatus(conn, http.StatusProxyAuthRequired, "Proxy-Authenticate: Basic realm=\"SplitGate\"\r\n", "Proxy authentication required\n")
		return
	}

	if req.Method == http.MethodConnect {
		host, port, err := parseHostPortDefault(req.RequestURI, 443)
		if err != nil {
			writeHTTPStatus(conn, http.StatusBadRequest, "", "Invalid CONNECT target\n")
			return
		}
		remote, route, err := s.opts.Router.Dial(ctx, s.peerName, host, port)
		if err != nil {
			s.writeDialError(conn, err, host, port)
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = remote.Close()
			return
		}
		_ = conn.SetDeadline(time.Time{})

		clientConn := wrapBufferedConn(clientSource, br)
		closedByRelay = true
		_, _, _ = s.opts.Router.Relay(ctx, clientConn, remote, s.peerName, route, host)
		return
	}

	// Plain HTTP proxy request.
	hostHeader := req.URL.Host
	if hostHeader == "" {
		hostHeader = req.Host
	}
	host, port, err := parseHostPortDefault(hostHeader, 80)
	if err != nil {
		writeHTTPStatus(conn, http.StatusBadRequest, "", "Invalid HTTP target host\n")
		return
	}
	remote, route, err := s.opts.Router.Dial(ctx, s.peerName, host, port)
	if err != nil {
		s.writeDialError(conn, err, host, port)
		return
	}
	_ = conn.SetDeadline(time.Time{})

	// Convert absolute-URI proxy request to origin-form and strip proxy/hop-by-hop headers.
	stripHopByHop(req.Header)
	req.RequestURI = ""
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.Close = true
	req.Header.Set("Connection", "close")
	if req.Host == "" {
		req.Host = hostHeader
	}

	var cw countingWriter
	cw.w = remote
	if err := req.Write(&cw); err != nil {
		_ = remote.Close()
		writeHTTPStatus(conn, http.StatusBadGateway, "", "Upstream write failed\n")
		return
	}
	s.opts.Router.RecordBytes(s.peerName, route, host, 0, cw.n)

	clientConn := wrapBufferedConn(clientSource, br)
	closedByRelay = true
	_, _, _ = s.opts.Router.Relay(ctx, clientConn, remote, s.peerName, route, host)
}

// readHTTPHeaderBlock reads HTTP request headers up to and including "\r\n\r\n"
// while enforcing that bytes before "\r\n\r\n" do not exceed maxBytes.
// Any bytes read past the header terminator are returned in the same slice so
// subsequent request bodies or CONNECT tunnel payloads remain completely unrestricted.
func readHTTPHeaderBlock(r io.Reader, maxBytes int) ([]byte, error) {
	sep := []byte("\r\n\r\n")
	limit := maxBytes + len(sep)
	buf := make([]byte, 0, 4096)
	var chunk [4096]byte

	for {
		rem := limit - len(buf)
		if rem <= 0 {
			return nil, errHeaderTooLarge
		}
		toRead := len(chunk)
		if rem < toRead {
			toRead = rem
		}
		n, readErr := r.Read(chunk[:toRead])
		if n > 0 {
			prevLen := len(buf)
			buf = append(buf, chunk[:n]...)
			searchStart := prevLen - (len(sep) - 1)
			if searchStart < 0 {
				searchStart = 0
			}
			if idx := bytes.Index(buf[searchStart:], sep); idx >= 0 {
				headerLen := searchStart + idx
				if headerLen > maxBytes {
					return nil, errHeaderTooLarge
				}
				return buf, nil
			}
			if len(buf) >= limit {
				return nil, errHeaderTooLarge
			}
		}
		if readErr != nil {
			return nil, readErr
		}
	}
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (s *Server) checkProxyAuth(header string) bool {
	if !strings.HasPrefix(header, "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(header, "Basic ")))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	return s.opts.Auth.Verify(user, pass)
}

func (s *Server) writeDialError(conn net.Conn, err error, host string, port int) {
	var blocked *router.BlockedError
	if errors.As(err, &blocked) {
		writeHTTPStatus(conn, http.StatusForbidden, "", "Blocked by SplitGate policy\n")
		return
	}
	s.logErr(fmt.Sprintf("http proxy dial %s:%d failed: %v", host, port, err))
	writeHTTPStatus(conn, http.StatusBadGateway, "", "Target connection failed\n")
}

func parseHostPortDefault(raw string, defaultPort int) (string, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, errors.New("empty host")
	}
	if strings.Contains(s, "://") {
		return "", 0, errors.New("unexpected scheme")
	}
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 || host == "" {
			return "", 0, errors.New("invalid host:port")
		}
		return host, port, nil
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), defaultPort, nil
	}
	if strings.Contains(s, ":") {
		// Unbracketed IPv6 literal without port.
		return s, defaultPort, nil
	}
	return s, defaultPort, nil
}

func stripHopByHop(h http.Header) {
	if conn := h.Get("Connection"); conn != "" {
		for _, tok := range strings.Split(conn, ",") {
			if t := strings.TrimSpace(tok); t != "" {
				h.Del(t)
			}
		}
	}
	h.Del("Proxy-Authorization")
	h.Del("Proxy-Connection")
	h.Del("Proxy-Authenticate")
	h.Del("Keep-Alive")
	h.Del("TE")
	h.Del("Trailer")
	h.Del("Upgrade")
}

func writeHTTPStatus(conn net.Conn, code int, extraHeaders, body string) {
	statusText := http.StatusText(code)
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n%s\r\n%s",
		code, statusText, len(body), extraHeaders, body)
}

func wrapBufferedConn(conn net.Conn, br *bufio.Reader) net.Conn {
	if br.Buffered() == 0 {
		return conn
	}
	leftover := make([]byte, br.Buffered())
	if _, err := io.ReadFull(br, leftover); err != nil {
		return conn
	}
	return &bufferedConn{Conn: conn, prefix: leftover}
}

type bufferedConn struct {
	net.Conn
	prefix []byte
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	if len(b.prefix) > 0 {
		n := copy(p, b.prefix)
		b.prefix = b.prefix[n:]
		return n, nil
	}
	return b.Conn.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := b.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}
