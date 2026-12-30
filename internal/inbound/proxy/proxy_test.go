package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aspensors/splitgate/internal/meter"
	"github.com/aspensors/splitgate/internal/outbound"
	"github.com/aspensors/splitgate/internal/router"
	"github.com/aspensors/splitgate/internal/rules"
	"github.com/aspensors/splitgate/internal/store"
)

func startEchoHTTPTarget(t *testing.T, body string) (*httptest.Server, string, int) {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			http.Error(w, "Proxy-Authorization leaked", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(ts.Close)
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return ts, host, port
}

func startTestStack(t *testing.T, rulesText string, allowCIDRs []string, auth Auth, upstream outbound.Dialer, limit int64, hardCap bool) (*Server, *meter.Meter, *store.Store, func()) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	guard, err := rules.NewSSRFGuard(allowCIDRs)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := rules.Parse([]byte(rulesText), rules.ActionDirect, guard)
	if err != nil {
		t.Fatal(err)
	}
	mtr, err := meter.New(context.Background(), st, meter.Options{
		LimitBytes:    limit,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	rtr, err := router.New(router.Options{
		Matcher:  matcher,
		Meter:    mtr,
		Direct:   &outbound.DirectDialer{Guard: guard, Timeout: 5 * time.Second},
		Upstream: upstream,
		HardCap:  hardCap,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		SOCKS5Addr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		Auth:       auth,
		Router:     rtr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		srv.Serve(ctx)
		close(done)
	}()
	cleanup := func() {
		cancel()
		<-done
		_ = st.Close()
	}
	return srv, mtr, st, cleanup
}

func socks5Connect(proxyAddr, user, pass, targetHost string, targetPort int) (net.Conn, byte, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return nil, 0, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if user != "" || pass != "" {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x02})
	} else {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	}
	var choice [2]byte
	if _, err := io.ReadFull(conn, choice[:]); err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	if choice[1] == 0xFF {
		_ = conn.Close()
		return nil, 0xFF, fmt.Errorf("auth method rejected")
	}
	if choice[1] == 0x02 {
		auth := []byte{0x01, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		_, _ = conn.Write(auth)
		var ar [2]byte
		if _, err := io.ReadFull(conn, ar[:]); err != nil {
			_ = conn.Close()
			return nil, 0, err
		}
		if ar[1] != 0x00 {
			_ = conn.Close()
			return nil, 0xFF, fmt.Errorf("auth failed")
		}
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(targetHost))}
	req = append(req, targetHost...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(targetPort))
	req = append(req, pb[:]...)
	_, _ = conn.Write(req)

	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	if rep[1] != 0x00 {
		_ = conn.Close()
		return nil, rep[1], nil
	}
	return conn, 0x00, nil
}

func TestSOCKS5AndHTTPDirectAccountingAndSSRF(t *testing.T) {
	payload := strings.Repeat("hello-splitgate-", 64)
	_, targetHost, targetPort := startEchoHTTPTarget(t, payload)

	// 1. Default SSRF guard blocks 127.0.0.1 and 169.254.169.254.
	srvBlocked, mtrBlocked, stBlocked, cleanupBlocked := startTestStack(t, "", nil, Auth{}, nil, 0, false)
	defer cleanupBlocked()
	_, rep, err := socks5Connect(srvBlocked.SOCKS5Addr(), "", "", targetHost, targetPort)
	if err != nil || rep != 0x02 {
		t.Fatalf("expected SOCKS5 rule/SSRF block (0x02), got rep=0x%02x err=%v", rep, err)
	}
	_, repMeta, err := socks5Connect(srvBlocked.SOCKS5Addr(), "", "", "169.254.169.254", 80)
	if err != nil || repMeta != 0x02 {
		t.Fatalf("expected metadata block (0x02), got rep=0x%02x err=%v", repMeta, err)
	}
	if err := mtrBlocked.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC().Format("2006-01-02")
	start, end := store.PeriodBounds(time.Now().UTC(), 1)
	sumBlocked, err := stBlocked.Summary(context.Background(), start, end, today, 10)
	if err != nil || sumBlocked.Blocked != 2 {
		t.Fatalf("expected 2 blocked requests, got %+v err=%v", sumBlocked, err)
	}

	// 2. Allowlisted loopback works for SOCKS5, HTTP CONNECT, and plain HTTP with exact byte counts.
	srv, mtr, st, cleanup := startTestStack(t, "", []string{"127.0.0.1/32"}, Auth{}, nil, 0, false)
	defer cleanup()

	// SOCKS5
	c, rep, err := socks5Connect(srv.SOCKS5Addr(), "", "", targetHost, targetPort)
	if err != nil || rep != 0x00 {
		t.Fatalf("socks5 connect failed: rep=0x%02x err=%v", rep, err)
	}
	_, _ = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", targetHost, targetPort)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("socks5 read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = c.Close()
	if string(body) != payload {
		t.Fatalf("socks5 body mismatch")
	}

	// Plain HTTP proxy (also confirms Proxy-Authorization is stripped when auth is enabled in next test).
	proxyURL, _ := url.Parse("http://" + srv.HTTPAddr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	httpResp, err := client.Get(fmt.Sprintf("http://%s:%d/test", targetHost, targetPort))
	if err != nil {
		t.Fatalf("plain HTTP via proxy: %v", err)
	}
	httpBody, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if string(httpBody) != payload {
		t.Fatalf("plain HTTP body mismatch")
	}

	// HTTP CONNECT
	hconn, err := net.DialTimeout("tcp", srv.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = hconn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(hconn, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", targetHost, targetPort, targetHost, targetPort)
	hbr := bufio.NewReader(hconn)
	cresp, err := http.ReadResponse(hbr, &http.Request{Method: http.MethodConnect})
	if err != nil || cresp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP CONNECT failed: %v %+v", err, cresp)
	}
	_ = cresp.Body.Close()
	_, _ = fmt.Fprintf(hconn, "GET / HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", targetHost, targetPort)
	tresp, err := http.ReadResponse(hbr, nil)
	if err != nil {
		t.Fatalf("CONNECT response read: %v", err)
	}
	tbody, _ := io.ReadAll(tresp.Body)
	_ = tresp.Body.Close()
	_ = hconn.Close()
	if string(tbody) != payload {
		t.Fatalf("CONNECT body mismatch")
	}

	// Allow relay goroutines to record stats.
	time.Sleep(50 * time.Millisecond)
	if err := mtr.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	sum, err := st.Summary(context.Background(), start, end, today, 10)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Direct.Requests != 3 {
		t.Fatalf("expected 3 direct requests, got %d", sum.Direct.Requests)
	}
	if sum.Direct.RXBytes < int64(3*len(payload)) || sum.Direct.TXBytes == 0 {
		t.Fatalf("unexpected direct byte totals: %+v", sum.Direct)
	}
}

func TestProxyAuthAndUpstreamSOCKS5AndHTTPAndHardCap(t *testing.T) {
	payload := "upstream-ok"
	_, targetHost, targetPort := startEchoHTTPTarget(t, payload)

	// Start an authenticated upstream SplitGate instance that allows 127.0.0.1.
	upAuth := Auth{Username: "upuser", Password: "uppass"}
	upSrv, _, _, upCleanup := startTestStack(t, "", []string{"127.0.0.1/32"}, upAuth, nil, 0, false)
	defer upCleanup()

	// Test front SplitGate routing 127.0.0.1 via upstream SOCKS5 with tight quota + hard cap.
	upSOCKS := &outbound.SOCKS5Dialer{
		Address:  upSrv.SOCKS5Addr(),
		Username: "upuser",
		Password: "uppass",
		Timeout:  5 * time.Second,
	}
	frontAuth := Auth{Username: "front", Password: "secret"}
	frontSrv, frontMtr, _, frontCleanup := startTestStack(t, "upstream 127.0.0.1\n", []string{"127.0.0.1/32"}, frontAuth, upSOCKS, 50, true)
	defer frontCleanup()

	// Wrong auth rejected on both SOCKS5 and HTTP.
	if _, _, err := socks5Connect(frontSrv.SOCKS5Addr(), "front", "wrong", targetHost, targetPort); err == nil {
		t.Fatal("expected SOCKS5 wrong password rejection")
	}
	pconn, err := net.DialTimeout("tcp", frontSrv.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(pconn, "GET http://%s:%d/ HTTP/1.1\r\nHost: %s:%d\r\n\r\n", targetHost, targetPort, targetHost, targetPort)
	unauthResp, err := http.ReadResponse(bufio.NewReader(pconn), nil)
	_ = pconn.Close()
	if err != nil || unauthResp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 without auth, got %v %+v", err, unauthResp)
	}
	_ = unauthResp.Body.Close()

	// Valid auth over HTTP plain proxy strips Proxy-Authorization and succeeds via upstream SOCKS5.
	cred := base64.StdEncoding.EncodeToString([]byte("front:secret"))
	pconn2, err := net.DialTimeout("tcp", frontSrv.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(pconn2, "GET http://%s:%d/ HTTP/1.1\r\nHost: %s:%d\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", targetHost, targetPort, targetHost, targetPort, cred)
	okResp, err := http.ReadResponse(bufio.NewReader(pconn2), nil)
	if err != nil || okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 via upstream SOCKS5, got %v %+v", err, okResp)
	}
	b, _ := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	_ = pconn2.Close()
	if string(b) != payload {
		t.Fatalf("got body %q, want %q", string(b), payload)
	}

	time.Sleep(50 * time.Millisecond)
	if !frontMtr.IsHardCapExceeded() {
		t.Fatalf("expected hard cap exceeded after upstream response, snap=%+v", frontMtr.QuotaStatus())
	}

	// Subsequent upstream request must be blocked by hard cap.
	_, repCap, err := socks5Connect(frontSrv.SOCKS5Addr(), "front", "secret", targetHost, targetPort)
	if err != nil || repCap != 0x02 {
		t.Fatalf("expected hard cap block (0x02), got rep=0x%02x err=%v", repCap, err)
	}

	// Also verify HTTPConnectDialer upstream connector works with auth.
	upHTTP := &outbound.HTTPConnectDialer{
		Address:  upSrv.HTTPAddr(),
		Username: "upuser",
		Password: "uppass",
		Timeout:  5 * time.Second,
	}
	c, err := upHTTP.DialContext(context.Background(), targetHost, targetPort)
	if err != nil {
		t.Fatalf("HTTPConnectDialer: %v", err)
	}
	_, _ = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", targetHost, targetPort)
	hcResp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || hcResp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPConnectDialer response: %v %+v", err, hcResp)
	}
	hb, _ := io.ReadAll(hcResp.Body)
	_ = hcResp.Body.Close()
	_ = c.Close()
	if string(hb) != payload {
		t.Fatalf("HTTPConnectDialer body = %q, want %q", string(hb), payload)
	}
}

type countingListener struct {
	net.Listener
	rx atomic.Int64 // bytes received by target server (= proxy tx)
	tx atomic.Int64 // bytes sent by target server (= proxy rx)
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: c, l: l}, nil
}

type countingConn struct {
	net.Conn
	l *countingListener
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.l.rx.Add(int64(n))
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.l.tx.Add(int64(n))
	return n, err
}

func assertWithinPercent(t *testing.T, label string, got, want int64, pct float64) {
	t.Helper()
	if want <= 0 {
		t.Fatalf("%s: expected positive reference bytes, got %d", label, want)
	}
	diff := math.Abs(float64(got - want))
	if diff > float64(want)*pct/100 {
		t.Fatalf("%s: got %d bytes, want %d bytes (±%.1f%%, diff=%.2f%%)", label, got, want, pct, diff*100/float64(want))
	}
}

func waitForDirectRequests(t *testing.T, mtr *meter.Meter, st *store.Store, want, minRX, minTX int64) store.SummaryReport {
	t.Helper()
	today := time.Now().UTC().Format("2006-01-02")
	start, end := store.PeriodBounds(time.Now().UTC(), 1)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if err := mtr.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		sum, err := st.Summary(context.Background(), start, end, today, 10)
		if err != nil {
			t.Fatal(err)
		}
		// Relay records requests=1 at start and flushes rx/tx deltas periodically and on close.
		if sum.Direct.Requests >= want && sum.Direct.RXBytes >= minRX && sum.Direct.TXBytes >= minTX {
			return *sum
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for direct req>=%d rx>=%d tx>=%d, got %+v", want, minRX, minTX, sum.Direct)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestPlainHTTPPostAndCONNECTByteAccuracy(t *testing.T) {
	// 1. Plain HTTP POST with 128 KiB request body (>64 KiB header limit) and 64 KiB response body.
	reqBody := bytes.Repeat([]byte("P"), 128*1024)
	respBody := bytes.Repeat([]byte("R"), 64*1024)

	httpLnRaw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpCountLn := &countingListener{Listener: httpLnRaw}
	var gotBodyLen atomic.Int64
	var bodyMatched atomic.Bool
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err == nil {
			gotBodyLen.Store(int64(len(b)))
			bodyMatched.Store(bytes.Equal(b, reqBody))
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(respBody)))
		_, _ = w.Write(respBody)
	}))
	ts.Listener = httpCountLn
	ts.Start()
	defer ts.Close()

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	srvHTTP, mtrHTTP, stHTTP, cleanupHTTP := startTestStack(t, "", []string{"127.0.0.1/32"}, Auth{}, nil, 0, false)
	defer cleanupHTTP()

	proxyURL, _ := url.Parse("http://" + srvHTTP.HTTPAddr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableCompression: true}}
	httpResp, err := client.Post(fmt.Sprintf("http://%s/upload", u.Host), "application/octet-stream", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("plain HTTP POST via proxy: %v", err)
	}
	gotResp, err := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	client.CloseIdleConnections()
	if err != nil || !bytes.Equal(gotResp, respBody) {
		t.Fatalf("POST response mismatch: len=%d err=%v", len(gotResp), err)
	}
	if !bodyMatched.Load() || gotBodyLen.Load() != int64(len(reqBody)) {
		t.Fatalf("POST body truncated or corrupted: got %d bytes, match=%v", gotBodyLen.Load(), bodyMatched.Load())
	}

	sumHTTP := waitForDirectRequests(t, mtrHTTP, stHTTP, 1, int64(len(respBody)), int64(len(reqBody)))
	assertWithinPercent(t, "plain HTTP POST tx", sumHTTP.Direct.TXBytes, httpCountLn.rx.Load(), 2.0)
	assertWithinPercent(t, "plain HTTP POST rx", sumHTTP.Direct.RXBytes, httpCountLn.tx.Load(), 2.0)

	// 2. HTTP CONNECT tunnel with 128 KiB client->server (including pipelined prefix) and 96 KiB server->client.
	txPayload := bytes.Repeat([]byte("C"), 128*1024)
	rxPayload := bytes.Repeat([]byte("S"), 96*1024)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawLn.Close() }()
	tcpCountLn := &countingListener{Listener: rawLn}
	var srvGot []byte
	var srvDone = make(chan error, 1)
	go func() {
		c, err := tcpCountLn.Accept()
		if err != nil {
			srvDone <- err
			return
		}
		defer func() { _ = c.Close() }()
		b, err := io.ReadAll(c)
		if err != nil {
			srvDone <- err
			return
		}
		srvGot = b
		_, err = c.Write(rxPayload)
		srvDone <- err
	}()

	srvConn, mtrConn, stConn, cleanupConn := startTestStack(t, "", []string{"127.0.0.1/32"}, Auth{}, nil, 0, false)
	defer cleanupConn()

	hconn, err := net.DialTimeout("tcp", srvConn.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = hconn.SetDeadline(time.Now().Add(5 * time.Second))
	// Send CONNECT header plus first 512 bytes of tunnel payload in the same write
	// to verify readHTTPHeaderBlock preserves over-read bytes without losing them.
	pipeline := 512
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", rawLn.Addr().String(), rawLn.Addr().String())
	reqBuf.Write(txPayload[:pipeline])
	if _, err := hconn.Write(reqBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	hbr := bufio.NewReader(hconn)
	cresp, err := http.ReadResponse(hbr, &http.Request{Method: http.MethodConnect})
	if err != nil || cresp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP CONNECT failed: %v %+v", err, cresp)
	}
	_ = cresp.Body.Close()

	if _, err := hconn.Write(txPayload[pipeline:]); err != nil {
		t.Fatal(err)
	}
	if tc, ok := hconn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	gotTunnelRX, err := io.ReadAll(hbr)
	_ = hconn.Close()
	if err != nil {
		t.Fatalf("CONNECT read response: %v", err)
	}
	if err := <-srvDone; err != nil {
		t.Fatalf("CONNECT target error: %v", err)
	}
	if !bytes.Equal(srvGot, txPayload) {
		t.Fatalf("CONNECT server got %d bytes, want %d bytes", len(srvGot), len(txPayload))
	}
	if !bytes.Equal(gotTunnelRX, rxPayload) {
		t.Fatalf("CONNECT client got %d bytes, want %d bytes", len(gotTunnelRX), len(rxPayload))
	}

	sumConn := waitForDirectRequests(t, mtrConn, stConn, 1, int64(len(rxPayload)), int64(len(txPayload)))
	assertWithinPercent(t, "CONNECT tx", sumConn.Direct.TXBytes, int64(len(txPayload)), 2.0)
	assertWithinPercent(t, "CONNECT rx", sumConn.Direct.RXBytes, int64(len(rxPayload)), 2.0)
	assertWithinPercent(t, "CONNECT tx vs target", sumConn.Direct.TXBytes, tcpCountLn.rx.Load(), 2.0)
	assertWithinPercent(t, "CONNECT rx vs target", sumConn.Direct.RXBytes, tcpCountLn.tx.Load(), 2.0)
}

func TestHTTPHeaderLimit431AndBoundary(t *testing.T) {
	_, targetHost, targetPort := startEchoHTTPTarget(t, "ok")
	srv, _, _, cleanup := startTestStack(t, "", []string{"127.0.0.1/32"}, Auth{}, nil, 0, false)
	defer cleanup()

	sendRaw := func(req string) *http.Response {
		t.Helper()
		conn, err := net.DialTimeout("tcp", srv.HTTPAddr(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, req); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	// Plain HTTP GET with >64 KiB headers -> 431.
	oversized := strings.Repeat("a", maxHTTPHeaderBytes+128)
	plainReq := fmt.Sprintf("GET http://%s:%d/ HTTP/1.1\r\nHost: %s:%d\r\nX-Pad: %s\r\n\r\n", targetHost, targetPort, targetHost, targetPort, oversized)
	if resp := sendRaw(plainReq); resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("plain HTTP oversized headers: got status %d, want 431", resp.StatusCode)
	}

	// HTTP CONNECT with >64 KiB headers -> 431.
	connectReq := fmt.Sprintf("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nX-Pad: %s\r\n\r\n", targetHost, targetPort, targetHost, targetPort, oversized)
	if resp := sendRaw(connectReq); resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("CONNECT oversized headers: got status %d, want 431", resp.StatusCode)
	}

	// Boundary: headers just under 64 KiB succeed.
	justUnder := strings.Repeat("b", 60*1024)
	okReq := fmt.Sprintf("GET http://%s:%d/ HTTP/1.1\r\nHost: %s:%d\r\nX-Pad: %s\r\nConnection: close\r\n\r\n", targetHost, targetPort, targetHost, targetPort, justUnder)
	resp := sendRaw(okReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("60 KiB headers: got status %d, want 200", resp.StatusCode)
	}
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "ok" {
		t.Fatalf("unexpected body %q", string(b))
	}
}

func TestServerMaxConnsSemaphore(t *testing.T) {
	holdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holdLn.Close() }()

	accepted := make(chan net.Conn, 4)
	release := make(chan struct{})
	go func() {
		for {
			c, err := holdLn.Accept()
			if err != nil {
				return
			}
			accepted <- c
			go func(conn net.Conn) {
				<-release
				_ = conn.Close()
			}(c)
		}
	}()

	guard, err := rules.NewSSRFGuard([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := rules.Parse(nil, rules.ActionDirect, guard)
	if err != nil {
		t.Fatal(err)
	}
	rtr, err := router.New(router.Options{
		Matcher: matcher,
		Direct:  &outbound.DirectDialer{Guard: guard, Timeout: 3 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}

	var logMu sync.Mutex
	var logs []string
	srv, err := New(Options{
		HTTPAddr: "127.0.0.1:0",
		Router:   rtr,
		MaxConns: 2,
		LogError: func(msg string) {
			logMu.Lock()
			logs = append(logs, msg)
			logMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		srv.Serve(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// Fill both slots with active CONNECT tunnels.
	var held []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.DialTimeout("tcp", srv.HTTPAddr(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", holdLn.Addr().String(), holdLn.Addr().String())
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != http.StatusOK {
			_ = c.Close()
			t.Fatalf("slot %d CONNECT failed: %v %+v", i, err, resp)
		}
		_ = resp.Body.Close()
		held = append(held, c)
		<-accepted
	}

	// Burst extra connections; all must be closed without hanging, and logs rate-limited to 1 line.
	for i := 0; i < 10; i++ {
		c, err := net.DialTimeout("tcp", srv.HTTPAddr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial extra %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, "GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
		var buf [16]byte
		n, rerr := c.Read(buf[:])
		_ = c.Close()
		if n > 0 || rerr == nil {
			t.Fatalf("extra conn %d should be rejected/closed immediately, got n=%d err=%v", i, n, rerr)
		}
	}

	logMu.Lock()
	logCount := len(logs)
	firstLog := ""
	if logCount > 0 {
		firstLog = logs[0]
	}
	logMu.Unlock()
	if logCount != 1 || !strings.Contains(firstLog, "max_conns=2") {
		t.Fatalf("expected exactly 1 rate-limited max_conns=2 log line, got %d: %v", logCount, logs)
	}

	// Release held tunnels and wait deterministically until both semaphore slots are returned.
	close(release)
	for _, c := range held {
		_ = c.Close()
	}
	waitDeadline := time.Now().Add(2 * time.Second)
	for len(srv.connSem) > 0 && time.Now().Before(waitDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := len(srv.connSem); got != 0 {
		t.Fatalf("expected semaphore drained after closing held tunnels, got %d in use", got)
	}
	_, targetHost, targetPort := startEchoHTTPTarget(t, "recovered")
	proxyURL, _ := url.Parse("http://" + srv.HTTPAddr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s:%d/", targetHost, targetPort))
	if err != nil {
		t.Fatalf("expected proxy to recover after releasing slots: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after recovery, got %d", resp.StatusCode)
	}
}
