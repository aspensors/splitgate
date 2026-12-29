package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aspensors/splitgate/internal/config"
	"github.com/aspensors/splitgate/internal/meter"
	"github.com/aspensors/splitgate/internal/outbound"
	"github.com/aspensors/splitgate/internal/peers"
	"github.com/aspensors/splitgate/internal/router"
	"github.com/aspensors/splitgate/internal/rules"
	"github.com/aspensors/splitgate/internal/store"
)

func startTestWebUI(t *testing.T) (*Server, *router.Router, *atomic.Int32, string, func()) {
	t.Helper()
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.txt")
	if err := os.WriteFile(rulesPath, []byte("direct example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Rules.File = rulesPath
	cfg.Storage.DBPath = filepath.Join(dir, "splitgate.db")
	cfg.WG.ServerPrivateKeyFile = filepath.Join(dir, "wg_server.key")

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	mtr, err := meter.New(context.Background(), st, meter.Options{
		LimitBytes:    1024 * 1024,
		FlushInterval: time.Hour,
	})
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	guard, err := rules.NewSSRFGuard(nil)
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	rel, err := rules.NewReloader(rulesPath, rules.ActionDirect, guard)
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	rtr, err := router.New(router.Options{
		Reloader: rel,
		Meter:    mtr,
		Direct:   &outbound.DirectDialer{Guard: guard},
	})
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	peerStore, err := peers.Open(filepath.Join(dir, "peers.json"), cfg.WG.TunnelCIDR)
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}

	var syncCalls atomic.Int32
	srv, err := New(Options{
		ListenAddr:    "127.0.0.1:0",
		Config:        cfg,
		RulesPath:     rulesPath,
		Store:         st,
		Meter:         mtr,
		Router:        rtr,
		Peers:         peerStore,
		ServerKeyPath: cfg.WG.ServerPrivateKeyFile,
		WGEnabled:     true,
		OnPeerChange: func() error {
			syncCalls.Add(1)
			return nil
		},
	})
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		_ = st.Close()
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
	return srv, rtr, &syncCalls, rulesPath, cleanup
}

func TestWebUIRejectsNonLoopback(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	mtr, _ := meter.New(context.Background(), st, meter.Options{FlushInterval: time.Hour})
	m, _ := rules.Parse(nil, rules.ActionDirect, nil)
	rtr, _ := router.New(router.Options{Matcher: m, Direct: &outbound.DirectDialer{}})

	for _, addr := range []string{"0.0.0.0:8088", "192.168.1.10:8088", "[::]:8088", "example.com:8088"} {
		if _, err := New(Options{
			ListenAddr: addr,
			Config:     config.DefaultConfig(),
			Store:      st,
			Meter:      mtr,
			Router:     rtr,
		}); err == nil {
			t.Errorf("expected non-loopback rejection for %q", addr)
		}
	}
}

func TestWebUISecurityAndEndpoints(t *testing.T) {
	srv, rtr, syncCalls, rulesPath, cleanup := startTestWebUI(t)
	defer cleanup()

	baseURL := "http://" + srv.Addr()
	client := &http.Client{Timeout: 5 * time.Second}

	// 1. Unauthenticated /api/status -> 401 with CSP and Cache-Control: no-store.
	resp, err := client.Get(baseURL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}
	if resp.Header.Get("Content-Security-Policy") != cspHeaderValue {
		t.Fatalf("unexpected CSP header: %q", resp.Header.Get("Content-Security-Policy"))
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", resp.Header.Get("Cache-Control"))
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options: nosniff, got %q", resp.Header.Get("X-Content-Type-Options"))
	}

	// 2. Foreign Host header (DNS rebinding) -> 403.
	reqHost, _ := http.NewRequest(http.MethodGet, baseURL+"/api/status", nil)
	reqHost.Host = "evil.example.com:" + srv.port
	reqHost.Header.Set("Authorization", "Bearer "+srv.Token())
	respHost, err := client.Do(reqHost)
	if err != nil {
		t.Fatal(err)
	}
	_ = respHost.Body.Close()
	if respHost.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Host, got %d", respHost.StatusCode)
	}

	// 3. Foreign Origin on mutating request -> 403.
	reqOrig, _ := http.NewRequest(http.MethodPost, baseURL+"/api/rules/set", strings.NewReader(`{"pattern":"evil.test","action":"block"}`))
	reqOrig.Header.Set("Content-Type", "application/json")
	reqOrig.Header.Set("Authorization", "Bearer "+srv.Token())
	reqOrig.Header.Set("Origin", "http://attacker.example")
	respOrig, err := client.Do(reqOrig)
	if err != nil {
		t.Fatal(err)
	}
	_ = respOrig.Body.Close()
	if respOrig.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Origin, got %d", respOrig.StatusCode)
	}

	// 4. Bootstrap URL sets HttpOnly SameSite=Strict cookie and redirects (303) to "/".
	jar, _ := cookiejar.New(nil)
	noRedirClient := &http.Client{
		Jar:     jar,
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	bootResp, err := noRedirClient.Get(srv.BootstrapURL())
	if err != nil {
		t.Fatal(err)
	}
	_ = bootResp.Body.Close()
	if bootResp.StatusCode != http.StatusSeeOther || bootResp.Header.Get("Location") != "/" {
		t.Fatalf("expected 303 redirect to /, got %d location=%q", bootResp.StatusCode, bootResp.Header.Get("Location"))
	}
	sc := bootResp.Header.Get("Set-Cookie")
	if !strings.Contains(sc, "HttpOnly") || !strings.Contains(sc, "SameSite=Strict") {
		t.Fatalf("expected HttpOnly; SameSite=Strict cookie, got %q", sc)
	}

	// 5. Authenticated session -> GET /api/status succeeds.
	authClient := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	stResp, err := authClient.Get(baseURL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	stBody, _ := io.ReadAll(stResp.Body)
	_ = stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK || !strings.Contains(string(stBody), `"daily_series"`) {
		t.Fatalf("GET /api/status failed (%d): %s", stResp.StatusCode, string(stBody))
	}

	// 6. POST /api/rules/set rejects CRLF injection and updates valid rule immediately.
	badRule, _ := json.Marshal(map[string]string{
		"pattern": "ok.example\nblock evil.example",
		"action":  "direct",
	})
	badResp, err := authClient.Post(baseURL+"/api/rules/set", "application/json", bytes.NewReader(badRule))
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on CRLF rule injection, got %d", badResp.StatusCode)
	}

	goodRule := []byte(`{"pattern":"ads.example.com","action":"block"}`)
	okResp, err := authClient.Post(baseURL+"/api/rules/set", "application/json", bytes.NewReader(goodRule))
	if err != nil {
		t.Fatal(err)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid rule set, got %d", okResp.StatusCode)
	}
	if got := rtr.Decide("ads.example.com").Action; got != rules.ActionBlock {
		t.Fatalf("expected immediate reload to block ads.example.com, got %s", got)
	}
	rawRules, _ := os.ReadFile(rulesPath)
	if !strings.Contains(string(rawRules), "block ads.example.com") {
		t.Fatalf("rules.txt missing updated rule:\n%s", string(rawRules))
	}

	// 7. POST /api/peers returns one-time .conf + data:image/png;base64,... and calls OnPeerChange.
	createBody := []byte(`{"name":"phone-1","endpoint":"203.0.113.10:51820","psk":true}`)
	pResp, err := authClient.Post(baseURL+"/api/peers", "application/json", bytes.NewReader(createBody))
	if err != nil {
		t.Fatal(err)
	}
	pBytes, _ := io.ReadAll(pResp.Body)
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/peers failed (%d): %s", pResp.StatusCode, string(pBytes))
	}
	var created struct {
		Config    string `json:"config"`
		QRDataURL string `json:"qr_data_url"`
		Peer      struct {
			Name   string `json:"name"`
			HasPSK bool   `json:"has_psk"`
		} `json:"peer"`
	}
	if err := json.Unmarshal(pBytes, &created); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(created.Config, "PrivateKey = ") || !strings.HasPrefix(created.QRDataURL, "data:image/png;base64,") || !created.Peer.HasPSK {
		t.Fatalf("unexpected POST /api/peers payload: %+v", created.Peer)
	}
	if syncCalls.Load() != 1 {
		t.Fatalf("expected OnPeerChange called once on add, got %d", syncCalls.Load())
	}

	// 8. GET /api/peers must NOT expose preshared_key or private key.
	listResp, err := authClient.Get(baseURL + "/api/peers")
	if err != nil {
		t.Fatal(err)
	}
	listBytes, _ := io.ReadAll(listResp.Body)
	_ = listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/peers failed (%d): %s", listResp.StatusCode, string(listBytes))
	}
	if strings.Contains(string(listBytes), "preshared_key") || strings.Contains(string(listBytes), "private_key") || strings.Contains(string(listBytes), "PrivateKey") {
		t.Fatalf("secret leaked in GET /api/peers: %s", string(listBytes))
	}

	// 9. POST /api/peers/revoke triggers OnPeerChange.
	revResp, err := authClient.Post(baseURL+"/api/peers/revoke", "application/json", strings.NewReader(`{"name":"phone-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = revResp.Body.Close()
	if revResp.StatusCode != http.StatusOK || syncCalls.Load() != 2 {
		t.Fatalf("revoke failed: status=%d syncCalls=%d", revResp.StatusCode, syncCalls.Load())
	}
}
