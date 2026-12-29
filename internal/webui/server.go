package webui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/aspensors/splitgate/internal/config"
	"github.com/aspensors/splitgate/internal/meter"
	"github.com/aspensors/splitgate/internal/peers"
	"github.com/aspensors/splitgate/internal/router"
	"github.com/aspensors/splitgate/internal/rules"
	"github.com/aspensors/splitgate/internal/store"
)

//go:embed static/*
var staticFS embed.FS

const (
	sessionCookieName = "splitgate_session"
	maxJSONBodyBytes  = 64 * 1024
	maxRulesFileBytes = 4 << 20
	cspHeaderValue    = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
)

// Options configures the loopback-only Web UI server.
type Options struct {
	ListenAddr     string
	Config         *config.Config
	RulesPath      string
	Store          *store.Store
	Meter          *meter.Meter
	Router         *router.Router
	Peers          *peers.Store
	ServerKeyPath  string
	WGEnabled      bool
	DefaultTop     int
	OnPeerChange   func() error
	LogError       func(msg string)
}

// Server serves the minimal token-protected loopback Web UI and JSON API.
type Server struct {
	opts    Options
	token   string
	ln      net.Listener
	port    string
	httpSrv *http.Server
	rulesMu sync.Mutex
	wg      sync.WaitGroup
}

// New validates options (strictly enforcing loopback-only binding) and generates a CSPRNG session token.
func New(opts Options) (*Server, error) {
	addr := strings.TrimSpace(opts.ListenAddr)
	if addr == "" {
		addr = config.DefaultWebUIAddr
	}
	if !config.IsLoopbackAddr(addr) {
		return nil, fmt.Errorf("webui listen_addr %q must be loopback-only (127.0.0.1, ::1, or localhost)", addr)
	}
	if opts.Store == nil || opts.Meter == nil || opts.Router == nil || opts.Config == nil {
		return nil, errors.New("webui requires config, store, meter, and router")
	}
	if opts.DefaultTop <= 0 {
		opts.DefaultTop = 15
	}

	var rawTok [32]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		return nil, fmt.Errorf("generate webui session token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(rawTok[:])

	s := &Server{
		opts:  opts,
		token: token,
	}
	s.opts.ListenAddr = addr

	staticSub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	fileSrv := http.FileServer(http.FS(staticSub))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.Handle("GET /static/", http.StripPrefix("/static/", fileSrv))
	mux.HandleFunc("GET /api/status", s.requireAPI(s.handleStatus))
	mux.HandleFunc("GET /api/rules", s.requireAPI(s.handleGetRules))
	mux.HandleFunc("POST /api/rules/set", s.requireAPI(s.handleSetRule))
	mux.HandleFunc("GET /api/peers", s.requireAPI(s.handleGetPeers))
	mux.HandleFunc("POST /api/peers", s.requireAPI(s.handleCreatePeer))
	mux.HandleFunc("POST /api/peers/revoke", s.requireAPI(s.handleRevokePeer))

	s.httpSrv = &http.Server{
		Handler:           s.securityMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	return s, nil
}

// Start binds the loopback TCP listener so Addr() and BootstrapURL() can be read immediately.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.opts.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen webui %s: %w", s.opts.ListenAddr, err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return err
	}
	s.ln = ln
	s.port = port
	return nil
}

func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// BootstrapURL returns the one-time login URL for the current process session.
// Opening it validates the token, sets an HttpOnly SameSite=Strict cookie, and redirects to "/" without the token.
func (s *Server) BootstrapURL() string {
	if s.ln == nil {
		return ""
	}
	host := s.ln.Addr().String()
	if ipPort, err := netip.ParseAddrPort(host); err == nil && ipPort.Addr().Is6() {
		host = net.JoinHostPort("::1", s.port)
	}
	return fmt.Sprintf("http://%s/?token=%s", host, s.token)
}

// Token returns the generated session token (intended for tests; never log outside BootstrapURL).
func (s *Server) Token() string {
	return s.token
}

// Serve accepts requests until ctx is canceled and shuts down gracefully.
func (s *Server) Serve(ctx context.Context) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		<-ctx.Done()
		sdCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.httpSrv.Shutdown(sdCtx)
	}()

	if err := s.httpSrv.Serve(s.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		if s.opts.LogError != nil {
			s.opts.LogError(fmt.Sprintf("webui serve error: %v", err))
		}
	}
	s.wg.Wait()
}

func (s *Server) isAllowedHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1:"+s.port || h == "localhost:"+s.port || h == "[::1]:"+s.port
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", cspHeaderValue)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}

		// Defend against DNS rebinding on every request.
		if !s.isAllowedHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}

		// Defend against CSRF on mutating requests.
		if isMutatingMethod(r.Method) {
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" {
				http.Error(w, "cross-site request blocked", http.StatusForbidden)
				return
			}
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || u.Scheme != "http" || !s.isAllowedHost(u.Host) {
					http.Error(w, "forbidden origin", http.StatusForbidden)
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func isMutatingMethod(m string) bool {
	switch m {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func (s *Server) verifyToken(candidate string) bool {
	if candidate == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.token)) == 1
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if c, err := r.Cookie(sessionCookieName); err == nil && s.verifyToken(c.Value) {
		return true
	}
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		if s.verifyToken(strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))) {
			return true
		}
	}
	if tok := strings.TrimSpace(r.Header.Get("X-SplitGate-Token")); tok != "" {
		return s.verifyToken(tok)
	}
	return false
}

func (s *Server) requireAPI(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		h(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if tok := r.URL.Query().Get("token"); tok != "" {
		w.Header().Set("Cache-Control", "no-store")
		if !s.verifyToken(tok) {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    s.token,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	data, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "ui missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	_ = s.opts.Meter.Flush(r.Context())

	now := time.Now().UTC()
	startDay, endDay := store.PeriodBounds(now, s.opts.Config.Quota.ResetDay)
	today := now.Format("2006-01-02")

	rep, err := s.opts.Store.Summary(r.Context(), startDay, endDay, today, s.opts.DefaultTop)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to query summary"})
		return
	}
	daily, err := s.opts.Store.DailySeries(r.Context(), startDay, endDay)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to query daily series"})
		return
	}
	snap := s.opts.Meter.QuotaStatus()
	top := rep.TopDomains
	if s.opts.Config.Privacy.AggregateOnly {
		top = nil
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"period_start":    rep.PeriodStart,
		"period_end":      rep.PeriodEnd,
		"today":           rep.Today,
		"today_direct":    rep.TodayDirect,
		"today_upstream":  rep.TodayUpstream,
		"direct":          rep.Direct,
		"upstream":        rep.Upstream,
		"blocked_requests": rep.Blocked,
		"top_domains":     top,
		"peers":           rep.Peers,
		"daily_series":    daily,
		"wg_enabled":      s.opts.WGEnabled,
		"quota": map[string]any{
			"used_bytes":        snap.UsedBytes,
			"limit_bytes":       snap.LimitBytes,
			"percent":           snap.Percent,
			"hard_cap":          s.opts.Config.Quota.HardCap,
			"hard_cap_exceeded": snap.HardCapExceeded,
			"warn_thresholds":   s.opts.Config.Quota.WarnThresholds,
		},
		"privacy": map[string]any{
			"aggregate_only": s.opts.Config.Privacy.AggregateOnly,
			"retention_days": s.opts.Config.Privacy.RetentionDays,
		},
	})
}

type ruleLineView struct {
	Line    int    `json:"line"`
	Raw     string `json:"raw"`
	IsRule  bool   `json:"is_rule"`
	Action  string `json:"action,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Pattern string `json:"pattern,omitempty"`
}

func (s *Server) handleGetRules(w http.ResponseWriter, r *http.Request) {
	s.rulesMu.Lock()
	defer s.rulesMu.Unlock()

	info, err := os.Stat(s.opts.RulesPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot read rules file"})
		return
	}
	if info.Size() > maxRulesFileBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "rules file exceeds 4 MiB limit"})
		return
	}
	data, err := os.ReadFile(s.opts.RulesPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot read rules file"})
		return
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	rawLines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	lines := make([]ruleLineView, 0, len(rawLines))
	ruleCount := 0
	for i, raw := range rawLines {
		if i == len(rawLines)-1 && raw == "" {
			continue
		}
		v := ruleLineView{Line: i + 1, Raw: raw}
		if action, kind, pattern, ok := parseSingleRuleLine(raw); ok {
			v.IsRule = true
			v.Action = action
			v.Kind = kind
			v.Pattern = pattern
			ruleCount++
		}
		lines = append(lines, v)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"default_action": s.opts.Config.Rules.DefaultAction,
		"count":          ruleCount,
		"lines":          lines,
	})
}

func parseSingleRuleLine(raw string) (action, kind, pattern string, ok bool) {
	trimmed := strings.TrimSpace(stripInlineComment(raw))
	if trimmed == "" {
		return "", "", "", false
	}
	fields := strings.Fields(trimmed)
	if len(fields) != 2 {
		return "", "", "", false
	}
	act := strings.ToLower(fields[0])
	if act != "direct" && act != "upstream" && act != "block" {
		return "", "", "", false
	}
	m, err := rules.Parse([]byte(act+" "+fields[1]+"\n"), rules.ActionDirect, nil)
	if err != nil || m.Count() != 1 {
		return "", "", "", false
	}
	pat := rules.NormalizeHost(fields[1])
	k := "exact"
	if strings.Contains(pat, "/") {
		k = "cidr"
	} else if _, err := netip.ParseAddr(pat); err == nil {
		k = "cidr"
	} else if strings.HasPrefix(pat, "*.") {
		k = "suffix"
	}
	return act, k, pat, true
}

func stripInlineComment(line string) string {
	trimmed := strings.TrimLeft(line, " \t")
	if strings.HasPrefix(trimmed, "#") {
		return ""
	}
	for i := 1; i < len(line); i++ {
		if line[i] == '#' && (line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func (s *Server) handleSetRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Pattern string `json:"pattern"`
		Action  string `json:"action"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action != "direct" && action != "upstream" && action != "block" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be direct, upstream, or block"})
		return
	}
	if hasControlCharsOrSpaces(req.Pattern) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid pattern: whitespace and control characters are disallowed"})
		return
	}
	pattern := rules.NormalizeHost(req.Pattern)
	if pattern == "" || strings.Contains(pattern, "#") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid rule pattern"})
		return
	}
	// Validate rule line strictly via rules.Parse before touching rules.txt.
	candidateLine := action + " " + pattern
	if _, err := rules.Parse([]byte(candidateLine+"\n"), rules.ActionDirect, nil); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.rulesMu.Lock()
	defer s.rulesMu.Unlock()

	info, err := os.Stat(s.opts.RulesPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot read rules file"})
		return
	}
	if info.Size() > maxRulesFileBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "rules file exceeds 4 MiB limit"})
		return
	}
	data, err := os.ReadFile(s.opts.RulesPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot read rules file"})
		return
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	rawLines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}

	replaced := false
	nextLines := make([]string, 0, len(rawLines)+1)
	for _, raw := range rawLines {
		if _, _, pat, ok := parseSingleRuleLine(raw); ok && pat == pattern {
			if !replaced {
				nextLines = append(nextLines, candidateLine)
				replaced = true
			}
			continue
		}
		nextLines = append(nextLines, raw)
	}
	if !replaced {
		nextLines = append(nextLines, candidateLine)
	}
	nextBytes := []byte(strings.Join(nextLines, "\n") + "\n")
	if len(nextBytes) > maxRulesFileBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "updated rules file exceeds 4 MiB limit"})
		return
	}
	if _, err := rules.Parse(nextBytes, rules.Action(s.opts.Config.Rules.DefaultAction), nil); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := config.WriteFileAtomic(s.opts.RulesPath, nextBytes, 0o600); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save rules file"})
		return
	}
	if err := s.opts.Router.ReloadRules(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rules saved but reload failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"pattern":  pattern,
		"action":   action,
		"replaced": replaced,
	})
}

func hasControlCharsOrSpaces(s string) bool {
	if s == "" {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

type publicPeerView struct {
	Name      string `json:"name"`
	IP        string `json:"ip"`
	PublicKey string `json:"public_key"`
	HasPSK    bool   `json:"has_psk"`
	CreatedAt string `json:"created_at"`
	Revoked   bool   `json:"revoked"`
	RevokedAt string `json:"revoked_at,omitempty"`
}

func toPublicPeerView(p peers.Peer) publicPeerView {
	return publicPeerView{
		Name:      p.Name,
		IP:        p.IP,
		PublicKey: p.PublicKey,
		HasPSK:    p.PresharedKey != "",
		CreatedAt: p.CreatedAt,
		Revoked:   p.Revoked,
		RevokedAt: p.RevokedAt,
	}
}

func (s *Server) handleGetPeers(w http.ResponseWriter, r *http.Request) {
	if s.opts.Peers == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"wg_enabled":  s.opts.WGEnabled,
			"tunnel_cidr": s.opts.Config.WG.TunnelCIDR,
			"peers":       []publicPeerView{},
		})
		return
	}
	_, _ = s.opts.Peers.ReloadIfChanged()
	list := s.opts.Peers.List()
	views := make([]publicPeerView, 0, len(list))
	for _, p := range list {
		views = append(views, toPublicPeerView(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"wg_enabled":  s.opts.WGEnabled,
		"server_ip":   s.opts.Peers.ServerIP().String(),
		"tunnel_cidr": s.opts.Peers.Prefix().String(),
		"peers":       views,
	})
}

func (s *Server) handleCreatePeer(w http.ResponseWriter, r *http.Request) {
	if s.opts.Peers == nil || strings.TrimSpace(s.opts.ServerKeyPath) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "peer management is not configured"})
		return
	}
	var req struct {
		Name       string `json:"name"`
		Endpoint   string `json:"endpoint"`
		DNS        string `json:"dns"`
		AllowedIPs string `json:"allowed_ips"`
		PSK        *bool  `json:"psk"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if err := peers.ValidateName(req.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	withPSK := true
	if req.PSK != nil {
		withPSK = *req.PSK
	}
	dnsVal := strings.TrimSpace(req.DNS)
	if dnsVal == "" {
		dnsVal = s.opts.Peers.ServerIP().String()
	}
	allowedIPs := strings.TrimSpace(req.AllowedIPs)
	if allowedIPs == "" {
		allowedIPs = "0.0.0.0/0"
	}

	_, serverPub, _, err := peers.LoadOrCreateServerPrivateKey(s.opts.ServerKeyPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load server public key"})
		return
	}

	// Pre-validate client config fields before mutating peers.json.
	samplePriv, _, err := peers.GenerateKeyPair()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "key generation failed"})
		return
	}
	if _, err := peers.RenderClientConfig(peers.ClientConfig{
		PrivateKey:          samplePriv,
		Address:             s.opts.Peers.ServerIP().String() + "/32",
		DNS:                 dnsVal,
		MTU:                 s.opts.Config.WG.MTU,
		ServerPublicKey:     serverPub,
		Endpoint:            req.Endpoint,
		AllowedIPs:          allowedIPs,
		PersistentKeepalive: 25,
	}); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	p, clientPriv, err := s.opts.Peers.Add(req.Name, withPSK)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, peers.ErrPeerExists) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	confText, err := peers.RenderClientConfig(peers.ClientConfig{
		PrivateKey:          clientPriv,
		Address:             p.IP,
		DNS:                 dnsVal,
		MTU:                 s.opts.Config.WG.MTU,
		ServerPublicKey:     serverPub,
		PresharedKey:        p.PresharedKey,
		Endpoint:            req.Endpoint,
		AllowedIPs:          allowedIPs,
		PersistentKeepalive: 25,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to render client config"})
		return
	}
	pngBytes, err := qrcode.Encode(confText, qrcode.Medium, 256)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate QR code"})
		return
	}
	if s.opts.OnPeerChange != nil {
		if err := s.opts.OnPeerChange(); err != nil && s.opts.LogError != nil {
			s.opts.LogError(fmt.Sprintf("webui wg sync after peer add failed: %v", err))
		}
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"peer":        toPublicPeerView(p),
		"config":      confText,
		"qr_data_url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes),
		"notice":      "Client PrivateKey is shown once and is not stored on the server.",
	})
}

func (s *Server) handleRevokePeer(w http.ResponseWriter, r *http.Request) {
	if s.opts.Peers == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "peer management is not configured"})
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	p, err := s.opts.Peers.Revoke(req.Name)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, peers.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	if s.opts.OnPeerChange != nil {
		if err := s.opts.OnPeerChange(); err != nil && s.opts.LogError != nil {
			s.opts.LogError(fmt.Sprintf("webui wg sync after peer revoke failed: %v", err))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"peer": toPublicPeerView(p),
	})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	ct := r.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || mediaType != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unexpected trailing JSON data"})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
