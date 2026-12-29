package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aspensors/splitgate/internal/config"
	"github.com/aspensors/splitgate/internal/doctor"
	"github.com/aspensors/splitgate/internal/inbound/proxy"
	"github.com/aspensors/splitgate/internal/inbound/wg"
	"github.com/aspensors/splitgate/internal/inspect"
	"github.com/aspensors/splitgate/internal/meter"
	"github.com/aspensors/splitgate/internal/outbound"
	"github.com/aspensors/splitgate/internal/peers"
	"github.com/aspensors/splitgate/internal/router"
	"github.com/aspensors/splitgate/internal/rules"
	"github.com/aspensors/splitgate/internal/store"
	"github.com/aspensors/splitgate/internal/webui"
)

var version = "0.1.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "status":
		return cmdStatus(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "peer":
		return cmdPeer(args[1:], stdout, stderr)
	case "doctor":
		return cmdDoctor(args[1:], stdout, stderr)
	case "version", "-version", "--version":
		_, _ = fmt.Fprintf(stdout, "splitgate %s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "SplitGate — local split-tunnel gateway and traffic quota monitor")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  splitgate init   [--config PATH] [--force]")
	_, _ = fmt.Fprintln(w, "  splitgate run    [--config PATH]")
	_, _ = fmt.Fprintln(w, "  splitgate status [--config PATH] [--top N] [--json]")
	_, _ = fmt.Fprintln(w, "  splitgate check  [--config PATH] [--json] <domain-or-ip>")
	_, _ = fmt.Fprintln(w, "  splitgate peer   add <name> [--config PATH] --endpoint HOST:PORT [--dns IP] [--allowed-ips CIDRS] [--qr] [--out FILE]")
	_, _ = fmt.Fprintln(w, "  splitgate peer   list [--config PATH] [--json]")
	_, _ = fmt.Fprintln(w, "  splitgate peer   revoke <name> [--config PATH]")
	_, _ = fmt.Fprintln(w, "  splitgate doctor [--config PATH] [--json]")
	_, _ = fmt.Fprintln(w, "  splitgate version")
}

func resolveConfigPath(flagVal string) (string, error) {
	if strings.TrimSpace(flagVal) != "" {
		return filepath.Abs(flagVal)
	}
	return config.DefaultConfigPath()
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgFlag := fs.String("config", "", "path to config.json")
	force := fs.Bool("force", false, "overwrite existing config.json and rules.txt")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfgPath, err := resolveConfigPath(*cfgFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	dir := filepath.Dir(cfgPath)
	rulesPath := filepath.Join(dir, config.DefaultRulesFile)

	if !*force {
		if _, err := os.Stat(cfgPath); err == nil {
			_, _ = fmt.Fprintf(stderr, "error: %s already exists (pass --force to overwrite)\n", cfgPath)
			return 1
		}
		if _, err := os.Stat(rulesPath); err == nil {
			_, _ = fmt.Fprintf(stderr, "error: %s already exists (pass --force to overwrite)\n", rulesPath)
			return 1
		}
	}

	cfg := config.DefaultConfig()
	if err := config.Save(cfgPath, cfg); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: save config: %v\n", err)
		return 1
	}
	if err := config.WriteFileAtomic(rulesPath, []byte(rules.DefaultRulesTemplate()), 0o600); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: save rules: %v\n", err)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "Created %s\n", cfgPath)
	_, _ = fmt.Fprintf(stdout, "Created %s\n", rulesPath)
	_, _ = fmt.Fprintln(stdout)
	_, _ = fmt.Fprintln(stdout, "Next steps:")
	_, _ = fmt.Fprintf(stdout, "  1. Edit %s to add direct / upstream / block rules.\n", rulesPath)
	_, _ = fmt.Fprintf(stdout, "  2. Run: splitgate run --config %q\n", cfgPath)
	_, _ = fmt.Fprintf(stdout, "  3. Check route: splitgate check --config %q example.com\n", cfgPath)
	_, _ = fmt.Fprintf(stdout, "  4. View quota:  splitgate status --config %q\n", cfgPath)
	return 0
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgFlag := fs.String("config", "", "path to config.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfgPath, err := resolveConfigPath(*cfgFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	cfg, warnings, err := config.Load(cfgPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	logger := log.New(stderr, "splitgate: ", log.LstdFlags)
	for _, w := range warnings {
		logger.Printf("WARN: %s", w)
	}

	guard, err := rules.NewSSRFGuard(cfg.SSRF.AllowPrivateCIDRs)
	if err != nil {
		logger.Printf("error: %v", err)
		return 1
	}
	reloader, err := rules.NewReloader(cfg.Rules.File, rules.Action(cfg.Rules.DefaultAction), guard)
	if err != nil {
		logger.Printf("error: %v", err)
		return 1
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		logger.Printf("error: %v", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	mtr, err := meter.New(ctx, st, meter.Options{
		LimitBytes:     cfg.Quota.MonthlyLimitBytes,
		WarnThresholds: cfg.Quota.WarnThresholds,
		ResetDay:       cfg.Quota.ResetDay,
		AggregateOnly:  cfg.Privacy.AggregateOnly,
		RetentionDays:  cfg.Privacy.RetentionDays,
		FlushInterval:  time.Duration(cfg.Meter.FlushIntervalSeconds) * time.Second,
		OnAlert: func(periodStart string, threshold int, used, limit int64) {
			logger.Printf("QUOTA ALERT [%s]: upstream reached %d%% (%s / %s)", periodStart, threshold, formatBytes(used), formatBytes(limit))
		},
		OnError: func(err error) {
			logger.Printf("meter error: %v", err)
		},
	})
	if err != nil {
		logger.Printf("error: init meter: %v", err)
		return 1
	}

	direct := &outbound.DirectDialer{
		Guard:   guard,
		Timeout: time.Duration(cfg.Upstream.TimeoutSeconds) * time.Second,
	}
	var up outbound.Dialer
	switch cfg.Upstream.Type {
	case "socks5":
		up = &outbound.SOCKS5Dialer{
			Address:  cfg.Upstream.Address,
			Username: cfg.Upstream.Username,
			Password: cfg.Upstream.ResolvedPassword(),
			Timeout:  time.Duration(cfg.Upstream.TimeoutSeconds) * time.Second,
		}
	case "http":
		up = &outbound.HTTPConnectDialer{
			Address:  cfg.Upstream.Address,
			Username: cfg.Upstream.Username,
			Password: cfg.Upstream.ResolvedPassword(),
			Timeout:  time.Duration(cfg.Upstream.TimeoutSeconds) * time.Second,
		}
	case "wireguard":
		wgUp, err := outbound.LoadWireGuardDialer(
			ctx,
			cfg.Upstream.WGConfigFile,
			guard,
			time.Duration(cfg.Upstream.TimeoutSeconds)*time.Second,
			func(msg string) { logger.Printf("%s", msg) },
		)
		if err != nil {
			logger.Printf("error: init wireguard upstream: %v", err)
			return 1
		}
		defer func() { _ = wgUp.Close() }()
		up = wgUp
	}

	rtr, err := router.New(router.Options{
		Reloader: reloader,
		Meter:    mtr,
		Direct:   direct,
		Upstream: up,
		HardCap:  cfg.Quota.HardCap,
		OnReload: func(count int, reloadErr error) {
			if reloadErr != nil {
				logger.Printf("rules reload failed (keeping previous rules): %v", reloadErr)
				return
			}
			logger.Printf("rules reloaded (%d rules)", count)
		},
	})
	if err != nil {
		logger.Printf("error: init router: %v", err)
		return 1
	}

	srv, err := proxy.New(proxy.Options{
		SOCKS5Addr: cfg.Listen.SOCKS5,
		HTTPAddr:   cfg.Listen.HTTP,
		Auth: proxy.Auth{
			Username: cfg.Listen.Auth.Username,
			Password: cfg.Listen.Auth.ResolvedPassword(),
		},
		Router:   rtr,
		PeerName: "local",
		LogError: func(msg string) {
			logger.Printf("%s", msg)
		},
	})
	if err != nil {
		logger.Printf("error: init proxy: %v", err)
		return 1
	}
	if err := srv.Start(); err != nil {
		logger.Printf("error: %v", err)
		return 1
	}

	var wgSrv *wg.Server
	var wgPubKey string
	var wgPeerCount int
	var peerStore *peers.Store
	if cfg.WG.Enabled || cfg.WebUI.Enabled {
		peersPath := filepath.Join(filepath.Dir(cfgPath), "peers.json")
		peerStore, err = peers.Open(peersPath, cfg.WG.TunnelCIDR)
		if err != nil {
			logger.Printf("error: open peers store: %v", err)
			return 1
		}
	}
	if cfg.WG.Enabled {
		if w := peers.CheckKeyFilePermissions(cfg.WG.ServerPrivateKeyFile); w != "" {
			logger.Printf("WARN: %s", w)
		}
		privKey, pubKey, created, err := peers.LoadOrCreateServerPrivateKey(cfg.WG.ServerPrivateKeyFile)
		if err != nil {
			logger.Printf("error: init wg key: %v", err)
			return 1
		}
		if created {
			logger.Printf("generated WireGuard server key at %s (pubkey=%s)", cfg.WG.ServerPrivateKeyFile, pubKey)
		}
		wgSrv, err = wg.New(wg.Options{
			ListenAddr:       cfg.WG.ListenAddr,
			ServerPrivateKey: privKey,
			UpstreamDNS:      cfg.WG.UpstreamDNS,
			MTU:              cfg.WG.MTU,
			Peers:            peerStore,
			Router:           rtr,
			DNSCache:         inspect.NewDNSCache(inspect.DNSCacheOptions{}),
			LogError: func(msg string) {
				logger.Printf("%s", msg)
			},
		})
		if err != nil {
			logger.Printf("error: init wg inbound: %v", err)
			return 1
		}
		if err := wgSrv.Start(); err != nil {
			logger.Printf("error: start wg inbound: %v", err)
			return 1
		}
		wgPubKey = pubKey
		wgPeerCount = len(peerStore.ActivePeers())
	}

	var webSrv *webui.Server
	if cfg.WebUI.Enabled {
		webSrv, err = webui.New(webui.Options{
			ListenAddr:    cfg.WebUI.ListenAddr,
			Config:        cfg,
			RulesPath:     cfg.Rules.File,
			Store:         st,
			Meter:         mtr,
			Router:        rtr,
			Peers:         peerStore,
			ServerKeyPath: cfg.WG.ServerPrivateKeyFile,
			WGEnabled:     cfg.WG.Enabled,
			OnPeerChange: func() error {
				if wgSrv != nil {
					return wgSrv.SyncPeers()
				}
				return nil
			},
			LogError: func(msg string) {
				logger.Printf("%s", msg)
			},
		})
		if err != nil {
			logger.Printf("error: init webui: %v", err)
			return 1
		}
		if err := webSrv.Start(); err != nil {
			logger.Printf("error: start webui: %v", err)
			return 1
		}
	}

	logger.Printf("started (version=%s, rules=%d, default=%s, upstream=%s, quota=%s, aggregate_only=%v, wg=%v, webui=%v)",
		version, reloader.Current().Count(), cfg.Rules.DefaultAction, cfg.Upstream.Type, formatBytes(cfg.Quota.MonthlyLimitBytes), cfg.Privacy.AggregateOnly, cfg.WG.Enabled, cfg.WebUI.Enabled)
	if srv.SOCKS5Addr() != "" {
		_, _ = fmt.Fprintf(stdout, "SOCKS5 listening on %s\n", srv.SOCKS5Addr())
	}
	if srv.HTTPAddr() != "" {
		_, _ = fmt.Fprintf(stdout, "HTTP   listening on %s\n", srv.HTTPAddr())
	}
	if wgSrv != nil {
		logger.Printf("wg listening on %s (tunnel=%s, upstream_dns=%s, peers=%d, pubkey=%s)",
			cfg.WG.ListenAddr, cfg.WG.TunnelCIDR, cfg.WG.UpstreamDNS, wgPeerCount, wgPubKey)
		_, _ = fmt.Fprintf(stdout, "WG     listening on %s (pubkey %s)\n", cfg.WG.ListenAddr, wgPubKey)
	}
	if webSrv != nil {
		_, _ = fmt.Fprintf(stdout, "WebUI  URL (one-time token): %s\n", webSrv.BootstrapURL())
	}

	var bgWG sync.WaitGroup
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		mtr.Run(ctx)
	}()
	if wgSrv != nil {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			wgSrv.Serve(ctx)
		}()
	}
	if webSrv != nil {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			webSrv.Serve(ctx)
		}()
	}

	srv.Serve(ctx)
	stop()
	bgWG.Wait()
	logger.Printf("stopped cleanly")
	return 0
}

func cmdStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgFlag := fs.String("config", "", "path to config.json")
	top := fs.Int("top", 15, "number of top domains to display")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfgPath, err := resolveConfigPath(*cfgFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	cfg, warnings, err := config.Load(cfgPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		_, _ = fmt.Fprintf(stderr, "WARN: %s\n", w)
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	startDay, endDay := store.PeriodBounds(now, cfg.Quota.ResetDay)
	today := now.Format("2006-01-02")
	rep, err := st.Summary(context.Background(), startDay, endDay, today, *top)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	var pct float64
	if cfg.Quota.MonthlyLimitBytes > 0 {
		pct = float64(rep.Upstream.Total()) * 100 / float64(cfg.Quota.MonthlyLimitBytes)
	}

	if *asJSON {
		payload := struct {
			*store.SummaryReport
			QuotaLimitBytes int64   `json:"quota_limit_bytes"`
			QuotaPercent    float64 `json:"quota_percent"`
			AggregateOnly   bool    `json:"aggregate_only"`
		}{
			SummaryReport:   rep,
			QuotaLimitBytes: cfg.Quota.MonthlyLimitBytes,
			QuotaPercent:    pct,
			AggregateOnly:   cfg.Privacy.AggregateOnly,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "Billing period: %s .. %s (UTC, exclusive end)\n", rep.PeriodStart, rep.PeriodEnd)
	_, _ = fmt.Fprintf(stdout, "Today (%s):\n", rep.Today)
	_, _ = fmt.Fprintf(stdout, "  direct:   %s (rx %s / tx %s, %d req)\n",
		formatBytes(rep.TodayDirect.Total()), formatBytes(rep.TodayDirect.RXBytes), formatBytes(rep.TodayDirect.TXBytes), rep.TodayDirect.Requests)
	_, _ = fmt.Fprintf(stdout, "  upstream: %s (rx %s / tx %s, %d req)\n",
		formatBytes(rep.TodayUpstream.Total()), formatBytes(rep.TodayUpstream.RXBytes), formatBytes(rep.TodayUpstream.TXBytes), rep.TodayUpstream.Requests)
	_, _ = fmt.Fprintln(stdout)
	_, _ = fmt.Fprintln(stdout, "Current period:")
	_, _ = fmt.Fprintf(stdout, "  direct:   %s (rx %s / tx %s, %d req)\n",
		formatBytes(rep.Direct.Total()), formatBytes(rep.Direct.RXBytes), formatBytes(rep.Direct.TXBytes), rep.Direct.Requests)
	if cfg.Quota.MonthlyLimitBytes > 0 {
		_, _ = fmt.Fprintf(stdout, "  upstream: %s / %s (%.1f%%, rx %s / tx %s, %d req)\n",
			formatBytes(rep.Upstream.Total()), formatBytes(cfg.Quota.MonthlyLimitBytes), pct,
			formatBytes(rep.Upstream.RXBytes), formatBytes(rep.Upstream.TXBytes), rep.Upstream.Requests)
	} else {
		_, _ = fmt.Fprintf(stdout, "  upstream: %s (no limit, rx %s / tx %s, %d req)\n",
			formatBytes(rep.Upstream.Total()), formatBytes(rep.Upstream.RXBytes), formatBytes(rep.Upstream.TXBytes), rep.Upstream.Requests)
	}
	_, _ = fmt.Fprintf(stdout, "  blocked:  %d requests\n", rep.Blocked)
	if len(rep.Peers) > 0 {
		_, _ = fmt.Fprintln(stdout, "\nBy device (peer):")
		for _, p := range rep.Peers {
			_, _ = fmt.Fprintf(stdout, "  %-20s total %10s (direct %10s, upstream %10s, blocked %d)\n",
				p.Peer, formatBytes(p.Total()), formatBytes(p.Direct.Total()), formatBytes(p.Upstream.Total()), p.Blocked)
		}
	}
	if cfg.Privacy.AggregateOnly {
		_, _ = fmt.Fprintln(stdout, "\nTop domains: disabled (privacy.aggregate_only=true)")
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "\nTop %d domains:\n", *top)
	if len(rep.TopDomains) == 0 {
		_, _ = fmt.Fprintln(stdout, "  (no traffic recorded yet)")
		return 0
	}
	for i, d := range rep.TopDomains {
		_, _ = fmt.Fprintf(stdout, "  %2d. %-36s %-8s %10s (%d req)\n",
			i+1, d.Domain, d.Route, formatBytes(d.Total()), d.Requests)
	}
	return 0
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgFlag := fs.String("config", "", "path to config.json")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: splitgate check [--config PATH] [--json] <domain-or-ip>")
		return 2
	}
	target := fs.Arg(0)

	cfgPath, err := resolveConfigPath(*cfgFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	cfg, _, err := config.Load(cfgPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	guard, err := rules.NewSSRFGuard(cfg.SSRF.AllowPrivateCIDRs)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	matcher, err := rules.LoadFile(cfg.Rules.File, rules.Action(cfg.Rules.DefaultAction), guard)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	d := matcher.Decide(target, netip.Addr{})
	if d.Action == rules.ActionUpstream && cfg.Upstream.Type == "none" {
		d = rules.Decision{Action: rules.ActionBlock, Reason: "no_upstream", Rule: d.Rule, Err: errors.New("upstream.type is none")}
	}

	if *asJSON {
		out := struct {
			Target string          `json:"target"`
			Result rules.Decision  `json:"decision"`
			Error  string          `json:"error,omitempty"`
		}{Target: rules.NormalizeHost(target), Result: d}
		if d.Err != nil {
			out.Error = d.Err.Error()
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "Target: %s\n", rules.NormalizeHost(target))
	_, _ = fmt.Fprintf(stdout, "Action: %s\n", d.Action)
	_, _ = fmt.Fprintf(stdout, "Reason: %s\n", d.Reason)
	if d.Rule != nil {
		_, _ = fmt.Fprintf(stdout, "Rule:   line %d (%s): %s %s\n", d.Rule.Line, d.Rule.Kind, d.Rule.Action, d.Rule.Pattern)
	}
	if d.Err != nil {
		_, _ = fmt.Fprintf(stdout, "Detail: %v\n", d.Err)
	}
	return 0
}

func cmdPeer(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: splitgate peer <add|list|revoke> ...")
		return 2
	}
	switch args[0] {
	case "add":
		return cmdPeerAdd(args[1:], stdout, stderr)
	case "list":
		return cmdPeerList(args[1:], stdout, stderr)
	case "revoke":
		return cmdPeerRevoke(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown peer subcommand %q (expected add, list, revoke)\n", args[0])
		return 2
	}
}

// extractPositionalName allows both `<name> --flags` and `--flags <name>`.
func extractPositionalName(args []string, fs *flag.FlagSet) (string, error) {
	var leading string
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leading = args[0]
		rest = args[1:]
	}
	if err := fs.Parse(rest); err != nil {
		return "", err
	}
	if leading != "" {
		if fs.NArg() != 0 {
			return "", fmt.Errorf("unexpected extra arguments: %v", fs.Args())
		}
		return leading, nil
	}
	if fs.NArg() != 1 {
		return "", errors.New("exactly one peer name is required")
	}
	return fs.Arg(0), nil
}

func cmdPeerAdd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("peer add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgFlag := fs.String("config", "", "path to config.json")
	endpoint := fs.String("endpoint", "", "public server WireGuard endpoint (host:port)")
	dnsAddr := fs.String("dns", "", "DNS server IP inside tunnel (default: tunnel server IP)")
	allowedIPs := fs.String("allowed-ips", "0.0.0.0/0", "AllowedIPs for client config")
	withPSK := fs.Bool("psk", true, "generate per-peer preshared key")
	showQR := fs.Bool("qr", false, "render compact QR code in terminal")
	outPath := fs.String("out", "", "write client .conf atomically with 0600 permissions")

	name, err := extractPositionalName(args, fs)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "usage: splitgate peer add <name> [--config PATH] --endpoint HOST:PORT [--dns IP] [--allowed-ips CIDRS] [--psk] [--qr] [--out FILE]\nerror: %v\n", err)
		return 2
	}
	if err := peers.ValidateName(name); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if strings.TrimSpace(*endpoint) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --endpoint HOST:PORT is required (example: --endpoint 203.0.113.10:51820)")
		return 2
	}

	cfgPath, err := resolveConfigPath(*cfgFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	cfg, _, err := config.Load(cfgPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	_, serverPub, _, err := peers.LoadOrCreateServerPrivateKey(cfg.WG.ServerPrivateKeyFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: server key: %v\n", err)
		return 1
	}

	peersPath := filepath.Join(filepath.Dir(cfgPath), "peers.json")
	st, err := peers.Open(peersPath, cfg.WG.TunnelCIDR)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	dnsVal := strings.TrimSpace(*dnsAddr)
	if dnsVal == "" {
		dnsVal = st.ServerIP().String()
	}

	// Validate client config parameters before mutating peers.json so bad flags do not burn an IP/name.
	samplePriv, _, err := peers.GenerateKeyPair()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if _, err := peers.RenderClientConfig(peers.ClientConfig{
		PrivateKey:          samplePriv,
		Address:             st.ServerIP().String() + "/32",
		DNS:                 dnsVal,
		MTU:                 cfg.WG.MTU,
		ServerPublicKey:     serverPub,
		Endpoint:            *endpoint,
		AllowedIPs:          *allowedIPs,
		PersistentKeepalive: 25,
	}); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	p, clientPriv, err := st.Add(name, *withPSK)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	confText, err := peers.RenderClientConfig(peers.ClientConfig{
		PrivateKey:          clientPriv,
		Address:             p.IP,
		DNS:                 dnsVal,
		MTU:                 cfg.WG.MTU,
		ServerPublicKey:     serverPub,
		PresharedKey:        p.PresharedKey,
		Endpoint:            *endpoint,
		AllowedIPs:          *allowedIPs,
		PersistentKeepalive: 25,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if strings.TrimSpace(*outPath) != "" {
		absOut, err := filepath.Abs(*outPath)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if err := config.WriteFileAtomic(absOut, []byte(confText), 0o600); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: write %s: %v\n", absOut, err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Added peer %s (%s)\nWrote client config to %s\n", p.Name, p.IP, absOut)
	} else {
		_, _ = fmt.Fprint(stdout, confText)
	}

	if *showQR {
		qr, err := peers.RenderQR(confText)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout)
		_, _ = fmt.Fprint(stdout, qr)
	}
	_, _ = fmt.Fprintln(stderr, "Note: client PrivateKey is issued once and is NOT stored in peers.json.")
	return 0
}

func cmdPeerList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("peer list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgFlag := fs.String("config", "", "path to config.json")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfgPath, err := resolveConfigPath(*cfgFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	cfg, _, err := config.Load(cfgPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	peersPath := filepath.Join(filepath.Dir(cfgPath), "peers.json")
	st, err := peers.Open(peersPath, cfg.WG.TunnelCIDR)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	list := st.List()
	if *asJSON {
		type publicPeerView struct {
			Name      string `json:"name"`
			IP        string `json:"ip"`
			PublicKey string `json:"public_key"`
			HasPSK    bool   `json:"has_psk"`
			CreatedAt string `json:"created_at"`
			Revoked   bool   `json:"revoked"`
			RevokedAt string `json:"revoked_at,omitempty"`
		}
		views := make([]publicPeerView, 0, len(list))
		for _, p := range list {
			views = append(views, publicPeerView{
				Name:      p.Name,
				IP:        p.IP,
				PublicKey: p.PublicKey,
				HasPSK:    p.PresharedKey != "",
				CreatedAt: p.CreatedAt,
				Revoked:   p.Revoked,
				RevokedAt: p.RevokedAt,
			})
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(views); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}
	if len(list) == 0 {
		_, _ = fmt.Fprintln(stdout, "(no peers configured)")
		return 0
	}
	for _, p := range list {
		state := "active"
		if p.Revoked {
			state = "revoked"
		}
		_, _ = fmt.Fprintf(stdout, "%-20s %-16s %-8s %s  %s\n", p.Name, p.IP, state, p.CreatedAt, p.PublicKey)
	}
	return 0
}

func cmdPeerRevoke(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("peer revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgFlag := fs.String("config", "", "path to config.json")
	name, err := extractPositionalName(args, fs)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "usage: splitgate peer revoke <name> [--config PATH]\nerror: %v\n", err)
		return 2
	}
	cfgPath, err := resolveConfigPath(*cfgFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	cfg, _, err := config.Load(cfgPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	peersPath := filepath.Join(filepath.Dir(cfgPath), "peers.json")
	st, err := peers.Open(peersPath, cfg.WG.TunnelCIDR)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	p, err := st.Revoke(name)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Revoked peer %s (%s). Running server will disconnect it on next peer sync.\n", p.Name, p.IP)
	return 0
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgFlag := fs.String("config", "", "path to config.json")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfgPath, err := resolveConfigPath(*cfgFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rep := doctor.Run(ctx, cfgPath)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
	} else {
		for _, chk := range rep.Checks {
			_, _ = fmt.Fprintf(stdout, "[%-4s] %-26s %s\n", strings.ToUpper(chk.Status), chk.Name, chk.Message)
		}
	}
	if rep.HasFail {
		return 1
	}
	return 0
}

func formatBytes(b int64) string {
	const unit = 1024.0
	if b < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	val := float64(b)
	for _, suffix := range []string{"KiB", "MiB", "GiB", "TiB"} {
		val /= unit
		if val < unit || suffix == "TiB" {
			return fmt.Sprintf("%.2f %s", val, suffix)
		}
	}
	return fmt.Sprintf("%.2f TiB", val)
}
