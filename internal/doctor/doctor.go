package doctor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/aspensors/splitgate/internal/config"
	"github.com/aspensors/splitgate/internal/peers"
	"github.com/aspensors/splitgate/internal/rules"
	"github.com/aspensors/splitgate/internal/store"
)

const (
	StatusOK   = "ok"
	StatusWarn = "warn"
	StatusFail = "fail"
)

// CheckResult describes the outcome of a single diagnostic check.
type CheckResult struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // "ok", "warn", "fail"
	Message string `json:"message"`
}

// Report aggregates all doctor checks and indicates whether any failed.
type Report struct {
	ConfigPath string        `json:"config_path"`
	Checks     []CheckResult `json:"checks"`
	HasFail    bool          `json:"has_fail"`
}

func (r *Report) add(name, status, msg string) {
	r.Checks = append(r.Checks, CheckResult{Name: name, Status: status, Message: msg})
	if status == StatusFail {
		r.HasFail = true
	}
}

// Run executes safe, read-only diagnostics on configPath without leaking secrets.
func Run(ctx context.Context, cfgPath string) *Report {
	rep := &Report{ConfigPath: cfgPath}

	cfg, warnings, err := config.Load(cfgPath)
	if err != nil {
		rep.add("config", StatusFail, fmt.Sprintf("config load failed: %v", err))
		return rep
	}
	rep.add("config", StatusOK, "config.json is valid and secrets resolved")
	for _, w := range warnings {
		rep.add("permissions", StatusWarn, w)
	}
	checkUnixPerm(rep, "permissions.config", cfgPath)
	if cfg.WG.Enabled || fileExists(cfg.WG.ServerPrivateKeyFile) {
		checkUnixPerm(rep, "permissions.wg_server_key", cfg.WG.ServerPrivateKeyFile)
	}
	if fileExists(cfg.WG.PeersFile) {
		checkUnixPerm(rep, "permissions.wg_peers_file", cfg.WG.PeersFile)
	}

	guard, err := rules.NewSSRFGuard(cfg.SSRF.AllowPrivateCIDRs)
	if err != nil {
		rep.add("rules", StatusFail, fmt.Sprintf("invalid ssrf.allow_private_cidrs: %v", err))
	} else {
		m, err := rules.LoadFile(cfg.Rules.File, rules.Action(cfg.Rules.DefaultAction), guard)
		if err != nil {
			rep.add("rules", StatusFail, fmt.Sprintf("rules check failed: %v", err))
		} else {
			rep.add("rules", StatusOK, fmt.Sprintf("%s parsed (%d rule(s), default=%s)", cfg.Rules.File, m.Count(), cfg.Rules.DefaultAction))
		}
	}

	checkTCPPort(rep, "port.socks5", cfg.Listen.SOCKS5)
	checkTCPPort(rep, "port.http", cfg.Listen.HTTP)

	if _, statErr := os.Stat(cfg.Storage.DBPath); errors.Is(statErr, os.ErrNotExist) {
		rep.add("sqlite", StatusOK, fmt.Sprintf("db will be created on first run (%s)", cfg.Storage.DBPath))
	} else if statErr != nil {
		rep.add("sqlite", StatusFail, fmt.Sprintf("stat sqlite failed: %v", statErr))
	} else {
		st, err := store.Open(cfg.Storage.DBPath)
		if err != nil {
			rep.add("sqlite", StatusFail, fmt.Sprintf("open sqlite failed: %v", err))
		} else {
			mode, jerr := st.JournalMode(ctx)
			_ = st.Close()
			if jerr != nil {
				rep.add("sqlite", StatusFail, fmt.Sprintf("journal_mode check failed: %v", jerr))
			} else if mode != "wal" {
				rep.add("sqlite", StatusWarn, fmt.Sprintf("sqlite journal_mode=%s (expected wal)", mode))
			} else {
				rep.add("sqlite", StatusOK, "sqlite opens cleanly with journal_mode=wal")
			}
		}
	}

	checkUpstream(ctx, rep, cfg)

	if cfg.WG.Enabled {
		checkWGInbound(ctx, rep, cfg)
	} else {
		rep.add("wg_inbound", StatusOK, "disabled (wg.enabled=false)")
	}

	if cfg.WebUI.Enabled {
		if config.IsLoopbackAddr(cfg.WebUI.ListenAddr) {
			rep.add("webui", StatusOK, fmt.Sprintf("loopback-only (%s)", cfg.WebUI.ListenAddr))
			if _, portStr, err := net.SplitHostPort(cfg.WebUI.ListenAddr); err == nil {
				if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 {
					checkTCPPort(rep, "port.webui", cfg.WebUI.ListenAddr)
				}
			}
		} else {
			rep.add("webui", StatusFail, fmt.Sprintf("webui.listen_addr %q is not loopback-only", cfg.WebUI.ListenAddr))
		}
	} else {
		rep.add("webui", StatusOK, "disabled (webui.enabled=false)")
	}

	return rep
}

func checkUnixPerm(rep *Report, name, path string) {
	if runtime.GOOS == "windows" || path == "" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if info.Mode().Perm()&0o077 != 0 {
		rep.add(name, StatusWarn, fmt.Sprintf("%s has loose permissions (%04o); chmod 0600 recommended", path, info.Mode().Perm()))
	}
}

func checkTCPPort(rep *Report, name, addr string) {
	if strings.TrimSpace(addr) == "" {
		return
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		rep.add(name, StatusWarn, fmt.Sprintf("%s is already in use (possibly by a running splitgate): %v", addr, err))
		return
	}
	_ = ln.Close()
	rep.add(name, StatusOK, fmt.Sprintf("%s is available", addr))
}

func checkUpstream(ctx context.Context, rep *Report, cfg *config.Config) {
	switch cfg.Upstream.Type {
	case "none":
		rep.add("upstream", StatusOK, "no upstream configured (type=none)")
	case "socks5", "http":
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", cfg.Upstream.Address)
		if err != nil {
			rep.add("upstream", StatusWarn, fmt.Sprintf("%s upstream %s unreachable: %v", cfg.Upstream.Type, cfg.Upstream.Address, err))
			return
		}
		_ = conn.Close()
		rep.add("upstream", StatusOK, fmt.Sprintf("%s upstream %s accepted TCP connection", cfg.Upstream.Type, cfg.Upstream.Address))
	case "wireguard":
		info, err := os.Stat(cfg.Upstream.WGConfigFile)
		if err != nil {
			rep.add("upstream", StatusFail, fmt.Sprintf("stat wg_config_file failed: %v", err))
			return
		}
		if info.Size() > peers.MaxClientConfigBytes {
			rep.add("upstream", StatusFail, fmt.Sprintf("wg_config_file exceeds %d bytes limit", peers.MaxClientConfigBytes))
			return
		}
		data, err := os.ReadFile(cfg.Upstream.WGConfigFile)
		if err != nil {
			rep.add("upstream", StatusFail, fmt.Sprintf("read wg_config_file failed: %v", err))
			return
		}
		wgCfg, err := peers.ParseClientConfig(string(data))
		if err != nil {
			rep.add("upstream", StatusFail, fmt.Sprintf("invalid wg_config_file: %v", err))
			return
		}
		if _, err := peers.RenderClientConfig(wgCfg); err != nil {
			rep.add("upstream", StatusFail, fmt.Sprintf("invalid wg_config_file fields: %v", err))
			return
		}
		checkUnixPerm(rep, "permissions.wg_upstream_config", cfg.Upstream.WGConfigFile)
		rep.add("upstream", StatusOK, "wireguard upstream .conf is valid")

		if strings.TrimSpace(wgCfg.DNS) == "" {
			rep.add("upstream.dns", StatusWarn, "wg_config_file has no DNS = entry; SOCKS5/HTTP proxy hostname lookups via WireGuard upstream require DNS (IP-literal targets still work)")
		}
		if host, _, err := net.SplitHostPort(wgCfg.Endpoint); err == nil {
			if _, parseErr := netip.ParseAddr(host); parseErr != nil {
				rep.add("upstream.endpoint", StatusWarn, fmt.Sprintf("endpoint %q is a hostname (DDNS): resolved once at startup", host))
			}
		}
	}
}

func checkWGInbound(ctx context.Context, rep *Report, cfg *config.Config) {
	pc, err := net.ListenPacket("udp", cfg.WG.ListenAddr)
	if err != nil {
		rep.add("wg_inbound.udp", StatusWarn, fmt.Sprintf("%s UDP bind unavailable (possibly already running splitgate): %v", cfg.WG.ListenAddr, err))
	} else {
		_ = pc.Close()
		rep.add("wg_inbound.udp", StatusOK, fmt.Sprintf("%s UDP port is available", cfg.WG.ListenAddr))
	}

	if host, _, err := net.SplitHostPort(cfg.WG.ListenAddr); err == nil {
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			u := ip.Unmap()
			if u.IsPrivate() || u.IsLoopback() || netip.MustParsePrefix("100.64.0.0/10").Contains(u) {
				rep.add("wg_inbound.nat", StatusWarn, fmt.Sprintf("listen_addr %s is private/loopback/CGNAT; check port forwarding or relay options in docs/TOPOLOGIES.md", host))
			}
		}
	}

	if probeDNS(ctx, cfg.WG.UpstreamDNS) {
		rep.add("wg_inbound.dns", StatusOK, fmt.Sprintf("upstream_dns %s responded to UDP probe", cfg.WG.UpstreamDNS))
	} else {
		rep.add("wg_inbound.dns", StatusWarn, fmt.Sprintf("upstream_dns %s did not respond to UDP probe within 2s", cfg.WG.UpstreamDNS))
	}
}

func probeDNS(ctx context.Context, addr string) bool {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x51a7, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return false
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("."),
		Type:  dnsmessage.TypeNS,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		return false
	}
	query, err := b.Finish()
	if err != nil {
		return false
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return false
	}
	var buf [512]byte
	n, err := conn.Read(buf[:])
	return err == nil && n >= 12
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
