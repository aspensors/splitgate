package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveLoadRoundTripAndRedaction(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	cfg := DefaultConfig()
	cfg.Upstream.Type = "socks5"
	cfg.Upstream.Address = "127.0.0.1:1081"
	cfg.Upstream.Username = "alice"
	cfg.Upstream.Password = "super-secret"
	cfg.Listen.Auth.Username = "proxyuser"
	cfg.Listen.Auth.Password = "proxy-secret"

	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, _, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Rules.File != filepath.Join(dir, DefaultRulesFile) {
		t.Fatalf("unexpected resolved rules path: %s", loaded.Rules.File)
	}
	if loaded.Storage.DBPath != filepath.Join(dir, DefaultDBFile) {
		t.Fatalf("unexpected resolved db path: %s", loaded.Storage.DBPath)
	}
	if loaded.Upstream.ResolvedPassword() != "super-secret" {
		t.Fatalf("upstream password not resolved")
	}
	red := loaded.Redacted()
	if red.Upstream.Password != "***" || red.Upstream.ResolvedPassword() != "" {
		t.Fatalf("upstream secret not redacted: %+v", red.Upstream)
	}
	if red.Listen.Auth.Password != "***" || red.Listen.Auth.ResolvedPassword() != "" {
		t.Fatalf("listen auth secret not redacted: %+v", red.Listen.Auth)
	}
}

func TestLoadHandlesBOMAndRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	bomPath := filepath.Join(dir, "bom.json")
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"rules":{"default_action":"direct"}}`)...)
	if err := os.WriteFile(bomPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(bomPath); err != nil {
		t.Fatalf("expected BOM config to load, got: %v", err)
	}

	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"unknown_key": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(badPath); err == nil {
		t.Fatal("expected unknown field error")
	}
}

func TestValidateRejectsUnsafeNonLoopbackAndMissingUpstream(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Listen.SOCKS5 = "0.0.0.0:1080"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("expected non-loopback rejection, got: %v", err)
	}

	cfg.Listen.AllowNonLoopback = true
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "username and password") {
		t.Fatalf("expected auth requirement for non-loopback, got: %v", err)
	}

	cfg2 := DefaultConfig()
	cfg2.Rules.DefaultAction = "upstream"
	if err := cfg2.Validate(); err == nil || !strings.Contains(err.Error(), "upstream.type") {
		t.Fatalf("expected missing upstream error, got: %v", err)
	}
}

func TestLoadResolvesPasswordEnv(t *testing.T) {
	t.Setenv("SPLITGATE_TEST_UP_PASS", "env-secret-123")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	content := `{
		"upstream": {
			"type": "http",
			"address": "127.0.0.1:8081",
			"username": "u",
			"password_env": "SPLITGATE_TEST_UP_PASS"
		}
	}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, _, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Upstream.ResolvedPassword() != "env-secret-123" {
		t.Fatalf("expected env secret, got %q", loaded.Upstream.ResolvedPassword())
	}

	t.Setenv("SPLITGATE_TEST_UP_PASS", "")
	if _, _, err := Load(path); err == nil {
		t.Fatal("expected error for empty password_env")
	}
}

func TestWGConfigDefaultsAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.WG.Enabled {
		t.Fatal("wg must be disabled by default")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config validate: %v", err)
	}
	cfg.WG.TunnelCIDR = "fd00::/64"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected IPv6 tunnel_cidr rejection in Stage 2A")
	}
	cfg.WG.TunnelCIDR = DefaultWGTunnelCIDR
	cfg.WG.MTU = 1000
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected out-of-range mtu rejection")
	}
	cfg.WG.MTU = DefaultWGMTU
	cfg.WG.Enabled = true
	cfg.WG.ListenAddr = "0.0.0.0:0"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected port 0 listen_addr rejection when wg.enabled=true")
	}
}

func TestUpstreamWireGuardConfigValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	content := `{
		"upstream": {
			"type": "wireguard",
			"wg_config_file": "upstream.conf"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, _, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("expected wireguard upstream without address to load, got: %v", err)
	}
	wantWG := filepath.Join(dir, "upstream.conf")
	if loaded.Upstream.WGConfigFile != wantWG {
		t.Fatalf("resolved wg_config_file = %q, want %q", loaded.Upstream.WGConfigFile, wantWG)
	}

	// Missing wg_config_file fails validation.
	badWG := DefaultConfig()
	badWG.Upstream.Type = "wireguard"
	if err := badWG.Validate(); err == nil || !strings.Contains(err.Error(), "wg_config_file") {
		t.Fatalf("expected missing wg_config_file error, got: %v", err)
	}

	// socks5/http still require upstream.address and do not require wg_config_file.
	badSOCKS := DefaultConfig()
	badSOCKS.Upstream.Type = "socks5"
	badSOCKS.Upstream.WGConfigFile = "upstream.conf"
	if err := badSOCKS.Validate(); err == nil || !strings.Contains(err.Error(), "upstream.address") {
		t.Fatalf("expected socks5 address error, got: %v", err)
	}

	// webui defaults disabled and strictly loopback-only.
	if loaded.WebUI.Enabled || loaded.WebUI.ListenAddr != DefaultWebUIAddr {
		t.Fatalf("unexpected webui defaults: %+v", loaded.WebUI)
	}
	badWebUI := DefaultConfig()
	badWebUI.WebUI.Enabled = true
	badWebUI.WebUI.ListenAddr = "0.0.0.0:8090"
	if err := badWebUI.Validate(); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected non-loopback webui rejection, got: %v", err)
	}
}

func TestWGPeersFileDefaultsRelativeAndAbsolute(t *testing.T) {
	dir := t.TempDir()

	// 1. Old config without wg.peers_file stays backward-compatible and defaults to <dir>/peers.json.
	oldPath := filepath.Join(dir, "old.json")
	if err := os.WriteFile(oldPath, []byte(`{"wg":{"enabled":false}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	oldCfg, _, err := Load(oldPath)
	if err != nil {
		t.Fatalf("load old config: %v", err)
	}
	wantDefault := filepath.Join(dir, DefaultWGPeersFile)
	if oldCfg.WG.PeersFile != wantDefault {
		t.Fatalf("default wg.peers_file = %q, want %q", oldCfg.WG.PeersFile, wantDefault)
	}

	// 2. Custom relative path resolves relative to config.json directory.
	relPath := filepath.Join(dir, "rel.json")
	if err := os.WriteFile(relPath, []byte(`{"wg":{"peers_file":"state/custom-peers.json"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	relCfg, _, err := Load(relPath)
	if err != nil {
		t.Fatalf("load relative peers_file config: %v", err)
	}
	wantRel := filepath.Join(dir, "state", "custom-peers.json")
	if relCfg.WG.PeersFile != wantRel {
		t.Fatalf("relative wg.peers_file = %q, want %q", relCfg.WG.PeersFile, wantRel)
	}

	// 3. Custom absolute path is preserved verbatim.
	absDir := t.TempDir()
	absPeers := filepath.Join(absDir, "peers.json")
	absCfgPath := filepath.Join(dir, "abs.json")
	cfg := DefaultConfig()
	cfg.WG.PeersFile = absPeers
	if err := Save(absCfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	absCfg, _, err := Load(absCfgPath)
	if err != nil {
		t.Fatalf("load absolute peers_file config: %v", err)
	}
	if absCfg.WG.PeersFile != absPeers {
		t.Fatalf("absolute wg.peers_file = %q, want %q", absCfg.WG.PeersFile, absPeers)
	}
}
