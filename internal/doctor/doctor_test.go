package doctor

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aspensors/splitgate/internal/config"
	"github.com/aspensors/splitgate/internal/peers"
)

func findCheck(rep *Report, name string) (CheckResult, bool) {
	for _, c := range rep.Checks {
		if c.Name == name {
			return c, true
		}
	}
	return CheckResult{}, false
}

func TestDoctorValidStage1Config(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	rulesPath := filepath.Join(dir, "rules.txt")

	cfg := config.DefaultConfig()
	cfg.Listen.SOCKS5 = "127.0.0.1:0"
	cfg.Listen.HTTP = "127.0.0.1:0"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesPath, []byte("direct example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := Run(context.Background(), cfgPath)
	if rep.HasFail {
		t.Fatalf("expected valid Stage 1 config without failures, got: %+v", rep.Checks)
	}
	if chk, ok := findCheck(rep, "sqlite"); !ok || chk.Status != StatusOK || !strings.Contains(chk.Message, "first run") {
		t.Fatalf("expected sqlite ok first-run check, got: %+v", chk)
	}
	if _, err := os.Stat(filepath.Join(dir, "splitgate.db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("doctor must not create splitgate.db when missing, stat err=%v", err)
	}
}

func TestDoctorChecksWebUIPortWhenNonZero(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	rulesPath := filepath.Join(dir, "rules.txt")
	if err := os.WriteFile(rulesPath, []byte("direct example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Listen.SOCKS5 = "127.0.0.1:0"
	cfg.Listen.HTTP = "127.0.0.1:0"
	cfg.WebUI.Enabled = true
	cfg.WebUI.ListenAddr = ln.Addr().String()
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	rep := Run(context.Background(), cfgPath)
	if chk, ok := findCheck(rep, "port.webui"); !ok || chk.Status != StatusWarn {
		t.Fatalf("expected port.webui WARN on occupied port, got: %+v ok=%v", chk, ok)
	}
}

func TestDoctorWarnsOnWGUpstreamWithoutDNS(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	rulesPath := filepath.Join(dir, "rules.txt")
	wgConfPath := filepath.Join(dir, "wg_up.conf")

	cPriv, _, err := peers.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, sPub, err := peers.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	confText, err := peers.RenderClientConfig(peers.ClientConfig{
		PrivateKey:      cPriv,
		Address:         "10.66.0.2/32",
		ServerPublicKey: sPub,
		Endpoint:        "127.0.0.1:51820",
		AllowedIPs:      "0.0.0.0/0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wgConfPath, []byte(confText), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesPath, []byte("upstream example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Listen.SOCKS5 = "127.0.0.1:0"
	cfg.Listen.HTTP = "127.0.0.1:0"
	cfg.Upstream.Type = "wireguard"
	cfg.Upstream.WGConfigFile = "wg_up.conf"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	rep := Run(context.Background(), cfgPath)
	if rep.HasFail {
		t.Fatalf("expected no hard fail for WG upstream without DNS, got: %+v", rep.Checks)
	}
	if chk, ok := findCheck(rep, "upstream.dns"); !ok || chk.Status != StatusWarn {
		t.Fatalf("expected upstream.dns WARN, got: %+v ok=%v", chk, ok)
	}
}

func TestDoctorFailsOnBrokenRules(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	rulesPath := filepath.Join(dir, "rules.txt")

	cfg := config.DefaultConfig()
	cfg.Listen.SOCKS5 = "127.0.0.1:0"
	cfg.Listen.HTTP = "127.0.0.1:0"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesPath, []byte("invalid-rule-syntax\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := Run(context.Background(), cfgPath)
	if !rep.HasFail {
		t.Fatalf("expected HasFail=true on broken rules.txt, got: %+v", rep.Checks)
	}
	if chk, ok := findCheck(rep, "rules"); !ok || chk.Status != StatusFail {
		t.Fatalf("expected rules FAIL, got: %+v ok=%v", chk, ok)
	}
}

func TestDoctorHandlesMissingOrSeparatePeersFile(t *testing.T) {
	cfgDir := t.TempDir()
	stateDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.json")
	rulesPath := filepath.Join(cfgDir, "rules.txt")
	customPeers := filepath.Join(stateDir, "peers.json")

	if err := os.WriteFile(rulesPath, []byte("direct example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Listen.SOCKS5 = "127.0.0.1:0"
	cfg.Listen.HTTP = "127.0.0.1:0"
	cfg.WG.PeersFile = customPeers
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	// Missing custom peers_file should not fail or create the file.
	repMissing := Run(context.Background(), cfgPath)
	if repMissing.HasFail {
		t.Fatalf("expected no fail when wg.peers_file is missing, got: %+v", repMissing.Checks)
	}
	if _, err := os.Stat(customPeers); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("doctor must not create wg.peers_file when missing, err=%v", err)
	}

	// Existing custom peers_file in separate directory should also pass without fail.
	if err := os.WriteFile(customPeers, []byte(`{"peers":[]}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repExists := Run(context.Background(), cfgPath)
	if repExists.HasFail {
		t.Fatalf("expected no fail when wg.peers_file exists in separate dir, got: %+v", repExists.Checks)
	}
}
