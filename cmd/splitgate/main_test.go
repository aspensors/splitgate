package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIInitCheckStatus(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	var out, errBuf bytes.Buffer
	if code := run([]string{"init", "--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("init failed (%d): %s", code, errBuf.String())
	}
	// Refuses overwrite without --force.
	if code := run([]string{"init", "--config", cfgPath}, &out, &errBuf); code == 0 {
		t.Fatal("expected init to refuse overwriting existing config")
	}

	// Add a direct and block rule.
	rulesPath := filepath.Join(dir, "rules.txt")
	if err := os.WriteFile(rulesPath, []byte("block ads.example.com\ndirect example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--config", cfgPath, "--json", "127.0.0.1"}, &out, &errBuf); code != 0 {
		t.Fatalf("check ssrf failed (%d): %s", code, errBuf.String())
	}
	var chk struct {
		Result struct {
			Action string `json:"action"`
			Reason string `json:"reason"`
		} `json:"decision"`
	}
	if err := json.Unmarshal(out.Bytes(), &chk); err != nil {
		t.Fatalf("decode check JSON: %v (%s)", err, out.String())
	}
	if chk.Result.Action != "block" || chk.Result.Reason != "ssrf" {
		t.Fatalf("unexpected SSRF decision: %+v", chk.Result)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--config", cfgPath, "ads.example.com"}, &out, &errBuf); code != 0 {
		t.Fatalf("check rule failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Action: block") || !strings.Contains(out.String(), "line 1") {
		t.Fatalf("unexpected check output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"status", "--config", cfgPath, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("status failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "quota_limit_bytes") {
		t.Fatalf("unexpected status JSON:\n%s", out.String())
	}

	// Test peer add / list / revoke CLI flow (including name before flags).
	confPath := filepath.Join(dir, "phone.conf")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"peer", "add", "phone-1", "--config", cfgPath, "--endpoint", "203.0.113.10:51820", "--out", confPath, "--qr"}, &out, &errBuf); code != 0 {
		t.Fatalf("peer add failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "10.66.0.2/32") || !strings.Contains(out.String(), "█") {
		t.Fatalf("unexpected peer add output:\n%s", out.String())
	}
	confBytes, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read client conf: %v", err)
	}
	if !strings.Contains(string(confBytes), "[Interface]") || !strings.Contains(string(confBytes), "Endpoint = 203.0.113.10:51820") || !strings.Contains(string(confBytes), "DNS = 10.66.0.1") {
		t.Fatalf("unexpected client conf:\n%s", string(confBytes))
	}

	// Verify peer list never exposes preshared_key.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"peer", "list", "--config", cfgPath, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("peer list failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"name": "phone-1"`) || strings.Contains(out.String(), "preshared_key") {
		t.Fatalf("unexpected peer list JSON:\n%s", out.String())
	}

	// Revoke peer.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"peer", "revoke", "phone-1", "--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("peer revoke failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Revoked peer phone-1") {
		t.Fatalf("unexpected revoke output:\n%s", out.String())
	}

	// Smoke-test splitgate doctor --json.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"doctor", "--config", cfgPath, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("doctor failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"has_fail": false`) {
		t.Fatalf("unexpected doctor JSON:\n%s", out.String())
	}
}

func TestCLIPeerCustomPeersFileSeparateDir(t *testing.T) {
	cfgDir := t.TempDir()
	stateDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.json")
	customPeers := filepath.Join(stateDir, "devices.json")

	var out, errBuf bytes.Buffer
	if code := run([]string{"init", "--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("init failed (%d): %s", code, errBuf.String())
	}

	// Inject custom wg.peers_file pointing to a separate directory.
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(cfgBytes, &raw); err != nil {
		t.Fatal(err)
	}
	wgMap := raw["wg"].(map[string]any)
	wgMap["peers_file"] = customPeers
	updated, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, updated, 0o600); err != nil {
		t.Fatal(err)
	}

	confOut := filepath.Join(stateDir, "tablet.conf")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"peer", "add", "tablet-1", "--config", cfgPath, "--endpoint", "203.0.113.10:51820", "--out", confOut}, &out, &errBuf); code != 0 {
		t.Fatalf("peer add failed (%d): %s", code, errBuf.String())
	}
	if _, err := os.Stat(customPeers); err != nil {
		t.Fatalf("expected custom peers file at %s, stat err=%v", customPeers, err)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "peers.json")); err == nil {
		t.Fatalf("default peers.json should not be created in config dir when wg.peers_file is set")
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"peer", "list", "--config", cfgPath, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("peer list failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"name": "tablet-1"`) {
		t.Fatalf("expected tablet-1 in peer list, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"peer", "revoke", "tablet-1", "--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("peer revoke failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Revoked peer tablet-1") {
		t.Fatalf("unexpected revoke output:\n%s", out.String())
	}
}
