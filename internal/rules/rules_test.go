package rules

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSSRFGuardDefaultsAndAllowlist(t *testing.T) {
	g, err := NewSSRFGuard(nil)
	if err != nil {
		t.Fatal(err)
	}
	blockedHosts := []string{
		"",
		"localhost",
		"LOCALHOST.",
		"sub.localhost",
		"metadata.google.internal",
		"127.0.0.1",
		"127.255.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"10.0.0.5",
		"172.16.0.1",
		"192.168.1.10",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"fe80::1",
		"fe80::1%eth0",
		"fc00::1",
		"224.0.0.1",
		"ff02::1",
	}
	for _, h := range blockedHosts {
		if err := g.CheckHost(h); err == nil {
			t.Errorf("expected SSRF block for %q", h)
		}
	}

	allowedHosts := []string{
		"example.com",
		"1.1.1.1",
		"8.8.8.8",
		"2606:4700:4700::1111",
	}
	for _, h := range allowedHosts {
		if err := g.CheckHost(h); err != nil {
			t.Errorf("unexpected SSRF block for %q: %v", h, err)
		}
	}

	gAllow, err := NewSSRFGuard([]string{"127.0.0.1/32", "192.168.10.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if err := gAllow.CheckHost("127.0.0.1"); err != nil {
		t.Errorf("expected allowlisted loopback IP to pass: %v", err)
	}
	if err := gAllow.CheckHost("192.168.10.42"); err != nil {
		t.Errorf("expected allowlisted LAN IP to pass: %v", err)
	}
	if err := gAllow.CheckHost("169.254.169.254"); err == nil {
		t.Error("expected metadata IP to remain blocked")
	}
}

func TestParseAndPrecedence(t *testing.T) {
	guard, err := NewSSRFGuard(nil)
	if err != nil {
		t.Fatal(err)
	}
	text := "\xEF\xBB\xBF" + `
# Full-line comment
upstream *.example.com  # inline comment
direct api.example.com
block evil.api.example.com
upstream 1.1.1.0/24
direct 8.8.8.8
`
	m, err := Parse([]byte(text), ActionDirect, guard)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	cases := []struct {
		host   string
		ip     string
		action Action
		reason string
	}{
		{"evil.api.example.com", "", ActionBlock, "rule"},
		{"api.example.com", "", ActionDirect, "rule"},
		{"example.com", "", ActionUpstream, "rule"},
		{"sub.example.com", "", ActionUpstream, "rule"},
		{"notexample.com", "", ActionDirect, "default"},
		{"1.1.1.1", "", ActionUpstream, "rule"},
		{"8.8.8.8", "", ActionDirect, "rule"},
		{"", "1.1.1.9", ActionUpstream, "rule"},
		{"127.0.0.1", "", ActionBlock, "ssrf"},
		{"169.254.169.254", "", ActionBlock, "ssrf"},
	}
	for _, tc := range cases {
		var ip netip.Addr
		if tc.ip != "" {
			ip = netip.MustParseAddr(tc.ip)
		}
		d := m.Decide(tc.host, ip)
		if d.Action != tc.action || d.Reason != tc.reason {
			t.Errorf("Decide(%q, %q) = (%s, %s), want (%s, %s)", tc.host, tc.ip, d.Action, d.Reason, tc.action, tc.reason)
		}
	}
}

func TestParseInvalidRules(t *testing.T) {
	bad := []string{
		"allow example.com",
		"direct",
		"direct https://example.com",
		"direct foo*.example.com",
		"direct .example.com",
		"direct 999.0.0.1/24",
		"block fe80::1%eth0",
	}
	for _, line := range bad {
		if _, err := Parse([]byte(line), ActionDirect, nil); err == nil {
			t.Errorf("expected parse error for %q", line)
		}
	}
}

func TestReloaderKeepsPreviousMatcherOnError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.txt")
	if err := os.WriteFile(path, []byte("upstream *.example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rel, err := NewReloader(path, ActionDirect, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := rel.Current().Decide("a.example.org", netip.Addr{}).Action; got != ActionUpstream {
		t.Fatalf("got %s, want upstream", got)
	}

	// Change mtime and size with invalid content.
	future := time.Now().Add(2 * time.Second)
	if err := os.WriteFile(path, []byte("invalid-rule-line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(path, future, future)

	if changed, err := rel.ReloadIfChanged(); err == nil || changed {
		t.Fatalf("expected reload error without swap, got changed=%v err=%v", changed, err)
	}
	if got := rel.Current().Decide("a.example.org", netip.Addr{}).Action; got != ActionUpstream {
		t.Fatalf("previous matcher was lost: got %s", got)
	}

	// Fix rules file and verify swap succeeds.
	future2 := future.Add(2 * time.Second)
	if err := os.WriteFile(path, []byte("block *.example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(path, future2, future2)
	if changed, err := rel.ReloadIfChanged(); err != nil || !changed {
		t.Fatalf("expected successful reload, got changed=%v err=%v", changed, err)
	}
	if got := rel.Current().Decide("a.example.org", netip.Addr{}).Action; got != ActionBlock {
		t.Fatalf("updated matcher not active: got %s", got)
	}
}
