package outbound

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aspensors/splitgate/internal/peers"
	"github.com/aspensors/splitgate/internal/rules"
)

func TestWireGuardDialerInitSSRFAndCleanClose(t *testing.T) {
	cPriv, _, err := peers.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, sPub, err := peers.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := peers.GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	confText, err := peers.RenderClientConfig(peers.ClientConfig{
		PrivateKey:          cPriv,
		Address:             "10.66.0.2/32",
		DNS:                 "10.66.0.1",
		MTU:                 1420,
		ServerPublicKey:     sPub,
		PresharedKey:        psk,
		Endpoint:            "127.0.0.1:51899", // local endpoint allowed by explicit owner choice
		AllowedIPs:          "0.0.0.0/0",
		PersistentKeepalive: 25,
	})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	confPath := filepath.Join(dir, "upstream.conf")
	if err := os.WriteFile(confPath, []byte(confText), 0o600); err != nil {
		t.Fatal(err)
	}

	guard, err := rules.NewSSRFGuard(nil)
	if err != nil {
		t.Fatal(err)
	}
	var logged strings.Builder
	d, err := LoadWireGuardDialer(context.Background(), confPath, guard, 3*time.Second, func(msg string) {
		logged.WriteString(msg)
	})
	if err != nil {
		t.Fatalf("LoadWireGuardDialer: %v", err)
	}

	// Verify WireGuardDialer satisfies both TCP Dialer and UDPDialer interfaces.
	var _ Dialer = d
	var _ UDPDialer = d
	if !d.HasDNS() {
		t.Fatal("expected HasDNS() == true when DNS is configured")
	}

	// Target private/metadata destinations must still be blocked by SSRFGuard.
	if conn, err := d.DialContext(context.Background(), "127.0.0.1", 80); !errors.Is(err, rules.ErrSSRFBlocked) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("expected SSRF block for TCP 127.0.0.1, got err=%v", err)
	}
	if conn, err := d.DialUDPContext(context.Background(), netip.MustParseAddr("169.254.169.254"), 443); !errors.Is(err, rules.ErrSSRFBlocked) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("expected SSRF block for UDP 169.254.169.254, got err=%v", err)
	}

	// Clean idempotent Close().
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	// Secrets must never appear in logs.
	if strings.Contains(logged.String(), cPriv) || strings.Contains(logged.String(), psk) {
		t.Fatal("secret leaked into WireGuardDialer logs")
	}

	// Config without DNS reports HasDNS() == false and accepts IP literal dials without DNS lookup.
	dNoDNS, err := NewWireGuardDialer(context.Background(), peers.ClientConfig{
		PrivateKey:      cPriv,
		Address:         "10.66.0.3/32",
		ServerPublicKey: sPub,
		Endpoint:        "127.0.0.1:51899",
		AllowedIPs:      "0.0.0.0/0",
	}, guard, 50*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("NewWireGuardDialer without DNS: %v", err)
	}
	defer func() { _ = dNoDNS.Close() }()
	if dNoDNS.HasDNS() {
		t.Fatal("expected HasDNS() == false when DNS is omitted")
	}
	ctxShort, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	_, dialErr := dNoDNS.DialContext(ctxShort, "93.184.216.34", 443)
	if dialErr != nil && strings.Contains(dialErr.Error(), "resolve ") {
		t.Fatalf("IP literal dial should not attempt DNS lookup, got: %v", dialErr)
	}

	// Reject config with PostUp script directive.
	badPath := filepath.Join(dir, "bad.conf")
	badText := strings.Replace(confText, "[Peer]\n", "PostUp = whoami\n\n[Peer]\n", 1)
	if err := os.WriteFile(badPath, []byte(badText), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWireGuardDialer(context.Background(), badPath, guard, 3*time.Second, nil); err == nil {
		t.Fatal("expected PostUp wireguard config rejection")
	}
}
