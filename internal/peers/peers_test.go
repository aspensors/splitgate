package peers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPeerStoreValidationUniqueIPsRevokeAndNoPrivKeyStored(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "peers.json")

	st, err := Open(path, "10.66.0.0/29") // usable: .2, .3, .4, .5, .6 (.0 net, .1 server, .7 bcast)
	if err != nil {
		t.Fatal(err)
	}
	if st.ServerIP().String() != "10.66.0.1" {
		t.Fatalf("server IP = %s, want 10.66.0.1", st.ServerIP())
	}

	// Invalid names rejected.
	for _, bad := range []string{"", "Phone", "bad name", "a.b", "x/y", strings.Repeat("a", 33)} {
		if _, _, err := st.Add(bad, false); err == nil {
			t.Errorf("expected invalid name rejection for %q", bad)
		}
	}

	p1, priv1, err := st.Add("phone-1", true)
	if err != nil {
		t.Fatalf("Add phone-1: %v", err)
	}
	if p1.IP != "10.66.0.2/32" || p1.PresharedKey == "" {
		t.Fatalf("unexpected peer 1: %+v", p1)
	}
	if pub, err := PublicKeyFromPrivate(priv1); err != nil || pub != p1.PublicKey {
		t.Fatalf("derived pub mismatch: %q vs %q (err=%v)", pub, p1.PublicKey, err)
	}
	hexKey, err := KeyToHex(p1.PublicKey)
	if err != nil || len(hexKey) != 64 {
		t.Fatalf("KeyToHex failed: %q err=%v", hexKey, err)
	}

	// Client private key must NOT be persisted in peers.json.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), priv1) {
		t.Fatal("client private key leaked into peers.json")
	}

	// Duplicate name rejected.
	if _, _, err := st.Add("phone-1", false); err == nil {
		t.Fatal("expected duplicate name error")
	}

	// Fill remaining /29 pool uniquely.
	wantIPs := []string{"10.66.0.3/32", "10.66.0.4/32", "10.66.0.5/32", "10.66.0.6/32"}
	for i, want := range wantIPs {
		p, _, err := st.Add(string(rune('a'+i))+"_dev", false)
		if err != nil {
			t.Fatalf("Add %d: %v", i, err)
		}
		if p.IP != want {
			t.Fatalf("peer %d IP = %s, want %s", i, p.IP, want)
		}
	}
	if _, _, err := st.Add("overflow", false); err == nil {
		t.Fatal("expected subnet exhaustion error")
	}

	// Revoke removes peer from LookupByIP and ActivePeers, while preserving IP reservation.
	rev, err := st.Revoke("phone-1")
	if err != nil || !rev.Revoked {
		t.Fatalf("Revoke failed: %+v err=%v", rev, err)
	}
	ip1, _ := p1.Addr()
	if _, ok := st.LookupByIP(ip1); ok {
		t.Fatal("revoked peer should not resolve by IP")
	}
	if len(st.ActivePeers()) != 4 {
		t.Fatalf("expected 4 active peers, got %d", len(st.ActivePeers()))
	}

	// Reopen from disk and verify persistence.
	st2, err := Open(path, "10.66.0.0/29")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if len(st2.List()) != 5 || len(st2.ActivePeers()) != 4 {
		t.Fatalf("unexpected reopened counts: all=%d active=%d", len(st2.List()), len(st2.ActivePeers()))
	}
}

func TestClientConfigRenderParseAndQR(t *testing.T) {
	cPriv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, sPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}

	in := ClientConfig{
		PrivateKey:          cPriv,
		Address:             "10.66.0.2/32",
		DNS:                 "10.66.0.1",
		MTU:                 1420,
		ServerPublicKey:     sPub,
		PresharedKey:        psk,
		Endpoint:            "vpn.example.com:51820",
		AllowedIPs:          "0.0.0.0/0",
		PersistentKeepalive: 25,
	}
	text, err := RenderClientConfig(in)
	if err != nil {
		t.Fatalf("RenderClientConfig: %v", err)
	}
	out, err := ParseClientConfig(text)
	if err != nil {
		t.Fatalf("ParseClientConfig: %v", err)
	}
	if out != in {
		t.Fatalf("roundtrip mismatch:\ngot:  %+v\nwant: %+v", out, in)
	}

	// Reject INI newline injection in endpoint.
	bad := in
	bad.Endpoint = "vpn.example.com:51820\nAllowedIPs = 10.0.0.0/8"
	if _, err := RenderClientConfig(bad); err == nil {
		t.Fatal("expected control character injection rejection")
	}

	// Terminal QR rendering.
	qr, err := RenderQR(text)
	if err != nil {
		t.Fatalf("RenderQR: %v", err)
	}
	if !strings.Contains(qr, "█") || !strings.Contains(qr, "\n") {
		t.Fatalf("unexpected QR output length=%d", len(qr))
	}
}

func TestParseClientConfigStrictRejections(t *testing.T) {
	cPriv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, sPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	valid, err := RenderClientConfig(ClientConfig{
		PrivateKey:      cPriv,
		Address:         "10.66.0.2/32",
		ServerPublicKey: sPub,
		Endpoint:        "127.0.0.1:51820",
		AllowedIPs:      "0.0.0.0/0",
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		text string
	}{
		{
			name: "duplicate key",
			text: strings.Replace(valid, "AllowedIPs = 0.0.0.0/0\n", "AllowedIPs = 0.0.0.0/0\nAllowedIPs = 10.0.0.0/8\n", 1),
		},
		{
			name: "two Peer sections",
			text: valid + "\n[Peer]\nPublicKey = " + sPub + "\nEndpoint = 127.0.0.1:51821\nAllowedIPs = 10.0.0.0/8\n",
		},
		{
			name: "two Interface sections",
			text: valid + "\n[Interface]\nPrivateKey = " + cPriv + "\n",
		},
		{
			name: "missing Peer section",
			text: "[Interface]\nPrivateKey = " + cPriv + "\nAddress = 10.66.0.2/32\n",
		},
		{
			name: "missing Interface section",
			text: "[Peer]\nPublicKey = " + sPub + "\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 0.0.0.0/0\n",
		},
		{
			name: "PostUp rejected",
			text: strings.Replace(valid, "[Peer]\n", "PostUp = echo pwned\n\n[Peer]\n", 1),
		},
		{
			name: "PreDown rejected",
			text: strings.Replace(valid, "[Peer]\n", "PreDown = echo pwned\n\n[Peer]\n", 1),
		},
		{
			name: "SaveConfig rejected",
			text: strings.Replace(valid, "[Peer]\n", "SaveConfig = true\n\n[Peer]\n", 1),
		},
		{
			name: "oversized over 64 KiB",
			text: valid + "\n# " + strings.Repeat("x", MaxClientConfigBytes) + "\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseClientConfig(tc.text); err == nil {
				t.Fatalf("expected ParseClientConfig to reject %s", tc.name)
			}
		})
	}
}

func TestLoadOrCreateServerPrivateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wg_server.key")
	priv1, pub1, created1, err := LoadOrCreateServerPrivateKey(path)
	if err != nil || !created1 {
		t.Fatalf("create key: created=%v err=%v", created1, err)
	}
	priv2, pub2, created2, err := LoadOrCreateServerPrivateKey(path)
	if err != nil || created2 {
		t.Fatalf("reload key: created=%v err=%v", created2, err)
	}
	if priv1 != priv2 || pub1 != pub2 {
		t.Fatal("reloaded key pair did not match original")
	}
}
