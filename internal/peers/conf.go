package peers

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// ClientConfig contains the values needed to render or parse a standard WireGuard client .conf file.
type ClientConfig struct {
	PrivateKey          string
	Address             string
	DNS                 string
	MTU                 int
	ServerPublicKey     string
	PresharedKey        string
	Endpoint            string
	AllowedIPs          string
	PersistentKeepalive int
}

// RenderClientConfig formats a standard WireGuard INI config with strict validation against injection.
func RenderClientConfig(cfg ClientConfig) (string, error) {
	if _, err := DecodeKey(cfg.PrivateKey); err != nil {
		return "", fmt.Errorf("client private key: %w", err)
	}
	if _, err := DecodeKey(cfg.ServerPublicKey); err != nil {
		return "", fmt.Errorf("server public key: %w", err)
	}
	if cfg.PresharedKey != "" {
		if _, err := DecodeKey(cfg.PresharedKey); err != nil {
			return "", fmt.Errorf("preshared key: %w", err)
		}
	}
	if err := rejectControlChars("address", cfg.Address); err != nil {
		return "", err
	}
	if _, err := netip.ParsePrefix(strings.TrimSpace(cfg.Address)); err != nil {
		return "", fmt.Errorf("client address %q: %w", cfg.Address, err)
	}

	dns := strings.TrimSpace(cfg.DNS)
	if dns != "" {
		if err := rejectControlChars("dns", dns); err != nil {
			return "", err
		}
		for _, tok := range strings.Split(dns, ",") {
			if _, err := netip.ParseAddr(strings.TrimSpace(tok)); err != nil {
				return "", fmt.Errorf("dns address %q: %w", tok, err)
			}
		}
	}

	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		return "", errors.New("endpoint is required (host:port)")
	}
	if err := rejectControlChars("endpoint", endpoint); err != nil {
		return "", err
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("invalid endpoint %q (expected host:port)", endpoint)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid endpoint port in %q", endpoint)
	}

	allowedIPs := strings.TrimSpace(cfg.AllowedIPs)
	if allowedIPs == "" {
		allowedIPs = "0.0.0.0/0"
	}
	if err := rejectControlChars("allowed_ips", allowedIPs); err != nil {
		return "", err
	}
	for _, tok := range strings.Split(allowedIPs, ",") {
		if _, err := netip.ParsePrefix(strings.TrimSpace(tok)); err != nil {
			return "", fmt.Errorf("allowed_ips entry %q: %w", tok, err)
		}
	}

	if cfg.MTU != 0 && (cfg.MTU < 1280 || cfg.MTU > 9000) {
		return "", fmt.Errorf("mtu %d out of range [1280, 9000]", cfg.MTU)
	}
	keepalive := cfg.PersistentKeepalive
	if keepalive < 0 || keepalive > 65535 {
		return "", fmt.Errorf("persistent_keepalive %d out of range [0, 65535]", keepalive)
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", strings.TrimSpace(cfg.PrivateKey))
	fmt.Fprintf(&b, "Address = %s\n", strings.TrimSpace(cfg.Address))
	if dns != "" {
		fmt.Fprintf(&b, "DNS = %s\n", dns)
	}
	if cfg.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", cfg.MTU)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", strings.TrimSpace(cfg.ServerPublicKey))
	if cfg.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", strings.TrimSpace(cfg.PresharedKey))
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", endpoint)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowedIPs)
	if keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", keepalive)
	}
	return b.String(), nil
}

// MaxClientConfigBytes caps parsed WireGuard client .conf files at 64 KiB.
const MaxClientConfigBytes = 64 * 1024

// ParseClientConfig strictly parses a standard WireGuard client .conf INI file back into ClientConfig.
// It enforces a 64 KiB limit, exactly one [Interface] section, exactly one [Peer] section,
// no duplicate keys, and rejects unknown keys (including PostUp/PreDown/SaveConfig).
func ParseClientConfig(text string) (ClientConfig, error) {
	if len(text) > MaxClientConfigBytes {
		return ClientConfig{}, fmt.Errorf("client config exceeds %d bytes limit (%d bytes)", MaxClientConfigBytes, len(text))
	}
	text = strings.TrimPrefix(text, "\xEF\xBB\xBF")

	var cfg ClientConfig
	section := ""
	interfaceCount := 0
	peerCount := 0
	seenKeys := make(map[string]bool)

	for i, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch section {
			case "interface":
				interfaceCount++
				if interfaceCount > 1 {
					return ClientConfig{}, fmt.Errorf("line %d: duplicate [Interface] section", i+1)
				}
			case "peer":
				peerCount++
				if peerCount > 1 {
					return ClientConfig{}, fmt.Errorf("line %d: duplicate [Peer] section", i+1)
				}
			default:
				return ClientConfig{}, fmt.Errorf("line %d: unknown section %q", i+1, section)
			}
			continue
		}
		if section == "" {
			return ClientConfig{}, fmt.Errorf("line %d: field outside section", i+1)
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return ClientConfig{}, fmt.Errorf("line %d: expected key = value", i+1)
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		fullKey := section + "." + key
		if seenKeys[fullKey] {
			return ClientConfig{}, fmt.Errorf("line %d: duplicate key %s", i+1, fullKey)
		}
		seenKeys[fullKey] = true

		switch fullKey {
		case "interface.privatekey":
			cfg.PrivateKey = val
		case "interface.address":
			cfg.Address = val
		case "interface.dns":
			cfg.DNS = val
		case "interface.mtu":
			n, err := strconv.Atoi(val)
			if err != nil {
				return ClientConfig{}, fmt.Errorf("line %d: invalid MTU %q", i+1, val)
			}
			cfg.MTU = n
		case "peer.publickey":
			cfg.ServerPublicKey = val
		case "peer.presharedkey":
			cfg.PresharedKey = val
		case "peer.endpoint":
			cfg.Endpoint = val
		case "peer.allowedips":
			cfg.AllowedIPs = val
		case "peer.persistentkeepalive":
			n, err := strconv.Atoi(val)
			if err != nil {
				return ClientConfig{}, fmt.Errorf("line %d: invalid PersistentKeepalive %q", i+1, val)
			}
			cfg.PersistentKeepalive = n
		default:
			return ClientConfig{}, fmt.Errorf("line %d: unexpected field %s", i+1, fullKey)
		}
	}
	if interfaceCount != 1 {
		return ClientConfig{}, fmt.Errorf("expected exactly one [Interface] section, got %d", interfaceCount)
	}
	if peerCount != 1 {
		return ClientConfig{}, fmt.Errorf("expected exactly one [Peer] section, got %d", peerCount)
	}
	return cfg, nil
}

// RenderQR renders content as a compact UTF-8 half-block QR code suitable for terminals.
// Light modules (including the required quiet zone from go-qrcode) are rendered with solid blocks
// so mobile WireGuard scanners read dark modules cleanly on dark terminals.
func RenderQR(content string) (string, error) {
	q, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", fmt.Errorf("encode QR code: %w", err)
	}
	bmp := q.Bitmap()
	if len(bmp) == 0 {
		return "", errors.New("empty QR bitmap")
	}

	var b strings.Builder
	for y := 0; y < len(bmp); y += 2 {
		for x := 0; x < len(bmp[y]); x++ {
			topDark := bmp[y][x]
			botDark := false // quiet zone padding if bitmap height is odd
			if y+1 < len(bmp) {
				botDark = bmp[y+1][x]
			}
			switch {
			case !topDark && !botDark:
				b.WriteRune('█')
			case !topDark && botDark:
				b.WriteRune('▀')
			case topDark && !botDark:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func rejectControlChars(field, val string) error {
	for i := 0; i < len(val); i++ {
		if val[i] < 0x20 || val[i] == 0x7f {
			return fmt.Errorf("%s contains control character", field)
		}
	}
	return nil
}
