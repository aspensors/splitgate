package peers

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/crypto/curve25519"

	"github.com/aspensors/splitgate/internal/config"
)

const keyLen = 32

// GenerateKeyPair generates a WireGuard Curve25519 key pair using CSPRNG.
func GenerateKeyPair() (privBase64, pubBase64 string, err error) {
	var priv [keyLen]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", fmt.Errorf("read CSPRNG for wireguard key: %w", err)
	}
	// RFC 7748 clamping as required by WireGuard.
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", fmt.Errorf("derive wireguard public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

// GeneratePresharedKey generates a 32-byte WireGuard preshared key using CSPRNG.
func GeneratePresharedKey() (string, error) {
	var psk [keyLen]byte
	if _, err := rand.Read(psk[:]); err != nil {
		return "", fmt.Errorf("read CSPRNG for preshared key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(psk[:]), nil
}

// DecodeKey decodes and validates a standard base64-encoded 32-byte WireGuard key.
func DecodeKey(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("invalid base64 key: %w", err)
	}
	if len(raw) != keyLen {
		return nil, fmt.Errorf("invalid key length %d (expected %d)", len(raw), keyLen)
	}
	return raw, nil
}

// KeyToHex converts a base64 WireGuard key into lowercase hex format for UAPI IpcSet.
func KeyToHex(b64 string) (string, error) {
	raw, err := DecodeKey(b64)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// PublicKeyFromPrivate derives the base64 Curve25519 public key from a base64 private key.
func PublicKeyFromPrivate(privBase64 string) (string, error) {
	priv, err := DecodeKey(privBase64)
	if err != nil {
		return "", fmt.Errorf("invalid private key: %w", err)
	}
	var clamped [keyLen]byte
	copy(clamped[:], priv)
	clamped[0] &= 248
	clamped[31] = (clamped[31] & 127) | 64
	pub, err := curve25519.X25519(clamped[:], curve25519.Basepoint)
	if err != nil {
		return "", fmt.Errorf("derive public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// LoadOrCreateServerPrivateKey reads an existing base64 server private key from path,
// or generates and saves a new CSPRNG key atomically with 0600 permissions (dir 0700).
// The private key is never logged.
func LoadOrCreateServerPrivateKey(path string) (privBase64, pubBase64 string, created bool, err error) {
	if strings.TrimSpace(path) == "" {
		return "", "", false, errors.New("server private key path is empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", "", false, fmt.Errorf("resolve server key path: %w", err)
	}
	info, statErr := os.Stat(absPath)
	if statErr == nil {
		if info.Size() > 1024 {
			return "", "", false, fmt.Errorf("server private key file exceeds 1 KiB (%d bytes)", info.Size())
		}
		data, err := os.ReadFile(absPath)
		if err != nil {
			return "", "", false, fmt.Errorf("read server private key: %w", err)
		}
		priv := strings.TrimSpace(string(data))
		pub, err := PublicKeyFromPrivate(priv)
		if err != nil {
			return "", "", false, fmt.Errorf("invalid server private key file %s: %w", absPath, err)
		}
		return priv, pub, false, nil
	}
	if !errors.Is(statErr, os.ErrNotExist) {
		return "", "", false, fmt.Errorf("stat server private key: %w", statErr)
	}

	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return "", "", false, err
	}
	if err := config.WriteFileAtomic(absPath, []byte(priv+"\n"), 0o600); err != nil {
		return "", "", false, fmt.Errorf("save server private key: %w", err)
	}
	return priv, pub, true, nil
}

// CheckKeyFilePermissions returns a warning on non-Windows OSes if a secret file is group/world accessible.
func CheckKeyFilePermissions(path string) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Sprintf("key file %s has loose permissions (%04o); chmod 0600 recommended", path, info.Mode().Perm())
	}
	return ""
}
