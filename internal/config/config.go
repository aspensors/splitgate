package config

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	// DefaultMonthlyLimitBytes is 50 GiB.
	DefaultMonthlyLimitBytes int64 = 50 * 1024 * 1024 * 1024
	DefaultSOCKS5Addr              = "127.0.0.1:1080"
	DefaultHTTPAddr                = "127.0.0.1:8080"
	DefaultRulesFile               = "rules.txt"
	DefaultDBFile                  = "splitgate.db"
	DefaultTimeoutSeconds          = 15
	DefaultRetentionDays           = 90
	DefaultFlushSeconds            = 10
	DefaultResetDay                = 1
	DefaultWGListenAddr            = "0.0.0.0:51820"
	DefaultWGTunnelCIDR            = "10.66.0.0/24"
	DefaultWGServerKeyFile         = "wg_server.key"
	DefaultWGPeersFile             = "peers.json"
	DefaultWGUpstreamDNS           = "1.1.1.1:53"
	DefaultWGMTU                   = 1420
	DefaultWebUIAddr               = "127.0.0.1:0"
)

// Config holds the full SplitGate runtime configuration.
type Config struct {
	Listen   ListenConfig   `json:"listen"`
	WG       WGConfig       `json:"wg"`
	WebUI    WebUIConfig    `json:"webui"`
	Rules    RulesConfig    `json:"rules"`
	Upstream UpstreamConfig `json:"upstream"`
	Quota    QuotaConfig    `json:"quota"`
	Privacy  PrivacyConfig  `json:"privacy"`
	SSRF     SSRFConfig     `json:"ssrf"`
	Storage  StorageConfig  `json:"storage"`
	Meter    MeterConfig    `json:"meter"`
}

// WebUIConfig configures the optional Stage 3 loopback-only Web UI.
type WebUIConfig struct {
	Enabled    bool   `json:"enabled"`
	ListenAddr string `json:"listen_addr"`
}

// WGConfig configures the optional Stage 2A userspace WireGuard inbound listener.
// Disabled by default so Stage 1 deployments never open additional ports automatically.
type WGConfig struct {
	Enabled              bool   `json:"enabled"`
	ListenAddr           string `json:"listen_addr"`
	TunnelCIDR           string `json:"tunnel_cidr"`
	ServerPrivateKeyFile string `json:"server_private_key_file"`
	PeersFile            string `json:"peers_file,omitempty"`
	UpstreamDNS          string `json:"upstream_dns"`
	MTU                  int    `json:"mtu"`
}

type ListenConfig struct {
	SOCKS5           string     `json:"socks5"`
	HTTP             string     `json:"http"`
	AllowNonLoopback bool       `json:"allow_non_loopback"`
	Auth             AuthConfig `json:"auth"`
}

type AuthConfig struct {
	Username    string `json:"username,omitempty"`
	PasswordEnv string `json:"password_env,omitempty"`
	Password    string `json:"password,omitempty"`

	resolvedPassword string
}

func (a AuthConfig) ResolvedPassword() string {
	return a.resolvedPassword
}

func (a AuthConfig) Enabled() bool {
	return a.Username != "" || a.PasswordEnv != "" || a.Password != ""
}

type RulesConfig struct {
	File          string `json:"file"`
	DefaultAction string `json:"default_action"`
}

type UpstreamConfig struct {
	Type           string `json:"type"` // "none", "socks5", "http", "wireguard"
	Address        string `json:"address,omitempty"`
	WGConfigFile   string `json:"wg_config_file,omitempty"`
	Username       string `json:"username,omitempty"`
	PasswordEnv    string `json:"password_env,omitempty"`
	Password       string `json:"password,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds"`

	resolvedPassword string
}

func (u UpstreamConfig) ResolvedPassword() string {
	return u.resolvedPassword
}

type QuotaConfig struct {
	MonthlyLimitBytes int64 `json:"monthly_limit_bytes"`
	WarnThresholds    []int `json:"warn_thresholds"`
	HardCap           bool  `json:"hard_cap"`
	ResetDay          int   `json:"reset_day"`
}

type PrivacyConfig struct {
	AggregateOnly bool `json:"aggregate_only"`
	RetentionDays int  `json:"retention_days"`
}

type SSRFConfig struct {
	AllowPrivateCIDRs []string `json:"allow_private_cidrs,omitempty"`
}

type StorageConfig struct {
	DBPath string `json:"db_path"`
}

type MeterConfig struct {
	FlushIntervalSeconds int `json:"flush_interval_seconds"`
}

// DefaultConfig returns a safe loopback-only single-PC configuration.
func DefaultConfig() *Config {
	return &Config{
		Listen: ListenConfig{
			SOCKS5:           DefaultSOCKS5Addr,
			HTTP:             DefaultHTTPAddr,
			AllowNonLoopback: false,
		},
		WG: WGConfig{
			Enabled:              false,
			ListenAddr:           DefaultWGListenAddr,
			TunnelCIDR:           DefaultWGTunnelCIDR,
			ServerPrivateKeyFile: DefaultWGServerKeyFile,
			PeersFile:            DefaultWGPeersFile,
			UpstreamDNS:          DefaultWGUpstreamDNS,
			MTU:                  DefaultWGMTU,
		},
		WebUI: WebUIConfig{
			Enabled:    false,
			ListenAddr: DefaultWebUIAddr,
		},
		Rules: RulesConfig{
			File:          DefaultRulesFile,
			DefaultAction: "direct",
		},
		Upstream: UpstreamConfig{
			Type:           "none",
			TimeoutSeconds: DefaultTimeoutSeconds,
		},
		Quota: QuotaConfig{
			MonthlyLimitBytes: DefaultMonthlyLimitBytes,
			WarnThresholds:    []int{80, 95},
			HardCap:           false,
			ResetDay:          DefaultResetDay,
		},
		Privacy: PrivacyConfig{
			AggregateOnly: false,
			RetentionDays: DefaultRetentionDays,
		},
		Storage: StorageConfig{
			DBPath: DefaultDBFile,
		},
		Meter: MeterConfig{
			FlushIntervalSeconds: DefaultFlushSeconds,
		},
	}
}

// DefaultConfigDir returns the platform user config directory for SplitGate.
func DefaultConfigDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(base, "splitgate"), nil
}

// DefaultConfigPath returns the default config.json path.
func DefaultConfigPath() (string, error) {
	dir, err := DefaultConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

// Load reads, fills defaults, resolves relative paths and env secrets, and validates config.json.
func Load(path string) (*Config, []string, error) {
	if path == "" {
		return nil, nil, errors.New("config path is empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve config path: %w", err)
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return nil, nil, fmt.Errorf("stat config: %w", err)
	}
	if info.Size() > 1<<20 {
		return nil, nil, fmt.Errorf("config file exceeds 1 MiB limit (%d bytes)", info.Size())
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read config: %w", err)
	}
	// Strip UTF-8 BOM if saved by PowerShell/Notepad.
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		data = data[3:]
	}

	cfg := DefaultConfig()
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, nil, fmt.Errorf("parse config %s: %w", absPath, err)
	}

	var warnings []string
	if runtime.GOOS != "windows" && (cfg.Listen.Auth.Password != "" || cfg.Upstream.Password != "") {
		if info.Mode().Perm()&0o077 != 0 {
			warnings = append(warnings, fmt.Sprintf("config %s contains plaintext password with loose permissions (%04o); chmod 0600 or use password_env", absPath, info.Mode().Perm()))
		}
	}

	cfg.applyDefaultsAndPaths(filepath.Dir(absPath))
	if runtime.GOOS != "windows" && cfg.Upstream.Type == "wireguard" && cfg.Upstream.WGConfigFile != "" {
		if wgInfo, statErr := os.Stat(cfg.Upstream.WGConfigFile); statErr == nil && wgInfo.Mode().Perm()&0o077 != 0 {
			warnings = append(warnings, fmt.Sprintf("upstream.wg_config_file %s has loose permissions (%04o); chmod 0600 recommended", cfg.Upstream.WGConfigFile, wgInfo.Mode().Perm()))
		}
	}
	if err := cfg.resolveSecrets(); err != nil {
		return nil, warnings, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, warnings, err
	}
	return cfg, warnings, nil
}

func (c *Config) applyDefaultsAndPaths(baseDir string) {
	if c.Rules.File == "" {
		c.Rules.File = DefaultRulesFile
	}
	if !filepath.IsAbs(c.Rules.File) {
		c.Rules.File = filepath.Join(baseDir, c.Rules.File)
	}
	if c.Rules.DefaultAction == "" {
		c.Rules.DefaultAction = "direct"
	}
	c.Rules.DefaultAction = strings.ToLower(strings.TrimSpace(c.Rules.DefaultAction))

	if c.Upstream.Type == "" {
		c.Upstream.Type = "none"
	}
	c.Upstream.Type = strings.ToLower(strings.TrimSpace(c.Upstream.Type))
	if c.Upstream.TimeoutSeconds == 0 {
		c.Upstream.TimeoutSeconds = DefaultTimeoutSeconds
	}
	if c.Upstream.WGConfigFile != "" && !filepath.IsAbs(c.Upstream.WGConfigFile) {
		c.Upstream.WGConfigFile = filepath.Join(baseDir, c.Upstream.WGConfigFile)
	}

	if c.Storage.DBPath == "" {
		c.Storage.DBPath = DefaultDBFile
	}
	if !filepath.IsAbs(c.Storage.DBPath) {
		c.Storage.DBPath = filepath.Join(baseDir, c.Storage.DBPath)
	}
	if c.Meter.FlushIntervalSeconds == 0 {
		c.Meter.FlushIntervalSeconds = DefaultFlushSeconds
	}
	if c.WG.ListenAddr == "" {
		c.WG.ListenAddr = DefaultWGListenAddr
	}
	if c.WG.TunnelCIDR == "" {
		c.WG.TunnelCIDR = DefaultWGTunnelCIDR
	}
	if c.WG.ServerPrivateKeyFile == "" {
		c.WG.ServerPrivateKeyFile = DefaultWGServerKeyFile
	}
	if !filepath.IsAbs(c.WG.ServerPrivateKeyFile) {
		c.WG.ServerPrivateKeyFile = filepath.Join(baseDir, c.WG.ServerPrivateKeyFile)
	}
	if c.WG.PeersFile == "" {
		c.WG.PeersFile = DefaultWGPeersFile
	}
	if !filepath.IsAbs(c.WG.PeersFile) {
		c.WG.PeersFile = filepath.Join(baseDir, c.WG.PeersFile)
	}
	if c.WG.UpstreamDNS == "" {
		c.WG.UpstreamDNS = DefaultWGUpstreamDNS
	}
	if c.WG.MTU == 0 {
		c.WG.MTU = DefaultWGMTU
	}
	if c.WebUI.ListenAddr == "" {
		c.WebUI.ListenAddr = DefaultWebUIAddr
	}
	if c.Quota.ResetDay == 0 {
		c.Quota.ResetDay = DefaultResetDay
	}
	if len(c.Quota.WarnThresholds) == 0 {
		c.Quota.WarnThresholds = []int{80, 95}
	}
}

func (c *Config) resolveSecrets() error {
	if c.Listen.Auth.PasswordEnv != "" {
		v, ok := os.LookupEnv(c.Listen.Auth.PasswordEnv)
		if !ok || v == "" {
			return fmt.Errorf("listen.auth.password_env %q is not set or empty", c.Listen.Auth.PasswordEnv)
		}
		c.Listen.Auth.resolvedPassword = v
	} else {
		c.Listen.Auth.resolvedPassword = c.Listen.Auth.Password
	}

	if c.Upstream.PasswordEnv != "" {
		v, ok := os.LookupEnv(c.Upstream.PasswordEnv)
		if !ok || v == "" {
			return fmt.Errorf("upstream.password_env %q is not set or empty", c.Upstream.PasswordEnv)
		}
		c.Upstream.resolvedPassword = v
	} else {
		c.Upstream.resolvedPassword = c.Upstream.Password
	}
	return nil
}

// Validate enforces configuration invariants and security defaults.
func (c *Config) Validate() error {
	if c.Listen.SOCKS5 == "" && c.Listen.HTTP == "" {
		return errors.New("at least one listener (listen.socks5 or listen.http) must be configured")
	}
	if err := c.validateListener("listen.socks5", c.Listen.SOCKS5); err != nil {
		return err
	}
	if err := c.validateListener("listen.http", c.Listen.HTTP); err != nil {
		return err
	}
	if c.Listen.Auth.Enabled() {
		if c.Listen.Auth.Username == "" || c.Listen.Auth.resolvedPassword == "" {
			return errors.New("listen.auth requires both username and password (or password_env)")
		}
	}

	switch c.Rules.DefaultAction {
	case "direct", "upstream", "block":
	default:
		return fmt.Errorf("rules.default_action %q must be one of direct, upstream, block", c.Rules.DefaultAction)
	}

	switch c.Upstream.Type {
	case "none":
		if c.Rules.DefaultAction == "upstream" {
			return errors.New("rules.default_action is \"upstream\" but upstream.type is \"none\"")
		}
	case "socks5", "http":
		if err := validateHostPort(c.Upstream.Address); err != nil {
			return fmt.Errorf("upstream.address: %w", err)
		}
		if c.Upstream.TimeoutSeconds < 1 || c.Upstream.TimeoutSeconds > 300 {
			return fmt.Errorf("upstream.timeout_seconds %d out of range [1, 300]", c.Upstream.TimeoutSeconds)
		}
		if (c.Upstream.Username == "") != (c.Upstream.resolvedPassword == "") {
			return errors.New("upstream auth requires both username and password (or password_env)")
		}
	case "wireguard":
		if strings.TrimSpace(c.Upstream.WGConfigFile) == "" {
			return errors.New("upstream.wg_config_file is required when upstream.type is \"wireguard\"")
		}
		if c.Upstream.TimeoutSeconds < 1 || c.Upstream.TimeoutSeconds > 300 {
			return fmt.Errorf("upstream.timeout_seconds %d out of range [1, 300]", c.Upstream.TimeoutSeconds)
		}
	default:
		return fmt.Errorf("upstream.type %q must be one of none, socks5, http, wireguard", c.Upstream.Type)
	}

	if c.Quota.MonthlyLimitBytes < 0 {
		return errors.New("quota.monthly_limit_bytes must be >= 0")
	}
	if c.Quota.ResetDay < 1 || c.Quota.ResetDay > 28 {
		return fmt.Errorf("quota.reset_day %d must be between 1 and 28", c.Quota.ResetDay)
	}
	for _, t := range c.Quota.WarnThresholds {
		if t < 1 || t > 100 {
			return fmt.Errorf("quota.warn_thresholds value %d must be between 1 and 100", t)
		}
	}
	if c.Privacy.RetentionDays < 0 {
		return errors.New("privacy.retention_days must be >= 0")
	}
	if c.Meter.FlushIntervalSeconds < 1 || c.Meter.FlushIntervalSeconds > 3600 {
		return fmt.Errorf("meter.flush_interval_seconds %d out of range [1, 3600]", c.Meter.FlushIntervalSeconds)
	}
	for _, raw := range c.SSRF.AllowPrivateCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(raw)); err != nil {
			return fmt.Errorf("ssrf.allow_private_cidrs entry %q: %w", raw, err)
		}
	}
	if c.WG.TunnelCIDR != "" {
		pref, err := netip.ParsePrefix(strings.TrimSpace(c.WG.TunnelCIDR))
		if err != nil {
			return fmt.Errorf("wg.tunnel_cidr %q: %w", c.WG.TunnelCIDR, err)
		}
		if !pref.Addr().Is4() || pref.Bits() > 30 {
			return fmt.Errorf("wg.tunnel_cidr %q must be an IPv4 subnet with prefix /30 or larger", c.WG.TunnelCIDR)
		}
	}
	if c.WG.MTU != 0 && (c.WG.MTU < 1280 || c.WG.MTU > 9000) {
		return fmt.Errorf("wg.mtu %d out of range [1280, 9000]", c.WG.MTU)
	}
	if c.WG.Enabled {
		if err := validateHostPortPositive(c.WG.ListenAddr); err != nil {
			return fmt.Errorf("wg.listen_addr: %w", err)
		}
		if err := validateHostPortPositive(c.WG.UpstreamDNS); err != nil {
			return fmt.Errorf("wg.upstream_dns: %w", err)
		}
		if strings.TrimSpace(c.WG.ServerPrivateKeyFile) == "" {
			return errors.New("wg.server_private_key_file must not be empty when wg.enabled=true")
		}
	}
	if c.WebUI.ListenAddr != "" {
		if err := validateHostPort(c.WebUI.ListenAddr); err != nil {
			return fmt.Errorf("webui.listen_addr: %w", err)
		}
		if !IsLoopbackAddr(c.WebUI.ListenAddr) {
			return fmt.Errorf("webui.listen_addr %q must be loopback-only (127.0.0.1, ::1, or localhost)", c.WebUI.ListenAddr)
		}
	} else if c.WebUI.Enabled {
		return errors.New("webui.listen_addr must not be empty when webui.enabled=true")
	}
	return nil
}

func validateHostPortPositive(addr string) error {
	if err := validateHostPort(addr); err != nil {
		return err
	}
	_, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	if port < 1 {
		return fmt.Errorf("port must be between 1 and 65535, got %d", port)
	}
	return nil
}

func (c *Config) validateListener(field, addr string) error {
	if addr == "" {
		return nil
	}
	if err := validateHostPort(addr); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if !IsLoopbackAddr(addr) {
		if !c.Listen.AllowNonLoopback {
			return fmt.Errorf("%s %q is non-loopback; set listen.allow_non_loopback=true and configure listen.auth", field, addr)
		}
		if c.Listen.Auth.Username == "" || c.Listen.Auth.resolvedPassword == "" {
			return fmt.Errorf("%s %q is non-loopback; listen.auth username and password (or password_env) are required", field, addr)
		}
	}
	return nil
}

func validateHostPort(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if strings.TrimSpace(host) == "" {
		return errors.New("host must not be empty")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	return nil
}

// IsLoopbackAddr reports whether addr binds strictly to localhost or a loopback IP.
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

// Redacted returns a copy safe for logging/display with secret values masked.
func (c *Config) Redacted() Config {
	out := *c
	if out.Listen.Auth.Password != "" {
		out.Listen.Auth.Password = "***"
	}
	out.Listen.Auth.resolvedPassword = ""
	if out.Upstream.Password != "" {
		out.Upstream.Password = "***"
	}
	out.Upstream.resolvedPassword = ""
	return out
}

// Save writes cfg atomically with restricted permissions (0600 on file, 0700 on directory).
func Save(path string, cfg *Config) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve config path: %w", err)
	}
	dir := filepath.Dir(absPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(absPath, data, 0o600)
}

func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return writeFileAtomic(path, data, perm)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create dir: %w", err)
	}
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("random temp suffix: %w", err)
	}
	tmp, err := os.CreateTemp(dir, fmt.Sprintf(".tmp-%x-*", suffix[:]))
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(perm); err != nil && runtime.GOOS != "windows" {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("rename temp file: %w", err)
	}
	return nil
}
