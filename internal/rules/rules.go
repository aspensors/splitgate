package rules

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Action string

const (
	ActionDirect   Action = "direct"
	ActionUpstream Action = "upstream"
	ActionBlock    Action = "block"
)

type RuleKind string

const (
	KindExact  RuleKind = "exact"
	KindSuffix RuleKind = "suffix"
	KindCIDR   RuleKind = "cidr"
)

type Rule struct {
	Action  Action   `json:"action"`
	Kind    RuleKind `json:"kind"`
	Pattern string   `json:"pattern"`
	Line    int      `json:"line"`

	suffix string
	prefix netip.Prefix
}

type Decision struct {
	Action Action `json:"action"`
	Reason string `json:"reason"` // "ssrf", "rule", "default", "hard_cap"
	Rule   *Rule  `json:"rule,omitempty"`
	Err    error  `json:"-"`
}

// Matcher evaluates hosts/IPs with strict precedence: block -> direct -> upstream -> default.
type Matcher struct {
	defaultAction Action
	block         []Rule
	direct        []Rule
	upstream      []Rule
	guard         *SSRFGuard
}

// DefaultRulesTemplate returns a neutral starter rules.txt with commented examples.
func DefaultRulesTemplate() string {
	return strings.Join([]string{
		"# SplitGate rules",
		"# Format: <action> <pattern>",
		"# Actions: block | direct | upstream",
		"# Priority: SSRF-guard -> block -> direct -> upstream -> rules.default_action",
		"#",
		"# Patterns:",
		"#   example.com        exact domain match",
		"#   *.example.net      matches example.net and all subdomains",
		"#   198.51.100.0/24    CIDR range (or single IP like 203.0.113.10)",
		"#",
		"# Examples (uncomment and customize for your needs):",
		"# block ads.example.com",
		"# direct example.org",
		"# upstream *.example.net",
		"",
	}, "\n")
}

// NormalizeHost lowercases, strips whitespace, brackets, and trailing dots.
func NormalizeHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return h
}

// Parse reads rules text into a Matcher.
func Parse(data []byte, defaultAction Action, guard *SSRFGuard) (*Matcher, error) {
	switch defaultAction {
	case ActionDirect, ActionUpstream, ActionBlock:
	default:
		return nil, fmt.Errorf("invalid default action %q", defaultAction)
	}
	// Strip UTF-8 BOM if present.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	m := &Matcher{
		defaultAction: defaultAction,
		guard:         guard,
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		raw := stripInlineComment(scanner.Text())
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		fields := strings.Fields(raw)
		if len(fields) != 2 {
			return nil, fmt.Errorf("rules line %d: expected \"<action> <pattern>\", got %q", lineNo, raw)
		}
		action := Action(strings.ToLower(fields[0]))
		switch action {
		case ActionBlock, ActionDirect, ActionUpstream:
		default:
			return nil, fmt.Errorf("rules line %d: unknown action %q (expected block, direct, upstream)", lineNo, fields[0])
		}
		r, err := parseRule(action, fields[1], lineNo)
		if err != nil {
			return nil, fmt.Errorf("rules line %d: %w", lineNo, err)
		}
		switch action {
		case ActionBlock:
			m.block = append(m.block, r)
		case ActionDirect:
			m.direct = append(m.direct, r)
		case ActionUpstream:
			m.upstream = append(m.upstream, r)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	return m, nil
}

func stripInlineComment(line string) string {
	trimmed := strings.TrimLeft(line, " \t")
	if strings.HasPrefix(trimmed, "#") {
		return ""
	}
	for i := 1; i < len(line); i++ {
		if line[i] == '#' && (line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func parseRule(action Action, rawPattern string, lineNo int) (Rule, error) {
	p := NormalizeHost(rawPattern)
	if p == "" {
		return Rule{}, errors.New("empty pattern")
	}
	if strings.ContainsAny(p, " \t") {
		return Rule{}, fmt.Errorf("invalid whitespace in pattern %q", rawPattern)
	}
	if strings.Contains(p, "://") || strings.Contains(p, "?") || strings.Contains(p, "@") {
		return Rule{}, fmt.Errorf("pattern %q must be a domain, *.suffix, IP, or CIDR (not a URL)", rawPattern)
	}
	if strings.Contains(p, "/") {
		pref, err := netip.ParsePrefix(p)
		if err != nil {
			return Rule{}, fmt.Errorf("invalid CIDR %q: %w", rawPattern, err)
		}
		np := normalizePrefix(pref)
		return Rule{
			Action:  action,
			Kind:    KindCIDR,
			Pattern: np.String(),
			Line:    lineNo,
			prefix:  np,
		}, nil
	}
	if ip, err := netip.ParseAddr(p); err == nil {
		if ip.Zone() != "" {
			return Rule{}, fmt.Errorf("zoned IP %q is not allowed", rawPattern)
		}
		unmapped := ip.Unmap()
		bits := 32
		if unmapped.Is6() {
			bits = 128
		}
		np := netip.PrefixFrom(unmapped, bits).Masked()
		return Rule{
			Action:  action,
			Kind:    KindCIDR,
			Pattern: np.String(),
			Line:    lineNo,
			prefix:  np,
		}, nil
	}
	if strings.HasPrefix(p, "*.") {
		suf := strings.TrimPrefix(p, "*.")
		if suf == "" || strings.Contains(suf, "*") || strings.HasPrefix(suf, ".") {
			return Rule{}, fmt.Errorf("invalid suffix pattern %q", rawPattern)
		}
		return Rule{
			Action:  action,
			Kind:    KindSuffix,
			Pattern: "*." + suf,
			Line:    lineNo,
			suffix:  suf,
		}, nil
	}
	if strings.Contains(p, "*") {
		return Rule{}, fmt.Errorf("wildcard is only supported as leading \"*.\" in %q", rawPattern)
	}
	if strings.HasPrefix(p, ".") {
		return Rule{}, fmt.Errorf("use \"*.%s\" instead of leading dot", strings.TrimPrefix(p, "."))
	}
	return Rule{
		Action:  action,
		Kind:    KindExact,
		Pattern: p,
		Line:    lineNo,
	}, nil
}

// LoadFile loads rules from disk (size-bounded to 4 MiB).
func LoadFile(path string, defaultAction Action, guard *SSRFGuard) (*Matcher, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat rules file: %w", err)
	}
	if info.Size() > 4<<20 {
		return nil, fmt.Errorf("rules file exceeds 4 MiB limit (%d bytes)", info.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules file: %w", err)
	}
	return Parse(data, defaultAction, guard)
}

// Count returns total parsed rules.
func (m *Matcher) Count() int {
	return len(m.block) + len(m.direct) + len(m.upstream)
}

// Guard exposes the SSRFGuard associated with this matcher.
func (m *Matcher) Guard() *SSRFGuard {
	return m.guard
}

// Decide evaluates host (and optional resolved IP) against SSRF guard and rule buckets.
func (m *Matcher) Decide(host string, dstIP netip.Addr) Decision {
	normHost := NormalizeHost(host)
	if m.guard != nil {
		if normHost != "" {
			if err := m.guard.CheckHost(normHost); err != nil {
				return Decision{Action: ActionBlock, Reason: "ssrf", Err: err}
			}
		}
		if dstIP.IsValid() {
			if err := m.guard.CheckIP(dstIP); err != nil {
				return Decision{Action: ActionBlock, Reason: "ssrf", Err: err}
			}
		}
	}

	var ip netip.Addr
	if dstIP.IsValid() {
		ip = dstIP.Unmap()
	} else if parsed, err := netip.ParseAddr(normHost); err == nil {
		ip = parsed.Unmap()
	}

	for _, bucket := range [][]Rule{m.block, m.direct, m.upstream} {
		for i := range bucket {
			if bucket[i].matches(normHost, ip) {
				r := bucket[i]
				return Decision{Action: r.Action, Reason: "rule", Rule: &r}
			}
		}
	}
	return Decision{Action: m.defaultAction, Reason: "default"}
}

func (r *Rule) matches(host string, ip netip.Addr) bool {
	switch r.Kind {
	case KindExact:
		return host != "" && host == r.Pattern
	case KindSuffix:
		return host != "" && (host == r.suffix || strings.HasSuffix(host, "."+r.suffix))
	case KindCIDR:
		return ip.IsValid() && r.prefix.Contains(ip)
	default:
		return false
	}
}

// Reloader hot-reloads a rules file safely via atomic pointer swap.
type Reloader struct {
	path          string
	defaultAction Action
	guard         *SSRFGuard
	current       atomic.Pointer[Matcher]

	mu      sync.Mutex
	modTime time.Time
	size    int64
}

func NewReloader(path string, defaultAction Action, guard *SSRFGuard) (*Reloader, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat rules file: %w", err)
	}
	m, err := LoadFile(path, defaultAction, guard)
	if err != nil {
		return nil, err
	}
	r := &Reloader{
		path:          path,
		defaultAction: defaultAction,
		guard:         guard,
		modTime:       info.ModTime(),
		size:          info.Size(),
	}
	r.current.Store(m)
	return r, nil
}

func (r *Reloader) Current() *Matcher {
	return r.current.Load()
}

// ReloadIfChanged checks file metadata and swaps the Matcher if valid.
// On parse error, the previous Matcher stays active and the error is returned.
func (r *Reloader) ReloadIfChanged() (bool, error) {
	info, err := os.Stat(r.path)
	if err != nil {
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if info.ModTime().Equal(r.modTime) && info.Size() == r.size {
		return false, nil
	}
	m, err := LoadFile(r.path, r.defaultAction, r.guard)
	if err != nil {
		return false, err
	}
	r.current.Store(m)
	r.modTime = info.ModTime()
	r.size = info.Size()
	return true, nil
}

// ForceReload unconditionally reparses and swaps the rules file (useful after explicit API edits
// on filesystems with coarse modification time granularity).
func (r *Reloader) ForceReload() error {
	info, err := os.Stat(r.path)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	m, err := LoadFile(r.path, r.defaultAction, r.guard)
	if err != nil {
		return err
	}
	r.current.Store(m)
	r.modTime = info.ModTime()
	r.size = info.Size()
	return nil
}
