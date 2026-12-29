package peers

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aspensors/splitgate/internal/config"
)

var peerNameRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

var (
	ErrInvalidName = errors.New("peer name must match ^[a-z0-9_-]{1,32}$")
	ErrPeerExists  = errors.New("peer with this name already exists")
	ErrNotFound    = errors.New("peer not found")
	ErrSubnetFull  = errors.New("no free IP addresses in tunnel subnet")
)

// Peer stores server-side metadata for one WireGuard client.
// Client private keys are generated on peer add, returned once to the caller, and never persisted here.
type Peer struct {
	Name         string `json:"name"`
	PublicKey    string `json:"public_key"`
	IP           string `json:"ip"` // host CIDR, e.g. "10.66.0.2/32"
	PresharedKey string `json:"preshared_key,omitempty"`
	CreatedAt    string `json:"created_at"`
	Revoked      bool   `json:"revoked,omitempty"`
	RevokedAt    string `json:"revoked_at,omitempty"`
}

// Addr parses the peer's tunnel IPv4 address without mask.
func (p Peer) Addr() (netip.Addr, error) {
	if strings.Contains(p.IP, "/") {
		pref, err := netip.ParsePrefix(p.IP)
		if err != nil {
			return netip.Addr{}, err
		}
		return pref.Addr().Unmap(), nil
	}
	addr, err := netip.ParseAddr(p.IP)
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

type filePayload struct {
	Peers []Peer `json:"peers"`
}

// ValidateName enforces strict lowercase alphanumeric/underscore/hyphen names (1..32 chars).
func ValidateName(name string) error {
	if !peerNameRe.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	return nil
}

// ParseTunnelCIDR validates an IPv4 tunnel prefix with at least 2 usable host addresses (.1 server + .2 peer).
func ParseTunnelCIDR(cidr string) (netip.Prefix, netip.Addr, error) {
	pref, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("invalid tunnel_cidr %q: %w", cidr, err)
	}
	pref = pref.Masked()
	if !pref.Addr().Is4() {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("tunnel_cidr %q must be an IPv4 subnet in Stage 2A", cidr)
	}
	if pref.Bits() > 30 {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("tunnel_cidr %q must be /30 or larger", cidr)
	}
	serverIP := pref.Addr().Next()
	return pref, serverIP, nil
}

// Store persists peer records atomically in peers.json (0600) and indexes active peers by tunnel IP.
type Store struct {
	path     string
	prefix   netip.Prefix
	serverIP netip.Addr

	mu       sync.RWMutex
	peers    []Peer
	byIP     map[netip.Addr]Peer
	modTime  time.Time
	fileSize int64
}

// Open loads peers.json (starting empty if missing) and validates all entries against tunnelCIDR.
func Open(path, tunnelCIDR string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("peers file path is empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve peers path: %w", err)
	}
	pref, serverIP, err := ParseTunnelCIDR(tunnelCIDR)
	if err != nil {
		return nil, err
	}
	s := &Store{
		path:     absPath,
		prefix:   pref,
		serverIP: serverIP,
		byIP:     make(map[netip.Addr]Peer),
	}
	if err := s.loadLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Path() string         { return s.path }
func (s *Store) Prefix() netip.Prefix { return s.prefix }
func (s *Store) ServerIP() netip.Addr { return s.serverIP }

// ReloadIfChanged reloads peers.json from disk if its modification metadata changed.
// Returns (changed, err). On error, the previous in-memory snapshot remains active.
func (s *Store) ReloadIfChanged() (bool, error) {
	info, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.mu.Lock()
			had := len(s.peers) > 0
			s.peers = nil
			s.byIP = make(map[netip.Addr]Peer)
			s.modTime = time.Time{}
			s.fileSize = 0
			s.mu.Unlock()
			return had, nil
		}
		return false, err
	}

	s.mu.RLock()
	same := info.ModTime().Equal(s.modTime) && info.Size() == s.fileSize
	s.mu.RUnlock()
	if same {
		return false, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) loadLocked() error {
	info, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.peers = nil
			s.byIP = make(map[netip.Addr]Peer)
			s.modTime = time.Time{}
			s.fileSize = 0
			return nil
		}
		return fmt.Errorf("stat peers file: %w", err)
	}
	if info.Size() > 4<<20 {
		return fmt.Errorf("peers file exceeds 4 MiB limit (%d bytes)", info.Size())
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("read peers file: %w", err)
	}
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		data = data[3:]
	}
	var payload filePayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return fmt.Errorf("parse peers file %s: %w", s.path, err)
	}

	seenNames := make(map[string]bool, len(payload.Peers))
	seenIPs := make(map[netip.Addr]bool, len(payload.Peers))
	activeByIP := make(map[netip.Addr]Peer, len(payload.Peers))

	for i, p := range payload.Peers {
		if err := ValidateName(p.Name); err != nil {
			return fmt.Errorf("peers[%d]: %w", i, err)
		}
		if seenNames[p.Name] {
			return fmt.Errorf("peers[%d]: duplicate name %q", i, p.Name)
		}
		seenNames[p.Name] = true

		if _, err := DecodeKey(p.PublicKey); err != nil {
			return fmt.Errorf("peers[%d] (%s) public_key: %w", i, p.Name, err)
		}
		if p.PresharedKey != "" {
			if _, err := DecodeKey(p.PresharedKey); err != nil {
				return fmt.Errorf("peers[%d] (%s) preshared_key: %w", i, p.Name, err)
			}
		}
		addr, err := p.Addr()
		if err != nil || !addr.Is4() {
			return fmt.Errorf("peers[%d] (%s): invalid IPv4 address %q", i, p.Name, p.IP)
		}
		if !s.prefix.Contains(addr) || addr == s.prefix.Addr() || addr == s.serverIP {
			return fmt.Errorf("peers[%d] (%s): IP %s outside usable tunnel pool of %s", i, p.Name, addr, s.prefix)
		}
		if seenIPs[addr] {
			return fmt.Errorf("peers[%d] (%s): duplicate IP %s", i, p.Name, addr)
		}
		seenIPs[addr] = true
		if !p.Revoked {
			activeByIP[addr] = p
		}
	}

	s.peers = payload.Peers
	s.byIP = activeByIP
	s.modTime = info.ModTime()
	s.fileSize = info.Size()
	return nil
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(filePayload{Peers: s.peers}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode peers file: %w", err)
	}
	data = append(data, '\n')
	if err := config.WriteFileAtomic(s.path, data, 0o600); err != nil {
		return fmt.Errorf("write peers file: %w", err)
	}
	if info, err := os.Stat(s.path); err == nil {
		s.modTime = info.ModTime()
		s.fileSize = info.Size()
	}
	return nil
}

// Add generates a fresh CSPRNG key pair (and optional preshared key), allocates a unique tunnel IPv4,
// saves peer metadata to peers.json (without storing the client's private key), and returns the
// created Peer plus the one-time client private key.
func (s *Store) Add(name string, withPSK bool) (peer Peer, clientPrivKey string, err error) {
	if err := ValidateName(name); err != nil {
		return Peer{}, "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existing := range s.peers {
		if existing.Name == name {
			return Peer{}, "", fmt.Errorf("%w: %q", ErrPeerExists, name)
		}
	}

	ip, err := s.allocateIPLocked()
	if err != nil {
		return Peer{}, "", err
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return Peer{}, "", err
	}
	var psk string
	if withPSK {
		psk, err = GeneratePresharedKey()
		if err != nil {
			return Peer{}, "", err
		}
	}

	p := Peer{
		Name:         name,
		PublicKey:    pub,
		IP:           ip.String() + "/32",
		PresharedKey: psk,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	s.peers = append(s.peers, p)
	s.byIP[ip] = p
	if err := s.saveLocked(); err != nil {
		s.peers = s.peers[:len(s.peers)-1]
		delete(s.byIP, ip)
		return Peer{}, "", err
	}
	return p, priv, nil
}

// Revoke marks the named peer as revoked and persists peers.json atomically.
func (s *Store) Revoke(name string) (Peer, error) {
	if err := ValidateName(name); err != nil {
		return Peer{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.peers {
		if s.peers[i].Name != name {
			continue
		}
		prev := s.peers[i]
		if !s.peers[i].Revoked {
			s.peers[i].Revoked = true
			s.peers[i].RevokedAt = time.Now().UTC().Format(time.RFC3339)
			if addr, err := s.peers[i].Addr(); err == nil {
				delete(s.byIP, addr)
			}
			if err := s.saveLocked(); err != nil {
				s.peers[i] = prev
				if addr, aerr := prev.Addr(); aerr == nil && !prev.Revoked {
					s.byIP[addr] = prev
				}
				return Peer{}, err
			}
		}
		return s.peers[i], nil
	}
	return Peer{}, fmt.Errorf("%w: %q", ErrNotFound, name)
}

// List returns a snapshot copy of all peers (active and revoked).
func (s *Store) List() []Peer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Peer, len(s.peers))
	copy(out, s.peers)
	return out
}

// ActivePeers returns a snapshot copy of all non-revoked peers.
func (s *Store) ActivePeers() []Peer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Peer, 0, len(s.peers))
	for _, p := range s.peers {
		if !p.Revoked {
			out = append(out, p)
		}
	}
	return out
}

// LookupByIP resolves a tunnel source IP to an active (non-revoked) peer.
func (s *Store) LookupByIP(ip netip.Addr) (Peer, bool) {
	if !ip.IsValid() {
		return Peer{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.byIP[ip.Unmap()]
	return p, ok
}

func (s *Store) allocateIPLocked() (netip.Addr, error) {
	used := make(map[netip.Addr]bool, len(s.peers)+2)
	used[s.prefix.Addr()] = true
	used[s.serverIP] = true

	base4 := s.prefix.Addr().As4()
	netUint := binary.BigEndian.Uint32(base4[:])
	hostBits := 32 - s.prefix.Bits()
	broadcastUint := netUint | ((uint32(1) << hostBits) - 1)
	var bcastBytes [4]byte
	binary.BigEndian.PutUint32(bcastBytes[:], broadcastUint)
	used[netip.AddrFrom4(bcastBytes)] = true

	// Keep revoked peer IPs reserved to avoid colliding with stale DNS cache or traffic attribution.
	for _, p := range s.peers {
		if addr, err := p.Addr(); err == nil {
			used[addr] = true
		}
	}

	for candUint := netUint + 2; candUint < broadcastUint; candUint++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], candUint)
		cand := netip.AddrFrom4(b)
		if !used[cand] && s.prefix.Contains(cand) {
			return cand, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: %s", ErrSubnetFull, s.prefix)
}
