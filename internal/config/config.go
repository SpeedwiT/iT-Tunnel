package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Role defines which side of the iT Tunnel a node acts as.
type Role string

const (
	RoleIran   Role = "iran"
	RoleKharej Role = "kharej"
)

// Forward maps a public listener port on Iran to a target host:port on Kharej.
type Forward struct {
	Listen string `json:"listen"` // e.g. "0.0.0.0:8443"
	Target string `json:"target"` // e.g. "127.0.0.1:8443"
	Proto  string `json:"proto"`  // "tcp" or "udp"
}

// Endpoint describes a single transport endpoint for a tunnel.
type Endpoint struct {
	Protocol string `json:"protocol"`          // hyperbbrx, quicmasque, realitymux, stealthraw, ghostdns, icmppulse, espraw, titanl3
	Address  string `json:"address"`           // host:port (or domain for ghostdns)
	Priority int    `json:"priority"`          // lower = preferred
	Enabled  bool   `json:"enabled"`
	Domain   string `json:"domain,omitempty"`  // SNI / authoritative DNS domain
	Decoy    string `json:"decoy,omitempty"`   // active-probe decoy upstream for realitymux
	MTU      int    `json:"mtu,omitempty"`     // optional override; 0 = auto-discover
	FECRatio int    `json:"fec_ratio,omitempty"` // parity shards per data group (0 = adaptive)
}

// Config is the complete iT Tunnel runtime configuration.
type Config struct {
	Name      string     `json:"name"`
	Role      Role       `json:"role"`
	PSK       string     `json:"psk"`                 // 32-byte hex pre-shared key
	AutoMesh  bool       `json:"auto_mesh"`           // enable dynamic RTT/loss failover
	ProbeMS   int        `json:"probe_ms"`            // health probe interval in ms
	MTU       int        `json:"mtu"`                 // default path MTU (0 = auto)
	Endpoints []Endpoint `json:"endpoints"`
	Forwards  []Forward  `json:"forwards"`
	CertFile  string     `json:"cert_file,omitempty"` // optional TLS cert for realitymux
	KeyFile   string     `json:"key_file,omitempty"`  // optional TLS key for realitymux
}

// GeneratePSK creates a cryptographically secure 256-bit hex key.
func GeneratePSK() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// DefaultConfig creates a sensible smart Auto-Mesh config for a new tunnel.
func DefaultConfig(role Role, iranHost string, basePort int) (*Config, error) {
	psk, err := GeneratePSK()
	if err != nil {
		return nil, err
	}
	if basePort <= 0 {
		basePort = 7000
	}
	host := iranHost
	if host == "" {
		host = "0.0.0.0"
	}
	return &Config{
		Name:     "main",
		Role:     role,
		PSK:      psk,
		AutoMesh: true,
		ProbeMS:  1500,
		MTU:      1280,
		Endpoints: []Endpoint{
			{Protocol: "hyperbbrx", Address: fmt.Sprintf("%s:%d", host, basePort), Priority: 1, Enabled: true, FECRatio: 0},
			{Protocol: "quicmasque", Address: fmt.Sprintf("%s:%d", host, basePort+1), Priority: 2, Enabled: true},
			{Protocol: "realitymux", Address: fmt.Sprintf("%s:%d", host, basePort+2), Priority: 3, Enabled: true, Domain: "www.cloudflare.com"},
			{Protocol: "stealthraw", Address: fmt.Sprintf("%s:%d", host, basePort+3), Priority: 4, Enabled: true},
			{Protocol: "ghostdns", Address: fmt.Sprintf("%s:%d", host, 5353), Priority: 5, Enabled: true, Domain: "t.example.com"},
			{Protocol: "icmppulse", Address: fmt.Sprintf("%s:%d", host, basePort+4), Priority: 6, Enabled: true},
			{Protocol: "espraw", Address: fmt.Sprintf("%s:%d", host, basePort+5), Priority: 7, Enabled: true},
			{Protocol: "titanl3", Address: fmt.Sprintf("%s:%d", host, basePort+6), Priority: 8, Enabled: true},
			{Protocol: "emergencycore", Address: fmt.Sprintf("%s:%d", host, basePort+7), Priority: 9, Enabled: true},
		},
		Forwards: []Forward{
			{Listen: "0.0.0.0:8443", Target: "127.0.0.1:8443", Proto: "tcp"},
		},
	}, nil
}

// Validate checks critical invariants.
func (c *Config) Validate() error {
	if c.Role != RoleIran && c.Role != RoleKharej {
		return fmt.Errorf("invalid role %q (must be iran or kharej)", c.Role)
	}
	if len(c.PSK) < 32 {
		return errors.New("psk must be at least 32 hex characters")
	}
	if _, err := hex.DecodeString(c.PSK); err != nil {
		return fmt.Errorf("psk must be valid hex: %w", err)
	}
	if len(c.Endpoints) == 0 {
		return errors.New("at least one endpoint is required")
	}
	if c.ProbeMS <= 0 {
		c.ProbeMS = 1500
	}
	return nil
}

// Save writes configuration to disk with restrictive permissions (0600).
func (c *Config) Save(path string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// Load reads and validates a configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// ShareLink encodes a Kharej-side client configuration into an ultra-compact `ittunnel://` URI.
// Format v2 (binary, ~70 chars): [0x02][basePort:2][psk:32][hostLen:1][host][mtu:2]
func (c *Config) ShareLink(publicHost string) (string, error) {
	host := strings.TrimSpace(publicHost)
	if host == "" && len(c.Endpoints) > 0 {
		addr := c.Endpoints[0].Address
		if idx := strings.LastIndex(addr, ":"); idx != -1 {
			host = strings.Trim(addr[:idx], "[]")
		}
	}
	basePort := uint16(7000)
	if len(c.Endpoints) > 0 {
		addr := c.Endpoints[0].Address
		if idx := strings.LastIndex(addr, ":"); idx != -1 {
			if p, err := strconv.Atoi(addr[idx+1:]); err == nil && p > 0 && p < 65536 {
				basePort = uint16(p)
			}
		}
	}
	pskBytes, err := hex.DecodeString(c.PSK)
	if err != nil || len(pskBytes) < 16 {
		return "", errors.New("invalid PSK for share link")
	}
	if len(pskBytes) > 32 {
		pskBytes = pskBytes[:32]
	}
	if len(host) > 255 {
		return "", errors.New("host too long for compact share link")
	}
	buf := make([]byte, 0, 1+2+1+len(pskBytes)+1+len(host)+1)
	buf = append(buf, 0x02)
	var bp [2]byte
	binary.BigEndian.PutUint16(bp[:], basePort)
	buf = append(buf, bp[:]...)
	buf = append(buf, byte(len(pskBytes)))
	buf = append(buf, pskBytes...)
	buf = append(buf, byte(len(host)))
	buf = append(buf, host...)
	// Optional trailing 2-byte bitmask of enabled protocols (supports up to 16 protocols)
	order := []string{"hyperbbrx", "quicmasque", "realitymux", "stealthraw", "ghostdns", "icmppulse", "espraw", "titanl3", "emergencycore"}
	var mask uint16
	for _, ep := range c.Endpoints {
		if !ep.Enabled {
			continue
		}
		for bit, name := range order {
			if ep.Protocol == name {
				mask |= 1 << uint(bit)
			}
		}
	}
	if mask == 0 {
		mask = 0x1FF
	}
	var mb [2]byte
	binary.BigEndian.PutUint16(mb[:], mask)
	buf = append(buf, mb[:]...)
	return "iT-Tunnel://" + base64.RawURLEncoding.EncodeToString(buf), nil
}

// ParseShareLink decodes both compact v2 binary and legacy JSON `iT-Tunnel://` / `ittunnel://` URIs.
func ParseShareLink(link string) (*Config, error) {
	s := strings.TrimSpace(link)
	lower := strings.ToLower(s)
	var body string
	switch {
	case strings.HasPrefix(lower, "it-tunnel://"):
		body = s[len("it-tunnel://"):]
	case strings.HasPrefix(lower, "ittunnel://"):
		body = s[len("ittunnel://"):]
	default:
		return nil, errors.New("link must start with iT-Tunnel://")
	}
	if u, err := url.Parse(s); err == nil && u.Host != "" && strings.Contains(body, "?") {
		body = u.Host
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("invalid link encoding: %w", err)
	}
	// Compact v2 binary format
	if len(raw) >= 5 && raw[0] == 0x02 {
		basePort := int(binary.BigEndian.Uint16(raw[1:3]))
		pskLen := int(raw[3])
		if 4+pskLen+1 > len(raw) || pskLen < 16 {
			return nil, errors.New("corrupt compact link (psk)")
		}
		pskHex := hex.EncodeToString(raw[4 : 4+pskLen])
		off := 4 + pskLen
		hostLen := int(raw[off])
		off++
		if off+hostLen > len(raw) {
			return nil, errors.New("corrupt compact link (host)")
		}
		host := string(raw[off : off+hostLen])
		off += hostLen
		cfg, err := DefaultConfig(RoleKharej, host, basePort)
		if err != nil {
			return nil, err
		}
		cfg.PSK = pskHex
		// Apply optional trailing 1-byte (legacy) or 2-byte enabled-protocol bitmask
		if off < len(raw) {
			order := []string{"hyperbbrx", "quicmasque", "realitymux", "stealthraw", "ghostdns", "icmppulse", "espraw", "titanl3", "emergencycore"}
			var mask uint16
			if len(raw)-off >= 2 {
				mask = binary.BigEndian.Uint16(raw[off : off+2])
			} else {
				mask = uint16(raw[off])
			}
			if mask != 0 {
				enabledCount := 0
				for i := range cfg.Endpoints {
					for bit, name := range order {
						if cfg.Endpoints[i].Protocol == name {
							cfg.Endpoints[i].Enabled = (mask & (1 << uint(bit))) != 0
							if cfg.Endpoints[i].Enabled {
								enabledCount++
							}
						}
					}
				}
				if enabledCount <= 1 {
					cfg.AutoMesh = false
				}
			}
		}
		// Keep ghostdns on port 5353 with the same host
		for i := range cfg.Endpoints {
			cfg.Endpoints[i].Address = replaceHost(cfg.Endpoints[i].Address, host)
		}
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	// Legacy JSON format fallback
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("invalid link payload: %w", err)
	}
	c.Role = RoleKharej
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func replaceHost(addr, newHost string) string {
	if newHost == "" {
		return addr
	}
	idx := strings.LastIndex(addr, ":")
	if idx == -1 {
		return newHost
	}
	host := addr[:idx]
	port := addr[idx:]
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		if strings.Contains(newHost, ":") {
			return "[" + newHost + "]" + port
		}
		return newHost + port
	}
	return addr
}
