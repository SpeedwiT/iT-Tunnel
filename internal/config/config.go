package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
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
	Protocol string `json:"protocol"`          // hyperbbrx, quicmasque, realitymux, stealthraw, ghostdns, icmppulse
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

// ShareLink encodes a Kharej-side client configuration into an `ittunnel://` URI.
func (c *Config) ShareLink(publicHost string) (string, error) {
	clone := *c
	clone.Role = RoleKharej
	clone.CertFile = ""
	clone.KeyFile = ""
	clone.Endpoints = make([]Endpoint, len(c.Endpoints))
	for i, ep := range c.Endpoints {
		ep.Address = replaceHost(ep.Address, publicHost)
		clone.Endpoints[i] = ep
	}
	raw, err := json.Marshal(&clone)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	return "ittunnel://" + enc, nil
}

// ParseShareLink decodes an `ittunnel://` URI back into a Kharej Config.
func ParseShareLink(link string) (*Config, error) {
	s := strings.TrimSpace(link)
	if !strings.HasPrefix(s, "ittunnel://") {
		return nil, errors.New("link must start with ittunnel://")
	}
	body := strings.TrimPrefix(s, "ittunnel://")
	if u, err := url.Parse(s); err == nil && u.Host != "" && strings.Contains(body, "?") {
		body = u.Host
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("invalid link encoding: %w", err)
	}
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
