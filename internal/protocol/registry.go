package protocol

import (
	"context"
	"fmt"
	"net"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
)

// Spec describes one of the 6 engineered iT Tunnel protocols.
type Spec struct {
	Name        string
	DisplayName string
	Tier        mesh.Tier
	Transport   string // udp, tcp, dns, icmp
	Summary     string
	SummaryFA   string
	LowLatency  bool
	Survival    bool
}

// Transport is the unified interface every iT Tunnel protocol implements.
type Transport interface {
	Spec() Spec
	Listen(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Listener, error)
	Dial(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Conn, error)
}

var registry = map[string]Transport{}

func register(t Transport) {
	registry[t.Spec().Name] = t
}

// Get returns a registered protocol by name.
func Get(name string) (Transport, error) {
	t, ok := registry[name]
	if !ok {
		return nil, fmt.Errorf("unknown protocol %q", name)
	}
	return t, nil
}

// All returns all 9 registered iT Tunnel protocols in smart priority order.
func All() []Spec {
	order := []string{
		"hyperbbrx",
		"quicmasque",
		"realitymux",
		"stealthraw",
		"ghostdns",
		"icmppulse",
		"espraw",
		"titanl3",
		"emergencycore",
	}
	out := make([]Spec, 0, len(order))
	for _, k := range order {
		if t, ok := registry[k]; ok {
			out = append(out, t.Spec())
		}
	}
	return out
}
