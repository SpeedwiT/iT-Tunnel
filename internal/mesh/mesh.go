package mesh

import (
	"math"
	"sort"
	"sync"
	"time"
)

// Tier classifies protocols by purpose so Auto-Mesh always tries fast/low-ping paths first
// and gracefully falls back to stealth or survival transports during severe restrictions.
type Tier int

const (
	TierPerformance Tier = 1 // HyperBBR-X, QUIC-Masque
	TierStealth     Tier = 2 // Reality-Mux, Stealth-Raw
	TierSurvival    Tier = 3 // Ghost-DNS, ICMP-Pulse
)

// LinkStats tracks smoothed live telemetry for one tunnel endpoint.
type LinkStats struct {
	Name       string        `json:"name"`
	Protocol   string        `json:"protocol"`
	Address    string        `json:"address"`
	Tier       Tier          `json:"tier"`
	Priority   int           `json:"priority"`
	Alive      bool          `json:"alive"`
	RTT        time.Duration `json:"rtt_ns"`
	Jitter     time.Duration `json:"jitter_ns"`
	Loss       float64       `json:"loss"`       // 0.0 .. 1.0
	Score      float64       `json:"score"`      // lower is better
	LastSeen   time.Time     `json:"last_seen"`
	FailStreak int           `json:"fail_streak"`
	Sent       uint64        `json:"sent"`
	Lost       uint64        `json:"lost"`
	MTU        int           `json:"mtu"`
}

// Engine continuously scores every configured endpoint and picks the optimal active route
// with instant failover when RTT spikes, packet loss climbs, or probes fail.
type Engine struct {
	mu      sync.RWMutex
	links   map[string]*LinkStats
	active  string
	onShift func(from, to string, reason string)
}

// New creates an Auto-Mesh Engine.
func New(onShift func(from, to, reason string)) *Engine {
	return &Engine{
		links:   make(map[string]*LinkStats),
		onShift: onShift,
	}
}

// Register adds an endpoint to the mesh telemetry table.
func (e *Engine) Register(name, proto, addr string, tier Tier, priority, mtu int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if mtu <= 0 {
		mtu = 1280
	}
	e.links[name] = &LinkStats{
		Name:     name,
		Protocol: proto,
		Address:  addr,
		Tier:     tier,
		Priority: priority,
		MTU:      mtu,
	}
}

// RecordProbeSuccess updates EWMA RTT, jitter, and loss after a probe echo returns.
func (e *Engine) RecordProbeSuccess(name string, rtt time.Duration) {
	e.mu.Lock()
	st, ok := e.links[name]
	if !ok {
		e.mu.Unlock()
		return
	}
	st.Alive = true
	st.FailStreak = 0
	st.Sent++
	st.LastSeen = time.Now()
	if st.RTT == 0 {
		st.RTT = rtt
		st.Jitter = 0
	} else {
		diff := rtt - st.RTT
		if diff < 0 {
			diff = -diff
		}
		st.Jitter = time.Duration(float64(st.Jitter)*0.75 + float64(diff)*0.25)
		st.RTT = time.Duration(float64(st.RTT)*0.7 + float64(rtt)*0.3)
	}
	st.Loss = st.Loss * 0.85
	st.Score = computeScore(st)
	prev, next := e.active, e.pickBestLocked()
	e.active = next
	cb := e.onShift
	e.mu.Unlock()
	if cb != nil && prev != next && next != "" {
		cb(prev, next, "better_score")
	}
}

// RecordProbeFailure increases loss & fail streak and triggers immediate failover.
func (e *Engine) RecordProbeFailure(name string) {
	e.mu.Lock()
	st, ok := e.links[name]
	if !ok {
		e.mu.Unlock()
		return
	}
	st.Sent++
	st.Lost++
	st.FailStreak++
	st.Loss = math.Min(1.0, st.Loss*0.7+0.3)
	if st.FailStreak >= 2 {
		st.Alive = false
	}
	st.Score = computeScore(st)
	prev, next := e.active, e.pickBestLocked()
	e.active = next
	cb := e.onShift
	e.mu.Unlock()
	if cb != nil && prev != next && next != "" {
		cb(prev, next, "probe_failure")
	}
}

// Active returns the currently selected best endpoint name.
func (e *Engine) Active() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.active
}

// Snapshot returns a sorted copy of all link stats (best first).
func (e *Engine) Snapshot() []LinkStats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]LinkStats, 0, len(e.links))
	for _, s := range e.links {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Alive != out[j].Alive {
			return out[i].Alive
		}
		if out[i].Score != out[j].Score {
			return out[i].Score < out[j].Score
		}
		return out[i].Priority < out[j].Priority
	})
	return out
}

func (e *Engine) pickBestLocked() string {
	var best *LinkStats
	for _, s := range e.links {
		if !s.Alive {
			continue
		}
		if best == nil || s.Score < best.Score || (s.Score == best.Score && s.Priority < best.Priority) {
			best = s
		}
	}
	if best == nil {
		return ""
	}
	return best.Name
}

// computeScore favors low RTT, low jitter, low loss, and higher tier preference.
func computeScore(s *LinkStats) float64 {
	if !s.Alive {
		return math.MaxFloat64
	}
	rttMS := float64(s.RTT) / float64(time.Millisecond)
	jitMS := float64(s.Jitter) / float64(time.Millisecond)
	lossPenalty := s.Loss * 600.0
	tierBias := float64(s.Tier-1) * 45.0
	prioBias := float64(s.Priority) * 3.0
	return rttMS + jitMS*1.5 + lossPenalty + tierBias + prioBias
}

// SafeMSS computes TCP MSS clamping size to prevent IXP fragmentation blackholes.
func SafeMSS(pathMTU int) int {
	if pathMTU <= 0 {
		pathMTU = 1280
	}
	// IPv4 (20) + TCP (20) + tunnel overhead (~60)
	mss := pathMTU - 100
	if mss < 536 {
		return 536
	}
	if mss > 1380 {
		return 1380
	}
	return mss
}
