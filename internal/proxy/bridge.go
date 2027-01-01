package proxy

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/frame"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
	"github.com/SpeedwiT/iT-Tunnel/internal/protocol"
)

// LiveStatePath holds the lightweight JSON heartbeat written by Server/Client.
const LiveStatePath = "/tmp/ittunnel.state"

// LiveState represents real-time peer connectivity for the CLI status bar.
type LiveState struct {
	Role        string  `json:"role"`
	Running     bool    `json:"running"`
	Connected   int     `json:"connected"`
	RTTMS       int64   `json:"rtt_ms"`
	DLMbps      float64 `json:"dl_mbps,omitempty"`
	ActiveProto string  `json:"active_proto,omitempty"`
	PeerIP      string  `json:"peer_ip,omitempty"`
	UpdatedAt   int64   `json:"updated_at"` // unix seconds
}

// LiveStatePathFor returns the per-tunnel live state file path.
func LiveStatePathFor(name string) string {
	n := strings.TrimSpace(name)
	if n == "" || n == "main" {
		return LiveStatePath
	}
	return "/tmp/ittunnel-" + n + ".state"
}

func writeLiveState(name, role string, running bool, connected int, rttMS int64, dlMbps float64, activeProto, peerIP string) {
	st := LiveState{
		Role:        role,
		Running:     running,
		Connected:   connected,
		RTTMS:       rttMS,
		DLMbps:      dlMbps,
		ActiveProto: activeProto,
		PeerIP:      peerIP,
		UpdatedAt:   time.Now().Unix(),
	}
	if data, err := json.Marshal(st); err == nil {
		_ = os.WriteFile(LiveStatePathFor(name), data, 0o600)
	}
}

func extractIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func bestLinkInfo(m *mesh.Engine) (int64, string) {
	for _, s := range m.Snapshot() {
		if s.Alive {
			return s.RTT.Milliseconds(), s.Protocol
		}
	}
	return 0, ""
}

var pingAvgRe = regexp.MustCompile(`=\s*[\d.]+/([\d.]+)/`)

func quickRemoteRTT(remoteAddr net.Addr) int64 {
	if remoteAddr == nil {
		return 0
	}
	host, _, err := net.SplitHostPort(remoteAddr.String())
	if err != nil {
		host = remoteAddr.String()
	}
	if host == "" || host == "127.0.0.1" || host == "::1" {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ping", "-c", "1", "-W", "1", host).CombinedOutput()
	if err != nil {
		return 0
	}
	if m := pingAvgRe.FindStringSubmatch(string(out)); len(m) == 2 {
		if ms, e := strconv.ParseFloat(strings.TrimSpace(m[1]), 64); e == nil && ms > 0 {
			return int64(ms + 0.5)
		}
	}
	return 0
}

// Server runs on the Iran entry node.
// It listens on all enabled transport endpoints (HyperBBR-X, QUIC-Masque, Reality-Mux,
// Stealth-Raw, Ghost-DNS, ICMP-Pulse), accepts authenticated Kharej uplinks, and forwards
// public user ports from cfg.Forwards across the highest-scoring active uplink.
type Server struct {
	cfg    *config.Config
	mesh   *mesh.Engine
	logger *log.Logger

	mu      sync.RWMutex
	uplinks []*uplink
	rxBytes atomic.Int64
	txBytes atomic.Int64
}

type uplink struct {
	name     string
	proto    string
	conn     net.Conn
	wmu      sync.Mutex
	mu       sync.Mutex
	streams  map[uint32]net.Conn
	lastSeen atomic.Int64 // unix seconds of last received frame
	closed   chan struct{}
	once     sync.Once
}

const (
	muxMagic0 byte = 0xA7
	muxMagic1 byte = 0x5E
)

func (u *uplink) send(f frame.Frame) error {
	raw := f.Encode()
	pkt := make([]byte, 4+len(raw))
	pkt[0] = muxMagic0
	pkt[1] = muxMagic1
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(raw)))
	copy(pkt[4:], raw)
	u.wmu.Lock()
	defer u.wmu.Unlock()
	_, err := u.conn.Write(pkt)
	return err
}

func (u *uplink) close() {
	u.once.Do(func() {
		close(u.closed)
		_ = u.conn.Close()
		u.mu.Lock()
		for id, c := range u.streams {
			_ = c.Close()
			delete(u.streams, id)
		}
		u.mu.Unlock()
	})
}

func readFrame(r io.Reader) (frame.Frame, error) {
	// Self-synchronizing reader: scans for muxMagic0/muxMagic1 so a single dropped or
	// out-of-order datagram NEVER tears down the uplink for all other users.
	var b [1]byte
	var lb [2]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return frame.Frame{}, err
		}
		if b[0] != muxMagic0 {
			continue
		}
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return frame.Frame{}, err
		}
		if b[0] != muxMagic1 {
			continue
		}
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return frame.Frame{}, err
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		if n < frame.HeaderSize || n > frame.HeaderSize+frame.MaxFramePayload {
			continue
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return frame.Frame{}, err
		}
		f, err := frame.Decode(buf)
		if err != nil {
			continue
		}
		return f, nil
	}
}

// NewServer constructs an iT Tunnel Iran server.
func NewServer(cfg *config.Config, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.Default()
	}
	m := mesh.New(func(from, to, reason string) {
		logger.Printf("[auto-mesh] route shift: %s -> %s (%s)", from, to, reason)
	})
	return &Server{cfg: cfg, mesh: m, logger: logger}
}

// Run starts all enabled protocol listeners and forward ports until ctx is canceled.
func (s *Server) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	started := 0
	for _, ep := range s.cfg.Endpoints {
		if !ep.Enabled {
			continue
		}
		tr, err := protocol.Get(ep.Protocol)
		if err != nil {
			s.logger.Printf("[warn] skip unknown protocol %s: %v", ep.Protocol, err)
			continue
		}
		ln, err := tr.Listen(ctx, ep, s.cfg)
		if err != nil {
			s.logger.Printf("[warn] %s listen %s failed: %v", tr.Spec().DisplayName, ep.Address, err)
			continue
		}
		started++
		s.mesh.Register(ep.Protocol+"@"+ep.Address, ep.Protocol, ep.Address, tr.Spec().Tier, ep.Priority, ep.MTU)
		s.logger.Printf("[listen] %-12s %s (tier=%d, safe-mss=%d)", tr.Spec().DisplayName, ep.Address, tr.Spec().Tier, mesh.SafeMSS(s.cfg.MTU))
		wg.Add(1)
		go func(l net.Listener, e config.Endpoint) {
			defer wg.Done()
			s.acceptLoop(ctx, l, e)
		}(ln, ep)
	}
	if started == 0 {
		return errors.New("no transport listeners could start")
	}

	var nextStream atomic.Uint32
	for _, fw := range s.cfg.Forwards {
		if fw.Proto != "" && fw.Proto != "tcp" {
			s.logger.Printf("[warn] skipping non-tcp forward %s (%s)", fw.Listen, fw.Proto)
			continue
		}
		fln, err := net.Listen("tcp", fw.Listen)
		if err != nil {
			return fmt.Errorf("forward listen %s: %w", fw.Listen, err)
		}
		s.logger.Printf("[forward] %s -> %s (tcp)", fw.Listen, fw.Target)
		go func() {
			<-ctx.Done()
			_ = fln.Close()
		}()
		wg.Add(1)
		go func(l net.Listener, target string) {
			defer wg.Done()
			for {
				uc, err := l.Accept()
				if err != nil {
					return
				}
				if nc, ok := uc.(*net.TCPConn); ok {
					_ = nc.SetNoDelay(true)
				}
				up := s.pickUplink()
				if up == nil {
					_ = uc.Close()
					continue
				}
				id := nextStream.Add(1)
				up.mu.Lock()
				up.streams[id] = uc
				up.mu.Unlock()
				if err := up.send(frame.Frame{Type: frame.TypeOpen, StreamID: id, Payload: []byte(target)}); err != nil {
					up.mu.Lock()
					delete(up.streams, id)
					up.mu.Unlock()
					_ = uc.Close()
					continue
				}
				go s.pipeUserToUplink(up, id, uc)
			}
		}(fln, fw.Target)
	}

	writeLiveState(s.cfg.Name, string(s.cfg.Role), true, 0, 0, 0, "", "")
	go func() {
		tk := time.NewTicker(3 * time.Second)
		defer tk.Stop()
		var lastTotal int64
		var peakMbps float64
		for {
			select {
			case <-ctx.Done():
				writeLiveState(s.cfg.Name, string(s.cfg.Role), false, 0, 0, 0, "", "")
				return
			case <-tk.C:
				// Prune stale uplinks (e.g. after Kharej restart on connectionless raw ICMP/ESP)
				nowSec := time.Now().Unix()
				var stale []*uplink
				s.mu.RLock()
				for _, u := range s.uplinks {
					if ls := u.lastSeen.Load(); ls > 0 && nowSec-ls > 15 {
						stale = append(stale, u)
					}
				}
				s.mu.RUnlock()
				for _, u := range stale {
					s.logger.Printf("[uplink] pruning stale session %s (%s)", u.name, u.conn.RemoteAddr())
					u.close()
					s.removeUplink(u)
				}

				s.mu.RLock()
				n := len(s.uplinks)
				var rem net.Addr
				var proto string
				if n > 0 {
					last := s.uplinks[n-1]
					rem = last.conn.RemoteAddr()
					proto = last.proto
				}
				s.mu.RUnlock()
				cur := s.rxBytes.Load() + s.txBytes.Load()
				delta := cur - lastTotal
				lastTotal = cur
				mbps := (float64(delta) * 8.0) / (3.0 * 1_000_000.0)
				if mbps > peakMbps {
					peakMbps = mbps
				}
				showMbps := mbps
				if showMbps < 0.01 {
					showMbps = peakMbps
				}
				var rtt int64
				peerIP := ""
				if n > 0 {
					rtt = quickRemoteRTT(rem)
					peerIP = extractIP(rem)
				}
				writeLiveState(s.cfg.Name, string(s.cfg.Role), true, n, rtt, showMbps, proto, peerIP)
			}
		}
	}()

	<-ctx.Done()
	wg.Wait()
	writeLiveState(s.cfg.Name, string(s.cfg.Role), false, 0, 0, 0, "", "")
	return nil
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener, ep config.Endpoint) {
	name := ep.Protocol + "@" + ep.Address
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			return
		}
		up := &uplink{
			name:    name,
			proto:   ep.Protocol,
			conn:    conn,
			streams: make(map[uint32]net.Conn),
			closed:  make(chan struct{}),
		}
		up.lastSeen.Store(time.Now().Unix())
		s.mu.Lock()
		// Evict only truly stale sessions (>6s silent) on the same (protocol, peerIP)
		// so a short-lived `ittunnel test` never kills an active daemon uplink.
		peerIP := extractIP(conn.RemoteAddr())
		nowSec := time.Now().Unix()
		var evicted []*uplink
		kept := s.uplinks[:0]
		for _, old := range s.uplinks {
			if old.name == name && extractIP(old.conn.RemoteAddr()) == peerIP && peerIP != "127.0.0.1" && peerIP != "::1" && nowSec-old.lastSeen.Load() > 6 {
				evicted = append(evicted, old)
				continue
			}
			kept = append(kept, old)
		}
		s.uplinks = append(kept, up)
		n := len(s.uplinks)
		s.mu.Unlock()
		for _, old := range evicted {
			old.close()
		}
		writeLiveState(s.cfg.Name, string(s.cfg.Role), true, n, 0, 0, ep.Protocol, extractIP(conn.RemoteAddr()))
		s.mesh.RecordProbeSuccess(name, 10*time.Millisecond)
		s.logger.Printf("[uplink] connected via %s from %s", ep.Protocol, conn.RemoteAddr())
		go s.readUplink(up)
	}
}

func (s *Server) readUplink(up *uplink) {
	defer func() {
		up.close()
		s.removeUplink(up)
		s.mesh.RecordProbeFailure(up.name)
	}()
	for {
		f, err := readFrame(up.conn)
		if err != nil {
			s.logger.Printf("[uplink] read error %s: %v", up.name, err)
			return
		}
		up.lastSeen.Store(time.Now().Unix())
		s.rxBytes.Add(int64(len(f.Payload)))
		switch f.Type {
		case frame.TypeProbe:
			s.txBytes.Add(int64(len(f.Payload)))
			_ = up.send(frame.Frame{Type: frame.TypeProbeAck, Seq: f.Seq, Payload: f.Payload})
		case frame.TypeData:
			up.mu.Lock()
			c := up.streams[f.StreamID]
			up.mu.Unlock()
				if c != nil {
					_ = c.SetWriteDeadline(time.Now().Add(1500 * time.Millisecond))
					if _, err := c.Write(f.Payload); err != nil {
						_ = c.Close()
					}
				}
		case frame.TypeClose:
			up.mu.Lock()
			c := up.streams[f.StreamID]
			delete(up.streams, f.StreamID)
			up.mu.Unlock()
			if c != nil {
				_ = c.Close()
			}
		}
	}
}

const streamIdleTimeout = 90 * time.Second

func tuneTCPConn(c net.Conn) {
	if nc, ok := c.(*net.TCPConn); ok {
		_ = nc.SetNoDelay(true)
		_ = nc.SetKeepAlive(true)
		_ = nc.SetKeepAlivePeriod(30 * time.Second)
	}
}

func (s *Server) pipeUserToUplink(up *uplink, id uint32, c net.Conn) {
	tuneTCPConn(c)
	defer func() {
		_ = c.Close()
		up.mu.Lock()
		delete(up.streams, id)
		up.mu.Unlock()
		_ = up.send(frame.Frame{Type: frame.TypeClose, StreamID: id})
	}()
	// Keep each frame <= 1000B payload (~1017B encoded) so it fits inside
	// ONE single atomic raw IP packet on ICMP-Pulse, ESP-Raw, and Titan-L3.
	buf := make([]byte, 1000)
	for {
		_ = c.SetReadDeadline(time.Now().Add(streamIdleTimeout))
		n, err := c.Read(buf)
		if n > 0 {
			part := make([]byte, n)
			copy(part, buf[:n])
			if werr := up.send(frame.Frame{Type: frame.TypeData, StreamID: id, Payload: part}); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) pickUplink() *uplink {
	active := s.mesh.Active()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.uplinks) == 0 {
		return nil
	}
	// Prefer the NEWEST live uplink matching the active route.
	for i := len(s.uplinks) - 1; i >= 0; i-- {
		if s.uplinks[i].name == active {
			return s.uplinks[i]
		}
	}
	return s.uplinks[len(s.uplinks)-1]
}

func (s *Server) removeUplink(target *uplink) {
	s.mu.Lock()
	for i, u := range s.uplinks {
		if u == target {
			s.uplinks = append(s.uplinks[:i], s.uplinks[i+1:]...)
			break
		}
	}
	n := len(s.uplinks)
	s.mu.Unlock()
	rtt, proto := bestLinkInfo(s.mesh)
	writeLiveState(s.cfg.Name, string(s.cfg.Role), true, n, rtt, 0, proto, "")
}

// Client runs on the Kharej (outside) node and maintains smart Auto-Mesh uplinks to Iran.
type Client struct {
	cfg       *config.Config
	mesh      *mesh.Engine
	logger    *log.Logger
	connected atomic.Int32
}

// NewClient constructs an iT Tunnel Kharej client.
func NewClient(cfg *config.Config, logger *log.Logger) *Client {
	if logger == nil {
		logger = log.Default()
	}
	m := mesh.New(func(from, to, reason string) {
		logger.Printf("[auto-mesh] uplink shift: %s -> %s (%s)", from, to, reason)
	})
	return &Client{cfg: cfg, mesh: m, logger: logger}
}

// Run dials every enabled endpoint in parallel, monitors RTT/loss, and serves forwarded streams.
func (c *Client) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, ep := range c.cfg.Endpoints {
		if !ep.Enabled {
			continue
		}
		tr, err := protocol.Get(ep.Protocol)
		if err != nil {
			continue
		}
		name := ep.Protocol + "@" + ep.Address
		c.mesh.Register(name, ep.Protocol, ep.Address, tr.Spec().Tier, ep.Priority, ep.MTU)
		wg.Add(1)
		go func(t protocol.Transport, e config.Endpoint) {
			defer wg.Done()
			c.maintainEndpoint(ctx, t, e)
		}(tr, ep)
	}
	writeLiveState(c.cfg.Name, string(c.cfg.Role), true, 0, 0, 0, "", "")
	go func() {
		tk := time.NewTicker(3 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				writeLiveState(c.cfg.Name, string(c.cfg.Role), false, 0, 0, 0, "", "")
				return
			case <-tk.C:
				rtt, proto := bestLinkInfo(c.mesh)
				writeLiveState(c.cfg.Name, string(c.cfg.Role), true, int(c.connected.Load()), rtt, 0, proto, "")
			}
		}
	}()
	<-ctx.Done()
	wg.Wait()
	writeLiveState(c.cfg.Name, string(c.cfg.Role), false, 0, 0, 0, "", "")
	return nil
}

func (c *Client) maintainEndpoint(ctx context.Context, tr protocol.Transport, ep config.Endpoint) {
	name := ep.Protocol + "@" + ep.Address
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		conn, err := tr.Dial(ctx, ep, c.cfg)
		if err != nil {
			c.mesh.RecordProbeFailure(name)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		// Only mark connected after a real frame (e.g. TypeProbeAck) arrives from Iran.
		c.logger.Printf("[dialed] %-12s %s (waiting peer echo)", tr.Spec().DisplayName, ep.Address)
		c.serveConn(ctx, name, conn)
		c.mesh.RecordProbeFailure(name)
	}
}

func (c *Client) serveConn(ctx context.Context, name string, conn net.Conn) {
	up := &uplink{
		name:    name,
		conn:    conn,
		streams: make(map[uint32]net.Conn),
		closed:  make(chan struct{}),
	}
	var verified atomic.Bool
	defer func() {
		up.close()
		if verified.Load() {
			rtt, proto := bestLinkInfo(c.mesh)
			writeLiveState(c.cfg.Name, string(c.cfg.Role), true, int(c.connected.Add(-1)), rtt, 0, proto, "")
		}
	}()

	// Send an immediate initial probe right on connect so status flips to ACTIVE within ~40ms.
	go func() {
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
		_ = up.send(frame.Frame{Type: frame.TypeProbe, Seq: 0, Payload: ts[:]})
	}()

	// Lightweight keepalive + RTT probe loop
	probeEvery := time.Duration(c.cfg.ProbeMS) * time.Millisecond
	if probeEvery < 500*time.Millisecond {
		probeEvery = 1500 * time.Millisecond
	}
	go func() {
		ticker := time.NewTicker(probeEvery)
		defer ticker.Stop()
		var seq atomic.Uint32
		for {
			select {
			case <-ctx.Done():
				up.close()
				return
			case <-up.closed:
				return
			case <-ticker.C:
				var ts [8]byte
				binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
				_ = up.send(frame.Frame{Type: frame.TypeProbe, Seq: seq.Add(1), Payload: ts[:]})
			}
		}
	}()

	for {
		f, err := readFrame(conn)
		if err != nil {
			c.logger.Printf("[disconnected] %s: %v", name, err)
			return
		}
		switch f.Type {
		case frame.TypeProbeAck:
			if len(f.Payload) == 8 {
				sent := time.Unix(0, int64(binary.BigEndian.Uint64(f.Payload)))
				c.mesh.RecordProbeSuccess(name, time.Since(sent))
			}
			if verified.CompareAndSwap(false, true) {
				c.logger.Printf("[connected] %s (verified peer echo)", name)
				rtt, proto := bestLinkInfo(c.mesh)
				writeLiveState(c.cfg.Name, string(c.cfg.Role), true, int(c.connected.Add(1)), rtt, 0, proto, "")
			}
		case frame.TypeOpen:
			target := string(f.Payload)
			id := f.StreamID
			go c.openTarget(up, id, target)
		case frame.TypeData:
			up.mu.Lock()
			tc := up.streams[f.StreamID]
			up.mu.Unlock()
			if tc != nil {
				_ = tc.SetWriteDeadline(time.Now().Add(1500 * time.Millisecond))
				if _, err := tc.Write(f.Payload); err != nil {
					_ = tc.Close()
				}
			}
		case frame.TypeClose:
			up.mu.Lock()
			tc := up.streams[f.StreamID]
			delete(up.streams, f.StreamID)
			up.mu.Unlock()
			if tc != nil {
				_ = tc.Close()
			}
		}
	}
}

func (c *Client) openTarget(up *uplink, id uint32, target string) {
	tc, err := net.DialTimeout("tcp", target, 8*time.Second)
	if err != nil {
		_ = up.send(frame.Frame{Type: frame.TypeClose, StreamID: id})
		return
	}
	tuneTCPConn(tc)
	up.mu.Lock()
	up.streams[id] = tc
	up.mu.Unlock()
	defer func() {
		_ = tc.Close()
		up.mu.Lock()
		delete(up.streams, id)
		up.mu.Unlock()
		_ = up.send(frame.Frame{Type: frame.TypeClose, StreamID: id})
	}()
	// Keep each frame <= 1000B payload (~1017B encoded) so it fits inside
	// ONE single atomic raw IP packet on ICMP-Pulse, ESP-Raw, and Titan-L3.
	buf := make([]byte, 1000)
	for {
		_ = tc.SetReadDeadline(time.Now().Add(streamIdleTimeout))
		n, err := tc.Read(buf)
		if n > 0 {
			part := make([]byte, n)
			copy(part, buf[:n])
			if werr := up.send(frame.Frame{Type: frame.TypeData, StreamID: id, Payload: part}); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
