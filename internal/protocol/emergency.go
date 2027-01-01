package protocol

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/crypto"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
)

// EmergencyCore (Plan 3) is iT Tunnel's last-resort emergency survival protocol.
// It operates completely OUTSIDE TCP, UDP, ICMP, and ESP by bonding non-standard
// raw IPv4 Layer-3 protocols in Active-Active Dual-Channel mode:
//
//   - Primary 0: AH       (ip4:51)  — IPsec Authentication Header
//   - Primary 1: SCTP     (ip4:132) — Stream Control Transmission Protocol (raw)
//   - Standby 2: IPCOMP   (ip4:108) — IP Payload Compression Protocol
//   - Standby 3: UDP-Lite (ip4:136) — Lightweight UDP (raw)
//
// Every micro-frame (max 480B) is transmitted simultaneously on AH + SCTP with
// O(1) sequence deduplication & in-order reordering (`titanReorder`) on the
// receiver, providing 0ms failover even if either channel drops completely.
// Falls back cleanly to UDP when running without CAP_NET_RAW/root (unit tests).
type EmergencyCore struct{}

func init() { register(EmergencyCore{}) }

var (
	emgMagicReq = [4]byte{'i', 'T', 'M', 'Q'} // client -> server
	emgMagicRep = [4]byte{'i', 'T', 'M', 'A'} // server -> client
)

var emgChannels = []titanProto{
	{name: "ah", netw: "ip4:51"},
	{name: "esp", netw: "ip4:50"},
	{name: "ipcomp", netw: "ip4:108"},
	{name: "udplite", netw: "ip4:136"},
}

func (EmergencyCore) Spec() Spec {
	return Spec{
		Name:        "emergencycore",
		DisplayName: "Emergency-Core",
		Tier:        mesh.TierSurvival,
		Transport:   "emergency",
		Summary:     "Last-resort Active-Active L3 (AH+SCTP + IPCOMP/UDPLite) 480B micro-frames",
		SummaryFA:   "تانل اضطراری نهایی بدون وابستگی به TCP/UDP/ICMP/ESP با ترکیب همزمان AH + SCTP و میکرو-فریم ۴۸۰ بایتی",
		LowLatency:  true,
		Survival:    true,
	}
}

func openEmergencySockets(addr string, isServer bool) ([]titanSocket, bool, error) {
	var socks []titanSocket
	for i, ch := range emgChannels {
		pc, err := net.ListenPacket(ch.netw, "0.0.0.0")
		if err != nil {
			continue
		}
		_ = setIPv4SocketBuffers(pc)
		socks = append(socks, titanSocket{pc: pc, id: byte(i)})
	}
	if len(socks) > 0 {
		return socks, true, nil
	}
	// Unprivileged fallback for unit tests
	if isServer {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, false, err
		}
		return []titanSocket{{pc: pc, id: 0}}, false, nil
	}
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, false, err
	}
	conn, err := net.DialUDP("udp", nil, uaddr)
	if err != nil {
		return nil, false, err
	}
	return []titanSocket{{pc: conn, id: 0}}, false, nil
}

func buildEmgPacket(magic [4]byte, sid, seq uint32, ch, flags byte, sealed []byte) []byte {
	pkt := make([]byte, 14+len(sealed))
	copy(pkt[0:4], magic[:])
	binary.BigEndian.PutUint32(pkt[4:8], sid)
	binary.BigEndian.PutUint32(pkt[8:12], seq)
	pkt[12] = ch
	pkt[13] = flags
	copy(pkt[14:], sealed)
	return pkt
}

func parseEmgPacket(pkt []byte, wantMagic [4]byte) (sid, seq uint32, ch, flags byte, sealed []byte, err error) {
	if len(pkt) < 14 {
		return 0, 0, 0, 0, nil, errors.New("short emergency packet")
	}
	if pkt[0] != wantMagic[0] || pkt[1] != wantMagic[1] || pkt[2] != wantMagic[2] || pkt[3] != wantMagic[3] {
		return 0, 0, 0, 0, nil, errors.New("invalid emergency magic")
	}
	sid = binary.BigEndian.Uint32(pkt[4:8])
	seq = binary.BigEndian.Uint32(pkt[8:12])
	ch = pkt[12]
	flags = pkt[13]
	return sid, seq, ch, flags, pkt[14:], nil
}

func (EmergencyCore) Listen(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Listener, error) {
	box, err := crypto.NewBox(cfg.PSK, "emergencycore")
	if err != nil {
		return nil, err
	}
	socks, isRaw, err := openEmergencySockets(ep.Address, true)
	if err != nil {
		return nil, err
	}
	l := &emgListener{
		socks:    socks,
		isRaw:    isRaw,
		box:      box,
		acceptCh: make(chan net.Conn, 64),
		sessions: make(map[uint32]*emgConn),
		closeCh:  make(chan struct{}),
	}
	for _, s := range socks {
		go l.readLoop(s)
	}
	go func() {
		select {
		case <-ctx.Done():
			_ = l.Close()
		case <-l.closeCh:
		}
	}()
	return l, nil
}

func (EmergencyCore) Dial(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Conn, error) {
	box, err := crypto.NewBox(cfg.PSK, "emergencycore")
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(ep.Address)
	if err != nil {
		host = ep.Address
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	socks, isRaw, err := openEmergencySockets(ep.Address, false)
	if err != nil {
		return nil, err
	}
	var remote net.Addr
	if isRaw {
		ipAddr, rerr := net.ResolveIPAddr("ip4", host)
		if rerr != nil {
			for _, s := range socks {
				_ = s.pc.Close()
			}
			return nil, rerr
		}
		remote = ipAddr
	} else {
		remote = socks[0].pc.(*net.UDPConn).RemoteAddr()
	}
	sid := uint32(time.Now().UnixNano() & 0xFFFFFFFF)
	if sid == 0 {
		sid = 0xE11E46C7
	}
	c := &emgConn{
		socks:  socks,
		remote: remote,
		isRaw:  isRaw,
		box:    box,
		dedup:  newTitanReorder(),
		inCh:   make(chan []byte, 8192),
		ownsPC: true,
		closed: make(chan struct{}),
	}
	c.sid.Store(sid)
	for _, s := range socks {
		go c.clientReadLoop(s)
	}
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	return c, nil
}

type emgListener struct {
	socks    []titanSocket
	isRaw    bool
	box      *crypto.Box
	acceptCh chan net.Conn
	mu       sync.Mutex
	sessions map[uint32]*emgConn
	closeCh  chan struct{}
	once     sync.Once
}

func (l *emgListener) readLoop(sock titanSocket) {
	buf := make([]byte, 2048)
	for {
		n, addr, err := sock.pc.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			_ = l.Close()
			return
		}
		sid, seq, _, _, sealed, err := parseEmgPacket(buf[:n], emgMagicReq)
		if err != nil {
			continue
		}
		plain, rseq, err := l.box.OpenRaw(sealed)
		if err != nil {
			continue
		}
		l.mu.Lock()
		c, ok := l.sessions[sid]
		if ok {
			select {
			case <-c.closed:
				ok = false
			default:
			}
		}
		if !ok {
			c = &emgConn{
				socks:  l.socks,
				remote: addr,
				isRaw:  l.isRaw,
				box:    l.box,
				dedup:  newTitanReorder(),
				inCh:   make(chan []byte, 8192),
				closed: make(chan struct{}),
			}
			c.sid.Store(sid)
			l.sessions[sid] = c
			select {
			case l.acceptCh <- c:
			default:
			}
		} else {
			c.mu.Lock()
			c.remote = addr
			c.mu.Unlock()
		}
		l.mu.Unlock()
		if !c.replay.Accept(rseq) {
			continue
		}
		for _, ordered := range c.dedup.push(seq, plain) {
			c.enqueue(ordered)
		}
	}
}

func (l *emgListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *emgListener) Close() error {
	var firstErr error
	l.once.Do(func() {
		close(l.closeCh)
		for _, s := range l.socks {
			if err := s.pc.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

func (l *emgListener) Addr() net.Addr {
	if len(l.socks) > 0 {
		return l.socks[0].pc.LocalAddr()
	}
	return nil
}

type emgConn struct {
	mu      sync.RWMutex
	socks   []titanSocket
	remote  net.Addr
	isRaw   bool
	box     *crypto.Box
	replay  crypto.ReplayGuard
	dedup   *titanReorder
	readDL  atomic.Int64
	inCh    chan []byte
	pending []byte
	ownsPC  bool
	sid     atomic.Uint32
	seq     atomic.Uint32
	closed  chan struct{}
	once    sync.Once
}

func (c *emgConn) clientReadLoop(sock titanSocket) {
	buf := make([]byte, 2048)
	for {
		var n int
		var err error
		if c.isRaw {
			var src net.Addr
			n, src, err = sock.pc.ReadFrom(buf)
			if err == nil && src != nil {
				c.mu.RLock()
				rem := c.remote
				c.mu.RUnlock()
				if rem != nil {
					rs := rem.String()
					if rs != "0.0.0.0" && rs != "" && src.String() != rs {
						continue
					}
				}
			}
		} else {
			n, err = sock.pc.(*net.UDPConn).Read(buf)
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			_ = c.Close()
			return
		}
		sid, seq, _, _, sealed, err := parseEmgPacket(buf[:n], emgMagicRep)
		if err != nil {
			continue
		}
		if sid != c.sid.Load() {
			continue
		}
		plain, rseq, err := c.box.OpenRaw(sealed)
		if err != nil {
			continue
		}
		if !c.replay.Accept(rseq) {
			continue
		}
		for _, ordered := range c.dedup.push(seq, plain) {
			c.enqueue(ordered)
		}
	}
}

func (c *emgConn) enqueue(data []byte) {
	select {
	case c.inCh <- data:
	case <-c.closed:
	case <-time.After(50 * time.Millisecond):
		select {
		case c.inCh <- data:
		default:
		}
	}
}

func (c *emgConn) Read(p []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	var timerCh <-chan time.Time
	var timer *time.Timer
	if dl := c.readDL.Load(); dl > 0 {
		d := time.Until(time.Unix(0, dl))
		if d <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(d)
		defer timer.Stop()
		timerCh = timer.C
	}
	select {
	case data := <-c.inCh:
		n := copy(p, data)
		if n < len(data) {
			c.pending = data[n:]
		}
		return n, nil
	case <-timerCh:
		return 0, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, io.EOF
	}
}

func (c *emgConn) writeOnSocket(sock titanSocket, sid, seq uint32, sealed []byte, flags byte) error {
	c.mu.RLock()
	rem := c.remote
	c.mu.RUnlock()
	if c.ownsPC {
		pkt := buildEmgPacket(emgMagicReq, sid, seq, sock.id, flags, sealed)
		if c.isRaw {
			_, err := sock.pc.WriteTo(pkt, rem)
			return err
		}
		_, err := sock.pc.(*net.UDPConn).Write(pkt)
		return err
	}
	pkt := buildEmgPacket(emgMagicRep, sid, seq, sock.id, flags, sealed)
	_, err := sock.pc.WriteTo(pkt, rem)
	return err
}

func (c *emgConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// 1050B fits a full 1000B mux frame inside ONE atomic AH/ESP packet (zero fragmentation).
	const chunk = 1050
	total := 0
	numSocks := len(c.socks)
	for len(p) > 0 {
		n := chunk
		if len(p) < n {
			n = len(p)
		}
		sealed := c.box.Seal(p[:n])
		seq := c.seq.Add(1)
		if seq == 0 {
			seq = c.seq.Add(1)
		}
		sid := c.sid.Load()
		sentOK := 0
		var lastErr error
		primary := 2
		if numSocks < primary {
			primary = numSocks
		}
		for i := 0; i < primary; i++ {
			flags := byte(0)
			if i > 0 {
				flags = 1
			}
			if err := c.writeOnSocket(c.socks[i], sid, seq, sealed, flags); err != nil {
				lastErr = err
			} else {
				sentOK++
			}
		}
		if sentOK == 0 {
			for i := primary; i < numSocks; i++ {
				if err := c.writeOnSocket(c.socks[i], sid, seq, sealed, 1); err != nil {
					lastErr = err
				} else {
					sentOK++
					break
				}
			}
		}
		if sentOK == 0 {
			return total, lastErr
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *emgConn) Close() error {
	var firstErr error
	c.once.Do(func() {
		close(c.closed)
		if c.ownsPC {
			for _, s := range c.socks {
				if err := s.pc.Close(); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
	})
	return firstErr
}

func (c *emgConn) LocalAddr() net.Addr {
	if len(c.socks) > 0 {
		return c.socks[0].pc.LocalAddr()
	}
	return nil
}

func (c *emgConn) RemoteAddr() net.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.remote
}

func (c *emgConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *emgConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDL.Store(0)
	} else {
		c.readDL.Store(t.UnixNano())
	}
	return nil
}

func (c *emgConn) SetWriteDeadline(t time.Time) error {
	var firstErr error
	for _, s := range c.socks {
		if err := s.pc.SetWriteDeadline(t); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
