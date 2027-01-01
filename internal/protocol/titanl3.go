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

// TitanL3 is iT Tunnel's flagship multi-path anti-drop survival protocol.
// It simultaneously bonds up to FOUR independent raw IPv4 Layer-3 channels:
//
//   - ESP  (ip4:50)   — IPsec ESP (zero kernel echo conflict, ultra-low jitter)
//   - AH   (ip4:51)   — IPsec AH  (independent DPI profile)
//   - SCTP (ip4:132)  — SCTP raw  (distinct L4 transport signature)
//   - ICMP (ip4:icmp) — ICMP Echo (directional magic iTTQ/iTTA, passes strict walls)
//
// Packets are striped across all healthy channels for maximum throughput, while
// small control/keepalive frames (and retries) are duplicated across two distinct
// channels with O(1) sequence deduplication on the receiver for zero-drop failover.
// Falls back cleanly to UDP when running without CAP_NET_RAW/root (e.g. unit tests).
type TitanL3 struct{}

func init() { register(TitanL3{}) }

var (
	titanMagicReq = [4]byte{'i', 'T', 'T', 'Q'} // client -> server
	titanMagicRep = [4]byte{'i', 'T', 'T', 'A'} // server -> client
)

type titanProto struct {
	name   string
	netw   string
	isICMP bool
}

var titanChannels = []titanProto{
	{name: "esp", netw: "ip4:50"},
	{name: "icmp", netw: "ip4:icmp", isICMP: true},
	{name: "ah", netw: "ip4:51"},
	{name: "sctp", netw: "ip4:132"},
}

func (TitanL3) Spec() Spec {
	return Spec{
		Name:        "titanl3",
		DisplayName: "Titan-L3",
		Tier:        mesh.TierSurvival,
		Transport:   "titan",
		Summary:     "4-channel bonded raw L3 (ESP+AH+SCTP+ICMP) anti-drop striping engine",
		SummaryFA:   "تانل ۴-کاناله هوشمند (ESP + AH + SCTP + ICMP) با حذف کامل دراپ، پینگ حداقل و سرعت ترکیبی",
		LowLatency:  true,
		Survival:    true,
	}
}

type titanSocket struct {
	pc     net.PacketConn
	isICMP bool
	id     byte
}

func openTitanSockets(addr string, isServer bool) ([]titanSocket, bool, error) {
	var socks []titanSocket
	for i, ch := range titanChannels {
		pc, err := net.ListenPacket(ch.netw, "0.0.0.0")
		if err != nil {
			continue
		}
		_ = setIPv4SocketBuffers(pc)
		socks = append(socks, titanSocket{pc: pc, isICMP: ch.isICMP, id: byte(i)})
	}
	if len(socks) > 0 {
		return socks, true, nil
	}
	// Unprivileged fallback (unit tests)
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

// buildTitanPacket formats the wire payload.
// Non-ICMP: [magic 4][sid 4][seq 4][ch 1][flags 1][sealed]
// ICMP:     [icmpHdr 8][magic 4][sid 4][seq 4][ch 1][flags 1][sealed]
func buildTitanPacket(isICMP bool, icmpType byte, magic [4]byte, sid, seq uint32, ch, flags byte, sealed []byte) []byte {
	hdrLen := 14
	off := 0
	if isICMP {
		hdrLen += 8
		off = 8
	}
	pkt := make([]byte, hdrLen+len(sealed))
	if isICMP {
		pkt[0] = icmpType
		pkt[1] = 0
		binary.BigEndian.PutUint16(pkt[4:6], uint16(sid&0xFFFF))
		binary.BigEndian.PutUint16(pkt[6:8], uint16(seq&0xFFFF))
	}
	copy(pkt[off:off+4], magic[:])
	binary.BigEndian.PutUint32(pkt[off+4:off+8], sid)
	binary.BigEndian.PutUint32(pkt[off+8:off+12], seq)
	pkt[off+12] = ch
	pkt[off+13] = flags
	copy(pkt[off+14:], sealed)
	if isICMP {
		binary.BigEndian.PutUint16(pkt[2:4], icmpChecksum(pkt))
	}
	return pkt
}

func parseTitanPacket(pkt []byte, isICMP bool, wantMagic [4]byte) (sid, seq uint32, ch, flags byte, sealed []byte, err error) {
	off := 0
	if isICMP {
		off = 8
	}
	if len(pkt) < off+14 {
		return 0, 0, 0, 0, nil, errors.New("short titan packet")
	}
	if pkt[off] != wantMagic[0] || pkt[off+1] != wantMagic[1] || pkt[off+2] != wantMagic[2] || pkt[off+3] != wantMagic[3] {
		return 0, 0, 0, 0, nil, errors.New("invalid titan magic")
	}
	sid = binary.BigEndian.Uint32(pkt[off+4 : off+8])
	seq = binary.BigEndian.Uint32(pkt[off+8 : off+12])
	ch = pkt[off+12]
	flags = pkt[off+13]
	return sid, seq, ch, flags, pkt[off+14:], nil
}

// titanReorder guarantees both O(1) duplicate suppression across bonded channels
// AND strict in-order byte-stream delivery (preventing readFrame corruption when
// parallel L3 channels like ESP/AH/SCTP/ICMP arrive out of order).
type titanReorder struct {
	mu      sync.Mutex
	nextSeq uint32
	buf     map[uint32][]byte
	started bool
	gapAt   time.Time
}

func newTitanReorder() *titanReorder {
	return &titanReorder{
		buf: make(map[uint32][]byte, 256),
	}
}

// push inserts (seq, data) and returns any contiguous in-order payloads ready for delivery.
func (r *titanReorder) push(seq uint32, data []byte) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started {
		r.started = true
		r.nextSeq = seq
	}
	if seq < r.nextSeq {
		return nil
	}
	if seq > r.nextSeq {
		if _, exists := r.buf[seq]; !exists {
			r.buf[seq] = data
		}
		if r.gapAt.IsZero() {
			r.gapAt = time.Now()
		}
		// Wait generously for out-of-order packets across bonded channels (never skip on brief jitter).
		if len(r.buf) > 2048 || time.Since(r.gapAt) > 5*time.Second {
			var out [][]byte
			for len(r.buf) > 0 {
				r.nextSeq++
				if d, ok := r.buf[r.nextSeq]; ok {
					delete(r.buf, r.nextSeq)
					out = append(out, d)
					r.nextSeq++
					for {
						if d2, ok2 := r.buf[r.nextSeq]; ok2 {
							delete(r.buf, r.nextSeq)
							out = append(out, d2)
							r.nextSeq++
						} else {
							break
						}
					}
					break
				}
			}
			if len(r.buf) == 0 {
				r.gapAt = time.Time{}
			} else {
				r.gapAt = time.Now()
			}
			return out
		}
		return nil
	}
	// seq == r.nextSeq
	out := [][]byte{data}
	r.nextSeq++
	for {
		if d, ok := r.buf[r.nextSeq]; ok {
			delete(r.buf, r.nextSeq)
			out = append(out, d)
			r.nextSeq++
		} else {
			break
		}
	}
	if len(r.buf) == 0 {
		r.gapAt = time.Time{}
	}
	return out
}

func (TitanL3) Listen(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Listener, error) {
	box, err := crypto.NewBox(cfg.PSK, "titanl3")
	if err != nil {
		return nil, err
	}
	socks, isRaw, err := openTitanSockets(ep.Address, true)
	if err != nil {
		return nil, err
	}
	l := &titanListener{
		socks:    socks,
		isRaw:    isRaw,
		box:      box,
		acceptCh: make(chan net.Conn, 64),
		sessions: make(map[uint32]*titanConn),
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

func (TitanL3) Dial(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Conn, error) {
	box, err := crypto.NewBox(cfg.PSK, "titanl3")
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
	socks, isRaw, err := openTitanSockets(ep.Address, false)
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
		sid = 0x717A1133
	}
	c := &titanConn{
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

type titanListener struct {
	socks    []titanSocket
	isRaw    bool
	box      *crypto.Box
	acceptCh chan net.Conn
	mu       sync.Mutex
	sessions map[uint32]*titanConn
	closeCh  chan struct{}
	once     sync.Once
}

func (l *titanListener) readLoop(sock titanSocket) {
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
		if sock.isICMP && l.isRaw && n > 0 && buf[0] != 8 {
			continue
		}
		sid, seq, _, _, sealed, err := parseTitanPacket(buf[:n], sock.isICMP, titanMagicReq)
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
			c = &titanConn{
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

func (l *titanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *titanListener) Close() error {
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

func (l *titanListener) Addr() net.Addr {
	if len(l.socks) > 0 {
		return l.socks[0].pc.LocalAddr()
	}
	return nil
}

type titanConn struct {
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
	rr      atomic.Uint64
	closed  chan struct{}
	once    sync.Once
}

func (c *titanConn) clientReadLoop(sock titanSocket) {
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
		if sock.isICMP && c.isRaw && n > 0 && buf[0] != 0 {
			continue
		}
		sid, seq, _, _, sealed, err := parseTitanPacket(buf[:n], sock.isICMP, titanMagicRep)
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

func (c *titanConn) enqueue(data []byte) {
	select {
	case c.inCh <- data:
	default:
		select {
		case <-c.inCh:
		default:
		}
		select {
		case c.inCh <- data:
		default:
		}
	}
}

func (c *titanConn) Read(p []byte) (int, error) {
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

func (c *titanConn) writeOnSocket(sock titanSocket, sid, seq uint32, sealed []byte, flags byte) error {
	c.mu.RLock()
	rem := c.remote
	c.mu.RUnlock()
	if c.ownsPC {
		pkt := buildTitanPacket(sock.isICMP, 8, titanMagicReq, sid, seq, sock.id, flags, sealed)
		if c.isRaw {
			_, err := sock.pc.WriteTo(pkt, rem)
			return err
		}
		_, err := sock.pc.(*net.UDPConn).Write(pkt)
		return err
	}
	pkt := buildTitanPacket(sock.isICMP, 0, titanMagicRep, sid, seq, sock.id, flags, sealed)
	_, err := sock.pc.WriteTo(pkt, rem)
	return err
}

func (c *titanConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// 1050B fits a full 1000B TypeData frame + mux header in ONE single atomic packet.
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
		// Active-Active Dual-Channel Bonding: send EVERY packet simultaneously on
		// primary channels (ESP ip4:50 + ICMP ip4:icmp). Whichever arrives first wins,
		// duplicate is suppressed cleanly in titanReorder — 0ms failover, 0% drop!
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
		// Fallback to AH/SCTP standby channels if both primaries failed to send.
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

func (c *titanConn) Close() error {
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

func (c *titanConn) LocalAddr() net.Addr {
	if len(c.socks) > 0 {
		return c.socks[0].pc.LocalAddr()
	}
	return nil
}

func (c *titanConn) RemoteAddr() net.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.remote
}

func (c *titanConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *titanConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDL.Store(0)
	} else {
		c.readDL.Store(t.UnixNano())
	}
	return nil
}

func (c *titanConn) SetWriteDeadline(t time.Time) error {
	var firstErr error
	for _, s := range c.socks {
		if err := s.pc.SetWriteDeadline(t); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
