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

// ICMPPulse carries AES-256-GCM encrypted tunnel frames inside TRUE raw ICMP Echo
// packets (ip4:icmp) when running as root, with automatic UDP-encap fallback for
// unprivileged environments (such as unit tests).
//
// Magic header "iTP1" lets the tunnel coexist cleanly with normal system `ping` traffic.
type ICMPPulse struct{}

func init() { register(ICMPPulse{}) }

var (
	pulseMagicReq = [4]byte{'i', 'T', 'Q', '1'} // client -> server (ignores Linux kernel auto-echo!)
	pulseMagicRep = [4]byte{'i', 'T', 'A', '1'} // server -> client (only real server emits this!)
)

func (ICMPPulse) Spec() Spec {
	return Spec{
		Name:        "icmppulse",
		DisplayName: "ICMP-Pulse",
		Tier:        mesh.TierSurvival,
		Transport:   "icmp",
		Summary:     "Raw ICMP Echo (ip4:icmp) + AES-256-GCM survival tunnel (auto UDP fallback)",
		SummaryFA:   "تانل واقعی Raw ICMP Echo با رمزنگاری AES-256-GCM و عبور از فیلترینگ TCP/UDP",
		LowLatency:  true,
		Survival:    true,
	}
}

func listenPulsePacket(addr string) (net.PacketConn, bool, error) {
	// Prefer true raw ICMP when running with root/CAP_NET_RAW on Linux.
	if pc, err := net.ListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
		_ = setIPv4SocketBuffers(pc)
		return pc, true, nil
	}
	pc, err := net.ListenPacket("udp", addr)
	return pc, false, err
}

func dialPulsePacket(addr string) (net.PacketConn, net.Addr, bool, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	if ipAddr, rerr := net.ResolveIPAddr("ip4", host); rerr == nil && ipAddr.IP != nil {
		if pc, derr := net.ListenPacket("ip4:icmp", "0.0.0.0"); derr == nil {
			_ = setIPv4SocketBuffers(pc)
			return pc, ipAddr, true, nil
		}
	}
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, nil, false, err
	}
	conn, err := net.DialUDP("udp", nil, uaddr)
	return conn, uaddr, false, err
}

func setIPv4SocketBuffers(pc net.PacketConn) error {
	if ic, ok := pc.(*net.IPConn); ok {
		_ = ic.SetReadBuffer(4 << 20)
		_ = ic.SetWriteBuffer(4 << 20)
	}
	return nil
}

func (ICMPPulse) Listen(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Listener, error) {
	box, err := crypto.NewBox(cfg.PSK, "icmppulse")
	if err != nil {
		return nil, err
	}
	pc, isRaw, err := listenPulsePacket(ep.Address)
	if err != nil {
		return nil, err
	}
	l := &pulseListener{
		pc:       pc,
		isRaw:    isRaw,
		box:      box,
		acceptCh: make(chan net.Conn, 64),
		sessions: make(map[string]*pulseConn),
		closeCh:  make(chan struct{}),
	}
	go l.readLoop()
	go func() {
		select {
		case <-ctx.Done():
			_ = l.Close()
		case <-l.closeCh:
		}
	}()
	return l, nil
}

func (ICMPPulse) Dial(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Conn, error) {
	box, err := crypto.NewBox(cfg.PSK, "icmppulse")
	if err != nil {
		return nil, err
	}
	pc, remote, isRaw, err := dialPulsePacket(ep.Address)
	if err != nil {
		return nil, err
	}
	// Unique session ID per dialer instance so parallel connections stay isolated.
	sid := uint16(time.Now().UnixNano() & 0xFFFF)
	if sid == 0 {
		sid = 0x1717
	}
	c := &pulseConn{
		pc:     pc,
		remote: remote,
		isRaw:  isRaw,
		box:    box,
		inCh:   make(chan []byte, 4096),
		ownsPC: true,
		closed: make(chan struct{}),
	}
	c.lastID.Store(uint32(sid))
	go c.clientReadLoop()
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	return c, nil
}

// buildPulsePacket formats: [ICMP type 1][code 1][checksum 2][id 2][seq 2][magic 4][sealed payload]
func buildPulsePacket(icmpType byte, magic [4]byte, id, seq uint16, sealed []byte) []byte {
	pkt := make([]byte, 12+len(sealed))
	pkt[0] = icmpType // 8 = Echo Request, 0 = Echo Reply
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:12], magic[:])
	copy(pkt[12:], sealed)
	binary.BigEndian.PutUint16(pkt[2:4], icmpChecksum(pkt))
	return pkt
}

func parsePulsePacket(pkt []byte, wantMagic [4]byte) (icmpType byte, id, seq uint16, sealed []byte, err error) {
	if len(pkt) < 12 {
		return 0, 0, 0, nil, errors.New("short pulse packet")
	}
	if pkt[8] != wantMagic[0] || pkt[9] != wantMagic[1] || pkt[10] != wantMagic[2] || pkt[11] != wantMagic[3] {
		return 0, 0, 0, nil, errors.New("invalid pulse magic")
	}
	icmpType = pkt[0]
	id = binary.BigEndian.Uint16(pkt[4:6])
	seq = binary.BigEndian.Uint16(pkt[6:8])
	return icmpType, id, seq, pkt[12:], nil
}

func icmpChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

type pulseListener struct {
	pc       net.PacketConn
	isRaw    bool
	box      *crypto.Box
	acceptCh chan net.Conn
	mu       sync.Mutex
	sessions map[string]*pulseConn
	closeCh  chan struct{}
	once     sync.Once
}

func (l *pulseListener) readLoop() {
	buf := make([]byte, 2048)
	for {
		n, addr, err := l.pc.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			_ = l.Close()
			return
		}
		icmpType, id, seq, sealed, err := parsePulsePacket(buf[:n], pulseMagicReq)
		if err != nil {
			continue
		}
		// On raw ICMP, only accept Echo Requests (type 8) from clients.
		if l.isRaw && icmpType != 8 {
			continue
		}
		plain, rseq, err := l.box.OpenRaw(sealed)
		if err != nil {
			continue
		}
		key := addr.String()
		if l.isRaw {
			key = key + ":" + string([]byte{byte(id >> 8), byte(id)})
		}
		l.mu.Lock()
		c, ok := l.sessions[key]
		if ok {
			select {
			case <-c.closed:
				ok = false
			default:
			}
		}
		if !ok {
			c = &pulseConn{
				pc:     l.pc,
				remote: addr,
				isRaw:  l.isRaw,
				box:    l.box,
				inCh:   make(chan []byte, 4096),
				closed: make(chan struct{}),
			}
			l.sessions[key] = c
			select {
			case l.acceptCh <- c:
			default:
			}
		}
		c.lastID.Store(uint32(id))
		c.seq.Store(uint32(seq))
		l.mu.Unlock()
		if !c.replay.Accept(rseq) {
			continue
		}
		c.enqueue(plain)
	}
}

func (l *pulseListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *pulseListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.closeCh)
		err = l.pc.Close()
	})
	return err
}

func (l *pulseListener) Addr() net.Addr { return l.pc.LocalAddr() }

type pulseConn struct {
	pc      net.PacketConn
	remote  net.Addr
	isRaw   bool
	box     *crypto.Box
	replay  crypto.ReplayGuard
	readDL  atomic.Int64 // unix nanos; 0 = no deadline
	inCh    chan []byte
	pending []byte
	ownsPC  bool
	lastID  atomic.Uint32
	seq     atomic.Uint32
	closed  chan struct{}
	once    sync.Once
}

func (c *pulseConn) clientReadLoop() {
	buf := make([]byte, 2048)
	for {
		var n int
		var err error
		if c.isRaw {
			var src net.Addr
			n, src, err = c.pc.ReadFrom(buf)
			if err == nil && c.remote != nil && src != nil {
				rs := c.remote.String()
				if rs != "0.0.0.0" && rs != "" && src.String() != rs {
					continue
				}
			}
		} else {
			n, err = c.pc.(*net.UDPConn).Read(buf)
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			_ = c.Close()
			return
		}
		icmpType, id, _, sealed, err := parsePulsePacket(buf[:n], pulseMagicRep)
		if err != nil {
			continue
		}
		if c.isRaw {
			// Only accept Echo Replies (type 0) matching our session ID.
			if icmpType != 0 || uint32(id) != c.lastID.Load() {
				continue
			}
		}
		plain, err := c.box.Open(sealed)
		if err != nil {
			continue
		}
		c.enqueue(plain)
	}
}

func (c *pulseConn) enqueue(data []byte) {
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

func (c *pulseConn) Read(p []byte) (int, error) {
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

func (c *pulseConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	const chunk = 1050
	total := 0
	for len(p) > 0 {
		n := chunk
		if len(p) < n {
			n = len(p)
		}
		sealed := c.box.Seal(p[:n])
		seq := uint16(c.seq.Add(1))
		id := uint16(c.lastID.Load())
		if c.ownsPC {
			pkt := buildPulsePacket(8, pulseMagicReq, id, seq, sealed) // Echo Request (iTQ1)
			if c.isRaw {
				if _, err := c.pc.WriteTo(pkt, c.remote); err != nil {
					return total, err
				}
			} else {
				if _, err := c.pc.(*net.UDPConn).Write(pkt); err != nil {
					return total, err
				}
			}
		} else {
			pkt := buildPulsePacket(0, pulseMagicRep, id, seq, sealed) // Echo Reply (iTA1)
			if _, err := c.pc.WriteTo(pkt, c.remote); err != nil {
				return total, err
			}
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *pulseConn) Close() error {
	var err error
	c.once.Do(func() {
		close(c.closed)
		if c.ownsPC {
			err = c.pc.Close()
		}
	})
	return err
}

func (c *pulseConn) LocalAddr() net.Addr  { return c.pc.LocalAddr() }
func (c *pulseConn) RemoteAddr() net.Addr { return c.remote }
func (c *pulseConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *pulseConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDL.Store(0)
	} else {
		c.readDL.Store(t.UnixNano())
	}
	return nil
}
func (c *pulseConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }
