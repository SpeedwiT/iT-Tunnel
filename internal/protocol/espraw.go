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

// ESPRaw carries AES-256-GCM encrypted tunnel frames directly inside raw IPv4
// IPsec ESP packets (ip4:50) when running as root, with automatic UDP-encap
// fallback for unprivileged environments (such as unit tests).
//
// Unlike ICMP Echo, Linux never emits automatic replies for protocol 50, so
// ESP-Raw runs with zero kernel echo conflict and achieves high throughput and
// low latency even when TCP/UDP streams are throttled or dropped after 3 packets.
type ESPRaw struct{}

func init() { register(ESPRaw{}) }

var (
	espSPIReq = [4]byte{'i', 'T', 'E', 'Q'} // client -> server
	espSPIRep = [4]byte{'i', 'T', 'E', 'A'} // server -> client
)

func (ESPRaw) Spec() Spec {
	return Spec{
		Name:        "espraw",
		DisplayName: "ESP-Raw",
		Tier:        mesh.TierSurvival,
		Transport:   "esp",
		Summary:     "Raw IPsec ESP (ip4:50) + AES-256-GCM anti-drop tunnel (auto UDP fallback)",
		SummaryFA:   "تانل واقعی Raw IPsec ESP (پروتکل ۵۰) با رمزنگاری AES-256-GCM، بدون محدودیت TCP/UDP و پینگ بسیار پایین",
		LowLatency:  true,
		Survival:    true,
	}
}

func listenESPPacket(addr string) (net.PacketConn, bool, error) {
	if pc, err := net.ListenPacket("ip4:50", "0.0.0.0"); err == nil {
		_ = setIPv4SocketBuffers(pc)
		return pc, true, nil
	}
	pc, err := net.ListenPacket("udp", addr)
	return pc, false, err
}

func dialESPPacket(addr string) (net.PacketConn, net.Addr, bool, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	if ipAddr, rerr := net.ResolveIPAddr("ip4", host); rerr == nil && ipAddr.IP != nil {
		if pc, derr := net.ListenPacket("ip4:50", "0.0.0.0"); derr == nil {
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

func (ESPRaw) Listen(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Listener, error) {
	box, err := crypto.NewBox(cfg.PSK, "espraw")
	if err != nil {
		return nil, err
	}
	pc, isRaw, err := listenESPPacket(ep.Address)
	if err != nil {
		return nil, err
	}
	l := &espListener{
		pc:       pc,
		isRaw:    isRaw,
		box:      box,
		acceptCh: make(chan net.Conn, 64),
		sessions: make(map[string]*espConn),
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

func (ESPRaw) Dial(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Conn, error) {
	box, err := crypto.NewBox(cfg.PSK, "espraw")
	if err != nil {
		return nil, err
	}
	pc, remote, isRaw, err := dialESPPacket(ep.Address)
	if err != nil {
		return nil, err
	}
	sid := uint32(time.Now().UnixNano() & 0xFFFFFFFF)
	if sid == 0 {
		sid = 0x17E517E5
	}
	c := &espConn{
		pc:     pc,
		remote: remote,
		isRaw:  isRaw,
		box:    box,
		inCh:   make(chan []byte, 4096),
		ownsPC: true,
		closed: make(chan struct{}),
	}
	c.sid.Store(sid)
	go c.clientReadLoop()
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	return c, nil
}

// buildESPPacket formats: [SPI 4][SessionID 4][Seq 4][AES-256-GCM sealed payload]
func buildESPPacket(spi [4]byte, sid, seq uint32, sealed []byte) []byte {
	pkt := make([]byte, 12+len(sealed))
	copy(pkt[0:4], spi[:])
	binary.BigEndian.PutUint32(pkt[4:8], sid)
	binary.BigEndian.PutUint32(pkt[8:12], seq)
	copy(pkt[12:], sealed)
	return pkt
}

func parseESPPacket(pkt []byte, wantSPI [4]byte) (sid, seq uint32, sealed []byte, err error) {
	if len(pkt) < 12 {
		return 0, 0, nil, errors.New("short esp packet")
	}
	if pkt[0] != wantSPI[0] || pkt[1] != wantSPI[1] || pkt[2] != wantSPI[2] || pkt[3] != wantSPI[3] {
		return 0, 0, nil, errors.New("invalid esp spi")
	}
	sid = binary.BigEndian.Uint32(pkt[4:8])
	seq = binary.BigEndian.Uint32(pkt[8:12])
	return sid, seq, pkt[12:], nil
}

type espListener struct {
	pc       net.PacketConn
	isRaw    bool
	box      *crypto.Box
	acceptCh chan net.Conn
	mu       sync.Mutex
	sessions map[string]*espConn
	closeCh  chan struct{}
	once     sync.Once
}

func (l *espListener) readLoop() {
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
		sid, seq, sealed, err := parseESPPacket(buf[:n], espSPIReq)
		if err != nil {
			continue
		}
		plain, rseq, err := l.box.OpenRaw(sealed)
		if err != nil {
			continue
		}
		key := addr.String()
		if l.isRaw {
			var sb [4]byte
			binary.BigEndian.PutUint32(sb[:], sid)
			key = key + ":" + string(sb[:])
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
			c = &espConn{
				pc:     l.pc,
				remote: addr,
				isRaw:  l.isRaw,
				box:    l.box,
				inCh:   make(chan []byte, 4096),
				closed: make(chan struct{}),
			}
			c.sid.Store(sid)
			l.sessions[key] = c
			select {
			case l.acceptCh <- c:
			default:
			}
		}
		c.sid.Store(sid)
		c.seq.Store(seq)
		l.mu.Unlock()
		if !c.replay.Accept(rseq) {
			continue
		}
		c.enqueue(plain)
	}
}

func (l *espListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *espListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.closeCh)
		err = l.pc.Close()
	})
	return err
}

func (l *espListener) Addr() net.Addr { return l.pc.LocalAddr() }

type espConn struct {
	pc      net.PacketConn
	remote  net.Addr
	isRaw   bool
	box     *crypto.Box
	replay  crypto.ReplayGuard
	readDL  atomic.Int64 // unix nanos; 0 = no deadline
	inCh    chan []byte
	pending []byte
	ownsPC  bool
	sid     atomic.Uint32
	seq     atomic.Uint32
	closed  chan struct{}
	once    sync.Once
}

func (c *espConn) clientReadLoop() {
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
		sid, _, sealed, err := parseESPPacket(buf[:n], espSPIRep)
		if err != nil {
			continue
		}
		if c.isRaw && sid != c.sid.Load() {
			continue
		}
		plain, err := c.box.Open(sealed)
		if err != nil {
			continue
		}
		c.enqueue(plain)
	}
}

func (c *espConn) enqueue(data []byte) {
	select {
	case c.inCh <- data:
	case <-c.closed:
	case <-time.After(50 * time.Millisecond):
		// Last-resort drop only if reader is completely wedged.
		select {
		case c.inCh <- data:
		default:
		}
	}
}

func (c *espConn) Read(p []byte) (int, error) {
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

func (c *espConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	const chunk = 1150
	total := 0
	for len(p) > 0 {
		n := chunk
		if len(p) < n {
			n = len(p)
		}
		sealed := c.box.Seal(p[:n])
		seq := c.seq.Add(1)
		sid := c.sid.Load()
		if c.ownsPC {
			pkt := buildESPPacket(espSPIReq, sid, seq, sealed)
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
			pkt := buildESPPacket(espSPIRep, sid, seq, sealed)
			if _, err := c.pc.WriteTo(pkt, c.remote); err != nil {
				return total, err
			}
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *espConn) Close() error {
	var err error
	c.once.Do(func() {
		close(c.closed)
		if c.ownsPC {
			err = c.pc.Close()
		}
	})
	return err
}

func (c *espConn) LocalAddr() net.Addr  { return c.pc.LocalAddr() }
func (c *espConn) RemoteAddr() net.Addr { return c.remote }
func (c *espConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *espConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDL.Store(0)
	} else {
		c.readDL.Store(t.UnixNano())
	}
	return nil
}
func (c *espConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }
