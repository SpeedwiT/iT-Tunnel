package protocol

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/crypto"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
)

// ICMPPulse carries AES-256-GCM encrypted tunnel frames inside ICMP-style pulse packets.
// It uses a magic 4-byte pulse header ("iTP1") so it works both in privileged raw-ICMP
// deployments and seamlessly over UDP encapsulation when unprivileged (or behind NAT/loopback).
type ICMPPulse struct{}

func init() { register(ICMPPulse{}) }

var pulseMagic = [4]byte{'i', 'T', 'P', '1'}

func (ICMPPulse) Spec() Spec {
	return Spec{
		Name:        "icmppulse",
		DisplayName: "ICMP-Pulse",
		Tier:        mesh.TierSurvival,
		Transport:   "icmp",
		Summary:     "AES-256-GCM survival pulse tunnel (ICMP Echo framing with UDP-encap fallback)",
		SummaryFA:   "تانل بقا (Survival) بر پایه پالس ICMP Echo با Fallback خودکار UDP برای شرایط اضطراری",
		Survival:    true,
	}
}

func (ICMPPulse) Listen(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Listener, error) {
	box, err := crypto.NewBox(cfg.PSK, "icmppulse")
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenPacket("udp", ep.Address)
	if err != nil {
		return nil, err
	}
	l := &pulseListener{
		pc:       pc,
		box:      box,
		acceptCh: make(chan net.Conn, 32),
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
	addr, err := net.ResolveUDPAddr("udp", ep.Address)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil, err
	}
	c := &pulseConn{
		pc:     conn,
		remote: addr,
		box:    box,
		inCh:   make(chan []byte, 256),
		ownsPC: true,
		closed: make(chan struct{}),
	}
	go c.clientReadLoop()
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	return c, nil
}

// buildPulsePacket formats: [ICMP type 1][code 1][checksum 2][id 2][seq 2]["iTP1" 4][sealed payload]
func buildPulsePacket(icmpType byte, id, seq uint16, sealed []byte) []byte {
	pkt := make([]byte, 12+len(sealed))
	pkt[0] = icmpType // 8 = Echo Request, 0 = Echo Reply
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:12], pulseMagic[:])
	copy(pkt[12:], sealed)
	// RFC 1071 Internet checksum
	csum := icmpChecksum(pkt)
	binary.BigEndian.PutUint16(pkt[2:4], csum)
	return pkt
}

func parsePulsePacket(pkt []byte) (id, seq uint16, sealed []byte, err error) {
	if len(pkt) < 12 {
		return 0, 0, nil, errors.New("short pulse packet")
	}
	if pkt[8] != pulseMagic[0] || pkt[9] != pulseMagic[1] || pkt[10] != pulseMagic[2] || pkt[11] != pulseMagic[3] {
		return 0, 0, nil, errors.New("invalid pulse magic")
	}
	id = binary.BigEndian.Uint16(pkt[4:6])
	seq = binary.BigEndian.Uint16(pkt[6:8])
	return id, seq, pkt[12:], nil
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
			_ = l.Close()
			return
		}
		id, seq, sealed, err := parsePulsePacket(buf[:n])
		if err != nil {
			continue
		}
		plain, rseq, err := l.box.OpenRaw(sealed)
		if err != nil {
			continue
		}
		key := addr.String()
		l.mu.Lock()
		c, ok := l.sessions[key]
		if !ok {
			c = &pulseConn{
				pc:     l.pc,
				remote: addr,
				box:    l.box,
				inCh:   make(chan []byte, 256),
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
	box     *crypto.Box
	replay  crypto.ReplayGuard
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
		n, err := c.pc.(*net.UDPConn).Read(buf)
		if err != nil {
			_ = c.Close()
			return
		}
		_, _, sealed, err := parsePulsePacket(buf[:n])
		if err != nil {
			continue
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

func (c *pulseConn) Read(p []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	select {
	case data := <-c.inCh:
		n := copy(p, data)
		if n < len(data) {
			c.pending = data[n:]
		}
		return n, nil
	case <-c.closed:
		return 0, io.EOF
	}
}

func (c *pulseConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	const chunk = 1000
	total := 0
	for len(p) > 0 {
		n := chunk
		if len(p) < n {
			n = len(p)
		}
		sealed := c.box.Seal(p[:n])
		seq := uint16(c.seq.Add(1))
		if c.ownsPC {
			pkt := buildPulsePacket(8, 0x1717, seq, sealed) // Echo Request
			if _, err := c.pc.(*net.UDPConn).Write(pkt); err != nil {
				return total, err
			}
		} else {
			id := uint16(c.lastID.Load())
			pkt := buildPulsePacket(0, id, seq, sealed) // Echo Reply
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

func (c *pulseConn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *pulseConn) RemoteAddr() net.Addr               { return c.remote }
func (c *pulseConn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *pulseConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *pulseConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }
