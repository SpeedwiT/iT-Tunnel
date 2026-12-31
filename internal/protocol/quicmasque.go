package protocol

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/crypto"
	"github.com/SpeedwiT/iT-Tunnel/internal/frame"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
)

// QUICMasque implements a datagram-oriented roaming tunnel with 0-RTT Connection Migration.
// When a user's mobile IP or NAT port changes mid-session (very common on Iranian IXPs),
// the server seamlessly migrates the session using the authenticated 16-byte migration token.
type QUICMasque struct{}

func init() { register(QUICMasque{}) }

func (QUICMasque) Spec() Spec {
	return Spec{
		Name:        "quicmasque",
		DisplayName: "QUIC-Masque",
		Tier:        mesh.TierPerformance,
		Transport:   "udp",
		Summary:     "RFC 9221/9298 style datagram tunnel with 0-RTT Connection Migration",
		SummaryFA:   "تانل دیتاگرام مشابه RFC 9221/9298 با Connection Migration خودکار در نوسان IP/NAT",
		LowLatency:  true,
	}
}

func (QUICMasque) Listen(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Listener, error) {
	box, err := crypto.NewBox(cfg.PSK, "quicmasque")
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenPacket("udp", ep.Address)
	if err != nil {
		return nil, err
	}
	l := &masqueListener{
		pc:       pc,
		box:      box,
		psk:      cfg.PSK,
		acceptCh: make(chan net.Conn, 64),
		byToken:  make(map[[16]byte]*packetConn),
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

func (QUICMasque) Dial(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Conn, error) {
	box, err := crypto.NewBox(cfg.PSK, "quicmasque")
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
	sid := uint64(time.Now().UnixNano())
	tok := crypto.SessionToken(cfg.PSK, sid)
	c := newPacketConn(conn, addr, box, 0, true)
	// Send initial 0-RTT migration registration frame.
	var payload [24]byte
	binary.BigEndian.PutUint64(payload[:8], sid)
	copy(payload[8:], tok[:])
	_, _ = c.sendFrame(frame.Frame{Type: frame.TypeMigrate, Payload: payload[:]})
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	return c, nil
}

type masqueListener struct {
	pc       net.PacketConn
	box      *crypto.Box
	psk      string
	acceptCh chan net.Conn
	mu       sync.Mutex
	byToken  map[[16]byte]*packetConn
	closeCh  chan struct{}
	once     sync.Once
}

func (l *masqueListener) readLoop() {
	buf := make([]byte, 2048)
	for {
		n, addr, err := l.pc.ReadFrom(buf)
		if err != nil {
			_ = l.Close()
			return
		}
		plain, seq, err := l.box.OpenRaw(buf[:n])
		if err != nil {
			continue
		}
		f, err := frame.Decode(plain)
		if err != nil {
			continue
		}
		if f.Type == frame.TypeMigrate && len(f.Payload) == 24 {
			sid := binary.BigEndian.Uint64(f.Payload[:8])
			expected := crypto.SessionToken(l.psk, sid)
			var got [16]byte
			copy(got[:], f.Payload[8:24])
			if got != expected {
				continue
			}
			l.mu.Lock()
			c, ok := l.byToken[got]
			if ok {
				// Migrate existing session cleanly to the new remote address!
				c.setRemote(addr)
			} else {
				c = newPacketConn(l.pc, addr, l.box, 0, false)
				l.byToken[got] = c
				select {
				case l.acceptCh <- c:
				default:
				}
			}
			l.mu.Unlock()
			_ = c.replay.Accept(seq)
			continue
		}
		l.mu.Lock()
		for _, c := range l.byToken {
			rem := c.getRemote()
			if rem != nil && rem.String() == addr.String() {
				l.mu.Unlock()
				if !c.replay.Accept(seq) {
					goto next
				}
				c.enqueue(f)
				goto next
			}
		}
		l.mu.Unlock()
	next:
	}
}

func (l *masqueListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *masqueListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.closeCh)
		err = l.pc.Close()
	})
	return err
}

func (l *masqueListener) Addr() net.Addr { return l.pc.LocalAddr() }
