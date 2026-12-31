package protocol

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/crypto"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
)

// StealthRaw is a low-overhead TCP transport with TCP_NODELAY, tuned keepalives,
// and length-prefixed AES-256-GCM authenticated frames for restrictive networks where UDP is throttled.
type StealthRaw struct{}

func init() { register(StealthRaw{}) }

func (StealthRaw) Spec() Spec {
	return Spec{
		Name:        "stealthraw",
		DisplayName: "Stealth-Raw",
		Tier:        mesh.TierStealth,
		Transport:   "tcp",
		Summary:     "Zero-bloat TCP_NODELAY + length-prefixed AES-256-GCM for throttled-UDP links",
		SummaryFA:   "تانل TCP فوق‌سبک با TCP_NODELAY و فریم رمزنگاری‌شده برای زمانی که UDP محدود یا قطع است",
		LowLatency:  true,
	}
}

func (StealthRaw) Listen(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Listener, error) {
	box, err := crypto.NewBox(cfg.PSK, "stealthraw")
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", ep.Address)
	if err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	return &streamListener{inner: ln, box: box}, nil
}

func (StealthRaw) Dial(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Conn, error) {
	box, err := crypto.NewBox(cfg.PSK, "stealthraw")
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", ep.Address)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
	return newStreamConn(raw, box), nil
}

// streamListener wraps a TCP/TLS net.Listener so accepted connections carry
// authenticated length-prefixed AES-256-GCM records. Shared by StealthRaw and RealityMux.
type streamListener struct {
	inner net.Listener
	box   *crypto.Box
}

func (l *streamListener) Accept() (net.Conn, error) {
	raw, err := l.inner.Accept()
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
	return newStreamConn(raw, l.box.Fork()), nil
}

func (l *streamListener) Close() error   { return l.inner.Close() }
func (l *streamListener) Addr() net.Addr { return l.inner.Addr() }

// maxStreamRecord caps a single encrypted record to prevent memory exhaustion on corrupt streams.
const maxStreamRecord = 64 * 1024

type streamConn struct {
	raw     net.Conn
	box     *crypto.Box
	rmu     sync.Mutex
	wmu     sync.Mutex
	pending []byte
}

func newStreamConn(raw net.Conn, box *crypto.Box) *streamConn {
	return &streamConn{raw: raw, box: box}
}

func (c *streamConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(c.raw, lenBuf[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint32(lenBuf[:]))
	if n <= 0 || n > maxStreamRecord {
		return 0, errors.New("invalid encrypted record length")
	}
	enc := make([]byte, n)
	if _, err := io.ReadFull(c.raw, enc); err != nil {
		return 0, err
	}
	plain, err := c.box.Open(enc)
	if err != nil {
		return 0, err
	}
	copied := copy(p, plain)
	if copied < len(plain) {
		c.pending = plain[copied:]
	}
	return copied, nil
}

func (c *streamConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()

	const chunk = 16 * 1024
	total := 0
	for len(p) > 0 {
		n := chunk
		if len(p) < n {
			n = len(p)
		}
		sealed := c.box.Seal(p[:n])
		pkt := make([]byte, 4+len(sealed))
		binary.BigEndian.PutUint32(pkt[:4], uint32(len(sealed)))
		copy(pkt[4:], sealed)
		if _, err := c.raw.Write(pkt); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *streamConn) Close() error                       { return c.raw.Close() }
func (c *streamConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *streamConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *streamConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
