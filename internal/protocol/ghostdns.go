package protocol

import (
	"context"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/crypto"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
)

// GhostDNS encapsulates AES-256-GCM encrypted tunnel payloads inside valid
// DNS wire-format packets (base32 subdomain labels in queries, TXT records in replies).
// Designed as a survival transport when normal TCP/UDP ports are whitelisted or blocked
// but DNS resolution still crosses the border.
type GhostDNS struct{}

func init() { register(GhostDNS{}) }

func (GhostDNS) Spec() Spec {
	return Spec{
		Name:        "ghostdns",
		DisplayName: "Ghost-DNS",
		Tier:        mesh.TierSurvival,
		Transport:   "dns",
		Summary:     "AES-256-GCM tunnel encapsulated inside DNS query/TXT wire-format packets",
		SummaryFA:   "تانل بقا (Survival) داخل پکت‌های واقعی DNS (Query/TXT) برای شرایط محدودیت و لیست‌سفید",
		Survival:    true,
	}
}

var dnsB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func (GhostDNS) Listen(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Listener, error) {
	box, err := crypto.NewBox(cfg.PSK, "ghostdns")
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenPacket("udp", ep.Address)
	if err != nil {
		return nil, err
	}
	domain := ep.Domain
	if domain == "" {
		domain = "t.example.com"
	}
	l := &dnsListener{
		pc:       pc,
		box:      box,
		domain:   strings.Trim(strings.ToLower(domain), "."),
		acceptCh: make(chan net.Conn, 32),
		sessions: make(map[string]*dnsConn),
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

func (GhostDNS) Dial(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Conn, error) {
	box, err := crypto.NewBox(cfg.PSK, "ghostdns")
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
	domain := ep.Domain
	if domain == "" {
		domain = "t.example.com"
	}
	c := &dnsConn{
		pc:     conn,
		remote: addr,
		box:    box,
		domain: strings.Trim(strings.ToLower(domain), "."),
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

type dnsListener struct {
	pc       net.PacketConn
	box      *crypto.Box
	replay   crypto.ReplayGuard
	domain   string
	acceptCh chan net.Conn
	mu       sync.Mutex
	sessions map[string]*dnsConn
	closeCh  chan struct{}
	once     sync.Once
}

func (l *dnsListener) readLoop() {
	buf := make([]byte, 2048)
	for {
		n, addr, err := l.pc.ReadFrom(buf)
		if err != nil {
			_ = l.Close()
			return
		}
		txID, sealed, err := parseDNSQueryPayload(buf[:n], l.domain)
		if err != nil || len(sealed) == 0 {
			continue
		}
		plain, seq, err := l.box.OpenRaw(sealed)
		if err != nil {
			continue
		}
		key := addr.String()
		l.mu.Lock()
		c, ok := l.sessions[key]
		if !ok {
			c = &dnsConn{
				pc:     l.pc,
				remote: addr,
				box:    l.box,
				domain: l.domain,
				inCh:   make(chan []byte, 256),
				closed: make(chan struct{}),
			}
			l.sessions[key] = c
			select {
			case l.acceptCh <- c:
			default:
			}
		}
		c.lastTxID.Store(uint32(txID))
		l.mu.Unlock()
		if !c.replay.Accept(seq) {
			continue
		}
		c.enqueue(plain)
	}
}

func (l *dnsListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *dnsListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.closeCh)
		err = l.pc.Close()
	})
	return err
}

func (l *dnsListener) Addr() net.Addr { return l.pc.LocalAddr() }

type dnsConn struct {
	pc       net.PacketConn
	remote   net.Addr
	box      *crypto.Box
	replay   crypto.ReplayGuard
	domain   string
	inCh     chan []byte
	pending  []byte
	ownsPC   bool
	lastTxID atomic.Uint32
	txSeq    atomic.Uint32
	closed   chan struct{}
	once     sync.Once
}

func (c *dnsConn) clientReadLoop() {
	buf := make([]byte, 2048)
	for {
		n, err := c.pc.(*net.UDPConn).Read(buf)
		if err != nil {
			_ = c.Close()
			return
		}
		sealed, err := parseDNSResponsePayload(buf[:n])
		if err != nil || len(sealed) == 0 {
			continue
		}
		plain, err := c.box.Open(sealed)
		if err != nil {
			continue
		}
		c.enqueue(plain)
	}
}

func (c *dnsConn) enqueue(data []byte) {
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

func (c *dnsConn) Read(p []byte) (int, error) {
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

func (c *dnsConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// Keep raw chunk small so base32 DNS labels stay well under the 253-byte wire limit.
	const maxChunk = 90
	total := 0
	for len(p) > 0 {
		n := maxChunk
		if len(p) < n {
			n = len(p)
		}
		sealed := c.box.Seal(p[:n])
		if c.ownsPC {
			txID := uint16(c.txSeq.Add(1))
			pkt := buildDNSQuery(txID, sealed, c.domain)
			if _, err := c.pc.(*net.UDPConn).Write(pkt); err != nil {
				return total, err
			}
		} else {
			txID := uint16(c.lastTxID.Load())
			pkt := buildDNSResponse(txID, sealed, c.domain)
			if _, err := c.pc.WriteTo(pkt, c.remote); err != nil {
				return total, err
			}
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *dnsConn) Close() error {
	var err error
	c.once.Do(func() {
		close(c.closed)
		if c.ownsPC {
			err = c.pc.Close()
		}
	})
	return err
}

func (c *dnsConn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *dnsConn) RemoteAddr() net.Addr               { return c.remote }
func (c *dnsConn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *dnsConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *dnsConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }

// Minimal RFC 1035 DNS packet encoder/decoder (zero external dependencies).

func encodeDNSName(out []byte, name string) []byte {
	for _, label := range strings.Split(strings.Trim(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func readDNSName(pkt []byte, offset int) (string, int, error) {
	var labels []string
	for {
		if offset >= len(pkt) {
			return "", 0, errors.New("truncated dns name")
		}
		l := int(pkt[offset])
		offset++
		if l == 0 {
			break
		}
		if l&0xC0 == 0xC0 { // pointer compression
			if offset >= len(pkt) {
				return "", 0, errors.New("truncated dns pointer")
			}
			ptr := int(l&0x3F)<<8 | int(pkt[offset])
			offset++
			rest, _, err := readDNSName(pkt, ptr)
			if err != nil {
				return "", 0, err
			}
			if rest != "" {
				labels = append(labels, rest)
			}
			break
		}
		if offset+l > len(pkt) {
			return "", 0, errors.New("truncated dns label")
		}
		labels = append(labels, string(pkt[offset:offset+l]))
		offset += l
	}
	return strings.Join(labels, "."), offset, nil
}

func buildDNSQuery(txID uint16, payload []byte, domain string) []byte {
	b32 := strings.ToLower(dnsB32.EncodeToString(payload))
	var nameParts []string
	for i := 0; i < len(b32); i += 50 {
		end := i + 50
		if end > len(b32) {
			end = len(b32)
		}
		nameParts = append(nameParts, b32[i:end])
	}
	nameParts = append(nameParts, domain)
	fullName := strings.Join(nameParts, ".")

	pkt := make([]byte, 12, 12+len(fullName)+10)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1 standard query
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	pkt = encodeDNSName(pkt, fullName)
	pkt = append(pkt, 0x00, 0x10, 0x00, 0x01) // QTYPE=TXT (16), QCLASS=IN (1)
	return pkt
}

func parseDNSQueryPayload(pkt []byte, domain string) (uint16, []byte, error) {
	if len(pkt) < 12 {
		return 0, nil, errors.New("short dns query")
	}
	txID := binary.BigEndian.Uint16(pkt[0:2])
	qd := binary.BigEndian.Uint16(pkt[4:6])
	if qd == 0 {
		return 0, nil, errors.New("no dns question")
	}
	qname, _, err := readDNSName(pkt, 12)
	if err != nil {
		return 0, nil, err
	}
	qname = strings.ToLower(qname)
	suffix := "." + strings.ToLower(domain)
	if !strings.HasSuffix(qname, suffix) {
		return 0, nil, errors.New("domain mismatch")
	}
	dataLabels := strings.TrimSuffix(qname, suffix)
	joined := strings.ToUpper(strings.ReplaceAll(dataLabels, ".", ""))
	raw, err := dnsB32.DecodeString(joined)
	if err != nil {
		return 0, nil, err
	}
	return txID, raw, nil
}

func buildDNSResponse(txID uint16, payload []byte, domain string) []byte {
	b32 := dnsB32.EncodeToString(payload)
	pkt := make([]byte, 12, 64+len(b32))
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x8180) // QR=1, RD=1, RA=1, NOERROR
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(pkt[6:8], 1)      // ANCOUNT=1
	pkt = encodeDNSName(pkt, domain)
	pkt = append(pkt, 0x00, 0x10, 0x00, 0x01) // QTYPE=TXT, QCLASS=IN
	// Answer section referencing question name via pointer 0xC00C
	pkt = append(pkt, 0xC0, 0x0C)
	pkt = append(pkt, 0x00, 0x10, 0x00, 0x01) // TXT, IN
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x00) // TTL = 0
	// Build TXT character-strings (max 255 bytes each)
	var rdata []byte
	for i := 0; i < len(b32); i += 250 {
		end := i + 250
		if end > len(b32) {
			end = len(b32)
		}
		chunk := b32[i:end]
		rdata = append(rdata, byte(len(chunk)))
		rdata = append(rdata, chunk...)
	}
	var rdLen [2]byte
	binary.BigEndian.PutUint16(rdLen[:], uint16(len(rdata)))
	pkt = append(pkt, rdLen[:]...)
	pkt = append(pkt, rdata...)
	return pkt
}

func parseDNSResponsePayload(pkt []byte) ([]byte, error) {
	if len(pkt) < 12 {
		return nil, errors.New("short dns response")
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	if an == 0 {
		return nil, errors.New("no dns answer")
	}
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := readDNSName(pkt, off)
		if err != nil {
			return nil, err
		}
		off = next + 4
	}
	if off >= len(pkt) {
		return nil, errors.New("truncated answer")
	}
	_, next, err := readDNSName(pkt, off)
	if err != nil {
		return nil, err
	}
	if next+10 > len(pkt) {
		return nil, errors.New("truncated rr header")
	}
	rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
	off = next + 10
	if off+rdLen > len(pkt) {
		return nil, errors.New("truncated rdata")
	}
	end := off + rdLen
	var sb strings.Builder
	for off < end {
		l := int(pkt[off])
		off++
		if off+l > end {
			return nil, errors.New("truncated txt string")
		}
		sb.Write(pkt[off : off+l])
		off += l
	}
	return dnsB32.DecodeString(strings.ToUpper(sb.String()))
}
