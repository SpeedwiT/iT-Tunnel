package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

const (
	NonceSize = 12
	KeySize   = 32
	ReplayWin = 1024
)

var (
	ErrReplay  = errors.New("replayed packet sequence")
	ErrDecrypt = errors.New("authentication/decryption failed")
)

// ReplayGuard implements a thread-safe 1024-packet sliding-window anti-replay filter.
type ReplayGuard struct {
	mu     sync.Mutex
	high   uint64
	window [ReplayWin / 64]uint64
}

// Accept returns true if seq has not been seen inside the sliding window and marks it seen.
func (g *ReplayGuard) Accept(seq uint64) bool {
	if seq == 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if seq > g.high {
		diff := seq - g.high
		if diff >= ReplayWin {
			g.window = [ReplayWin / 64]uint64{}
		} else {
			for i := uint64(0); i < diff; i++ {
				g.shiftWindow()
			}
		}
		g.high = seq
		g.window[0] |= 1
		return true
	}
	offset := g.high - seq
	if offset >= ReplayWin {
		return false
	}
	word := offset / 64
	bit := uint64(1) << (offset % 64)
	if g.window[word]&bit != 0 {
		return false
	}
	g.window[word] |= bit
	return true
}

func (g *ReplayGuard) shiftWindow() {
	for i := len(g.window) - 1; i > 0; i-- {
		g.window[i] = (g.window[i] << 1) | (g.window[i-1] >> 63)
	}
	g.window[0] <<= 1
}

// Box provides authenticated AES-256-GCM framing with directional derived keys
// and a sliding-window anti-replay guard.
type Box struct {
	aead   cipher.AEAD
	mu     sync.Mutex
	seq    uint64
	replay ReplayGuard
}

// NewBox derives a session key from the hex PSK and context label via HKDF-style HMAC-SHA256.
func NewBox(pskHex, label string) (*Box, error) {
	master, err := hex.DecodeString(pskHex)
	if err != nil || len(master) < 16 {
		return nil, fmt.Errorf("invalid PSK: need at least 16 raw bytes in hex")
	}
	mac := hmac.New(sha256.New, master)
	mac.Write([]byte("iT-Tunnel/v1/" + label))
	derived := mac.Sum(nil)
	block, err := aes.NewCipher(derived[:KeySize])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Fork returns a new Box sharing the same immutable AEAD key but with a fresh
// sequence counter and anti-replay window (ideal for per-connection server sessions).
func (b *Box) Fork() *Box {
	return &Box{aead: b.aead}
}

// Seal encrypts plaintext with an incrementing 64-bit sequence embedded in the nonce.
// Output format: [12-byte nonce][ciphertext + 16-byte tag].
func (b *Box) Seal(plaintext []byte) []byte {
	var nonce [NonceSize]byte
	// 4 random salt bytes + 8-byte monotonic sequence
	_, _ = rand.Read(nonce[:4])
	b.mu.Lock()
	b.seq++
	seq := b.seq
	b.mu.Unlock()
	binary.BigEndian.PutUint64(nonce[4:], seq)
	out := make([]byte, NonceSize, NonceSize+len(plaintext)+b.aead.Overhead())
	copy(out, nonce[:])
	return b.aead.Seal(out, nonce[:], plaintext, nil)
}

// OpenRaw authenticates and decrypts packet, returning the plaintext and embedded sequence
// so callers managing multiple concurrent sessions can apply a per-session ReplayGuard.
func (b *Box) OpenRaw(packet []byte) ([]byte, uint64, error) {
	if len(packet) < NonceSize+b.aead.Overhead() {
		return nil, 0, ErrDecrypt
	}
	nonce := packet[:NonceSize]
	seq := binary.BigEndian.Uint64(nonce[4:])
	plain, err := b.aead.Open(nil, nonce, packet[NonceSize:], nil)
	if err != nil {
		return nil, 0, ErrDecrypt
	}
	return plain, seq, nil
}

// Open verifies authentication, checks the Box's replay window, and decrypts packet.
func (b *Box) Open(packet []byte) ([]byte, error) {
	plain, seq, err := b.OpenRaw(packet)
	if err != nil {
		return nil, err
	}
	if !b.replay.Accept(seq) {
		return nil, ErrReplay
	}
	return plain, nil
}

// SessionToken creates a deterministic ephemeral token for 0-RTT connection migration.
func SessionToken(pskHex string, sessionID uint64) [16]byte {
	master, _ := hex.DecodeString(pskHex)
	mac := hmac.New(sha256.New, master)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], sessionID)
	mac.Write([]byte("iT-Tunnel/migrate/"))
	mac.Write(buf[:])
	var out [16]byte
	copy(out[:], mac.Sum(nil)[:16])
	return out
}
