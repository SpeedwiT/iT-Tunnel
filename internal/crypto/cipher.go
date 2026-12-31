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
	NonceSize   = 12
	KeySize     = 32
	ReplayWin   = 1024
)

var (
	ErrReplay  = errors.New("replayed packet sequence")
	ErrDecrypt = errors.New("authentication/decryption failed")
)

// Box provides authenticated AES-256-GCM framing with directional derived keys
// and a sliding-window anti-replay guard.
type Box struct {
	aead cipher.AEAD
	mu   sync.Mutex
	seq  uint64
	// Sliding replay window
	high   uint64
	window [ReplayWin / 64]uint64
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

// Open verifies authentication, checks replay window, and decrypts packet.
func (b *Box) Open(packet []byte) ([]byte, error) {
	if len(packet) < NonceSize+b.aead.Overhead() {
		return nil, ErrDecrypt
	}
	nonce := packet[:NonceSize]
	seq := binary.BigEndian.Uint64(nonce[4:])
	plain, err := b.aead.Open(nil, nonce, packet[NonceSize:], nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	if !b.acceptSeq(seq) {
		return nil, ErrReplay
	}
	return plain, nil
}

func (b *Box) acceptSeq(seq uint64) bool {
	if seq == 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if seq > b.high {
		diff := seq - b.high
		if diff >= ReplayWin {
			b.window = [ReplayWin / 64]uint64{}
		} else {
			for i := uint64(0); i < diff; i++ {
				b.shiftWindow()
			}
		}
		b.high = seq
		b.window[0] |= 1
		return true
	}
	offset := b.high - seq
	if offset >= ReplayWin {
		return false
	}
	word := offset / 64
	bit := uint64(1) << (offset % 64)
	if b.window[word]&bit != 0 {
		return false
	}
	b.window[word] |= bit
	return true
}

func (b *Box) shiftWindow() {
	for i := len(b.window) - 1; i > 0; i-- {
		b.window[i] = (b.window[i] << 1) | (b.window[i-1] >> 63)
	}
	b.window[0] <<= 1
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
