package frame

import (
	"encoding/binary"
	"errors"
	"io"
)

// Frame types used across all 6 iT Tunnel protocols.
const (
	TypeData     byte = 0x01 // multiplexed stream data
	TypeOpen     byte = 0x02 // open forwarded stream (payload = target addr)
	TypeClose    byte = 0x03 // close stream
	TypeProbe    byte = 0x04 // latency/jitter/loss probe ping
	TypeProbeAck byte = 0x05 // probe echo reply
	TypeFEC      byte = 0x06 // parity shard for adaptive FEC recovery
	TypeMigrate  byte = 0x07 // 0-RTT session migration token
	TypeKeep     byte = 0x08 // lightweight keepalive
)

const HeaderSize = 11 // 1 type + 4 streamID + 4 seq + 2 len

var ErrTooLarge = errors.New("frame exceeds maximum size")

// MaxFramePayload keeps packets safely below typical IXP MTU after framing + encryption.
const MaxFramePayload = 16384

// Frame is the canonical binary unit inside every iT Tunnel transport.
type Frame struct {
	Type     byte
	StreamID uint32
	Seq      uint32
	Payload  []byte
}

// Encode serializes f into a compact big-endian byte slice.
func (f Frame) Encode() []byte {
	out := make([]byte, HeaderSize+len(f.Payload))
	out[0] = f.Type
	binary.BigEndian.PutUint32(out[1:5], f.StreamID)
	binary.BigEndian.PutUint32(out[5:9], f.Seq)
	binary.BigEndian.PutUint16(out[9:11], uint16(len(f.Payload)))
	copy(out[HeaderSize:], f.Payload)
	return out
}

// Decode deserializes a Frame from raw bytes.
func Decode(raw []byte) (Frame, error) {
	if len(raw) < HeaderSize {
		return Frame{}, io.ErrUnexpectedEOF
	}
	n := int(binary.BigEndian.Uint16(raw[9:11]))
	if n > MaxFramePayload || HeaderSize+n > len(raw) {
		return Frame{}, ErrTooLarge
	}
	p := make([]byte, n)
	copy(p, raw[HeaderSize:HeaderSize+n])
	return Frame{
		Type:     raw[0],
		StreamID: binary.BigEndian.Uint32(raw[1:5]),
		Seq:      binary.BigEndian.Uint32(raw[5:9]),
		Payload:  p,
	}, nil
}

// AdaptiveFEC builds lightweight XOR parity shards for a group of data packets
// so a single dropped packet in the group is reconstructed instantaneously with ZERO retransmit RTT.
type AdaptiveFEC struct {
	GroupSize int // e.g., 4 data packets -> 1 parity shard (adjusts dynamically with loss)
}

// ComputeParity computes an XOR parity slice covering all data payloads in a group.
// Length of each payload is encoded in the first 2 bytes of its contribution so unequal packets recover cleanly.
func ComputeParity(group [][]byte) []byte {
	maxLen := 0
	for _, p := range group {
		if len(p)+2 > maxLen {
			maxLen = len(p) + 2
		}
	}
	parity := make([]byte, maxLen)
	for _, p := range group {
		parity[0] ^= byte(len(p) >> 8)
		parity[1] ^= byte(len(p))
		for i, b := range p {
			parity[i+2] ^= b
		}
	}
	return parity
}

// RecoverMissing reconstructs one missing packet in a group using the remaining packets + parity shard.
func RecoverMissing(present [][]byte, parity []byte) []byte {
	rec := make([]byte, len(parity))
	copy(rec, parity)
	for _, p := range present {
		rec[0] ^= byte(len(p) >> 8)
		rec[1] ^= byte(len(p))
		for i, b := range p {
			if i+2 < len(rec) {
				rec[i+2] ^= b
			}
		}
	}
	if len(rec) < 2 {
		return nil
	}
	origLen := int(binary.BigEndian.Uint16(rec[:2]))
	if origLen < 0 || origLen+2 > len(rec) {
		return nil
	}
	out := make([]byte, origLen)
	copy(out, rec[2:2+origLen])
	return out
}

// RecommendedGroupSize chooses FEC density from live packet loss ratio (0.0 .. 1.0).
// Higher loss => smaller group => stronger instant recovery with zero retransmit latency.
func RecommendedGroupSize(loss float64) int {
	switch {
	case loss >= 0.25:
		return 2 // 1 parity per 2 data packets (extreme IXP drop)
	case loss >= 0.12:
		return 3
	case loss >= 0.05:
		return 4
	case loss >= 0.01:
		return 6
	default:
		return 0 // clean link: zero FEC overhead
	}
}
