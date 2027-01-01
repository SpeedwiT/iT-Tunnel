package tunnel_test

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/crypto"
	"github.com/SpeedwiT/iT-Tunnel/internal/frame"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
	"github.com/SpeedwiT/iT-Tunnel/internal/protocol"
)

func TestCryptoBoxAndAntiReplay(t *testing.T) {
	psk, err := config.GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	tx, err := crypto.NewBox(psk, "test")
	if err != nil {
		t.Fatalf("NewBox tx: %v", err)
	}
	rx, err := crypto.NewBox(psk, "test")
	if err != nil {
		t.Fatalf("NewBox rx: %v", err)
	}

	msg := []byte("hello iT Tunnel low-ping!")
	pkt := tx.Seal(msg)
	plain, err := rx.Open(pkt)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(plain, msg) {
		t.Fatalf("got %q, want %q", plain, msg)
	}
	// Replay must be rejected.
	if _, err := rx.Open(pkt); err != crypto.ErrReplay {
		t.Fatalf("expected ErrReplay, got %v", err)
	}
	// SessionToken must be deterministic.
	t1 := crypto.SessionToken(psk, 42)
	t2 := crypto.SessionToken(psk, 42)
	if t1 != t2 {
		t.Fatalf("SessionToken mismatch")
	}
}

func TestFrameAndAdaptiveFEC(t *testing.T) {
	f := frame.Frame{Type: frame.TypeData, StreamID: 7, Seq: 99, Payload: []byte("ixp-payload")}
	dec, err := frame.Decode(f.Encode())
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if dec.Type != f.Type || dec.StreamID != f.StreamID || dec.Seq != f.Seq || !bytes.Equal(dec.Payload, f.Payload) {
		t.Fatalf("roundtrip mismatch: %+v vs %+v", dec, f)
	}

	group := [][]byte{
		[]byte("alpha"),
		[]byte("bravo-longer"),
		[]byte("charlie"),
		[]byte("delta-packet-missing"),
	}
	parity := frame.ComputeParity(group)
	recovered := frame.RecoverMissing(group[:3], parity)
	if !bytes.Equal(recovered, group[3]) {
		t.Fatalf("FEC recover got %q, want %q", recovered, group[3])
	}
	if g := frame.RecommendedGroupSize(0.30); g != 2 {
		t.Fatalf("expected group 2 for 30%% loss, got %d", g)
	}
	if g := frame.RecommendedGroupSize(0.0); g != 0 {
		t.Fatalf("expected group 0 for clean link, got %d", g)
	}
}

func TestMeshScoringAndFailover(t *testing.T) {
	shifted := make(chan string, 4)
	e := mesh.New(func(from, to, reason string) {
		shifted <- to
	})
	e.Register("fast", "hyperbbrx", "1.1.1.1:7000", mesh.TierPerformance, 1, 1280)
	e.Register("backup", "realitymux", "1.1.1.1:7002", mesh.TierStealth, 3, 1280)

	e.RecordProbeSuccess("fast", 25*time.Millisecond)
	e.RecordProbeSuccess("backup", 60*time.Millisecond)
	if e.Active() != "fast" {
		t.Fatalf("expected fast active, got %s", e.Active())
	}

	e.RecordProbeFailure("fast")
	e.RecordProbeFailure("fast")
	if e.Active() != "backup" {
		t.Fatalf("expected failover to backup, got %s", e.Active())
	}
}

func TestConfigShareLinkRoundTrip(t *testing.T) {
	cfg, err := config.DefaultConfig(config.RoleIran, "0.0.0.0", 7000)
	if err != nil {
		t.Fatalf("DefaultConfig: %v", err)
	}
	link, err := cfg.ShareLink("203.0.113.10")
	if err != nil {
		t.Fatalf("ShareLink: %v", err)
	}
	if len(link) > 100 {
		t.Fatalf("compact share link too long (%d chars): %s", len(link), link)
	}
	parsed, err := config.ParseShareLink(link)
	if err != nil {
		t.Fatalf("ParseShareLink: %v", err)
	}
	if parsed.Role != config.RoleKharej {
		t.Fatalf("expected role kharej, got %s", parsed.Role)
	}
	if len(parsed.Endpoints) != 8 {
		t.Fatalf("expected 8 endpoints, got %d", len(parsed.Endpoints))
	}
	if parsed.Endpoints[0].Address != "203.0.113.10:7000" {
		t.Fatalf("expected host replaced, got %s", parsed.Endpoints[0].Address)
	}
}

func TestAllProtocolsLoopback(t *testing.T) {
	all := protocol.All()
	if len(all) != 8 {
		t.Fatalf("expected 8 registered protocols, got %d", len(all))
	}

	for _, sp := range all {
		sp := sp
		t.Run(sp.Name, func(t *testing.T) {
			cfg, err := config.DefaultConfig(config.RoleIran, "127.0.0.1", 0)
			if err != nil {
				t.Fatalf("DefaultConfig: %v", err)
			}
			tr, err := protocol.Get(sp.Name)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			ep := config.Endpoint{
				Protocol: sp.Name,
				Address:  "127.0.0.1:0",
				Domain:   "t.example.com",
				Enabled:  true,
			}
			ln, err := tr.Listen(ctx, ep, cfg)
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			defer ln.Close()

			errCh := make(chan error, 1)
			msg := []byte("iT-Tunnel-ping-" + sp.Name)
			go func() {
				sc, err := ln.Accept()
				if err != nil {
					errCh <- err
					return
				}
				defer sc.Close()
				buf := make([]byte, len(msg))
				if _, err := io.ReadFull(sc, buf); err != nil {
					errCh <- err
					return
				}
				if !bytes.Equal(buf, msg) {
					errCh <- io.ErrUnexpectedEOF
					return
				}
				// Echo back
				_, err = sc.Write(buf)
				errCh <- err
			}()

			ep.Address = ln.Addr().String()
			cc, err := tr.Dial(ctx, ep, cfg)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer cc.Close()

			if _, err := cc.Write(msg); err != nil {
				t.Fatalf("Write: %v", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(cc, got); err != nil {
				t.Fatalf("ReadFull echo: %v", err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("echo mismatch: got %q, want %q", got, msg)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("server error: %v", err)
			}
		})
	}
}
