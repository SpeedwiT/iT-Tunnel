package cli

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/frame"
	"github.com/SpeedwiT/iT-Tunnel/internal/protocol"
)

type diagResult struct {
	proto    string
	display  string
	addr     string
	ok       bool
	minRTT   time.Duration
	avgRTT   time.Duration
	maxRTT   time.Duration
	jitter   time.Duration
	lossPct  float64
	dlMbps   float64
	errText  string
	quality  string
}

// RunDiagnostics tests connectivity, RTT/ping, jitter, packet loss, and download throughput
// across every enabled transport in the config file.
func RunDiagnostics(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("no config found at %s (run setup first)", cfgPath)
	}

	boxTop()
	boxBand(fmt.Sprintf("  %s▸ SERVER & PROTOCOL DIAGNOSTICS%s   %sROLE: %s%s", cWhite+cBold, cReset, cSilver, strings.ToUpper(string(cfg.Role)), cReset))
	boxSep()
	boxRow(fmt.Sprintf("  %sTesting ping, jitter, loss & download throughput...%s", cGray, cReset))
	boxBot()
	fmt.Println()

	var results []diagResult
	var best *diagResult

	for _, ep := range cfg.Endpoints {
		if !ep.Enabled {
			continue
		}
		tr, err := protocol.Get(ep.Protocol)
		if err != nil {
			continue
		}
		fmt.Printf("  %s•%s Testing %s%-12s%s (%s) ... ", cRed, cReset, cWhite+cBold, tr.Spec().DisplayName, cReset, ep.Address)
		var res diagResult
		if cfg.Role == config.RoleIran && (strings.HasPrefix(ep.Address, "0.0.0.0:") || strings.HasPrefix(ep.Address, "[::]:")) {
			res = probeLocalListener(ep, tr.Spec())
		} else {
			res = probeRemoteEndpoint(ep, cfg, tr)
		}
		results = append(results, res)
		if res.ok {
			fmt.Printf("%sOK%s  (avg %s, loss %.0f%%, %.1f Mbps)\n", cRed+cBold, cReset, res.avgRTT.Round(time.Millisecond), res.lossPct, res.dlMbps)
			if best == nil || res.avgRTT < best.avgRTT || (res.avgRTT == best.avgRTT && res.dlMbps > best.dlMbps) {
				r := res
				best = &r
			}
		} else {
			fmt.Printf("%sFAIL%s (%s)\n", cGray, cReset, res.errText)
		}
	}

	fmt.Println()
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ DIAGNOSTIC SUMMARY%s   %sPING • JITTER • LOSS • DL%s", cWhite+cBold, cReset, cSilver, cReset))
	boxSep()
	if len(results) == 0 {
		boxRow(fmt.Sprintf("  %sNo enabled transports found.%s", cGray, cReset))
		boxBot()
		return nil
	}

	for i, res := range results {
		badge := cDark + "OFFLINE" + cReset
		if res.ok {
			switch res.quality {
			case "EXCELLENT":
				badge = cWhite + cBold + "EXCELL " + cReset
			case "GOOD":
				badge = cSilver + "GOOD   " + cReset
			case "DEGRADED":
				badge = cRed + "DEGRAD " + cReset
			}
		}
		line1 := fmt.Sprintf("  [%s] %s%-12s%s  %s%s%s", badge, cWhite+cBold, res.display, cReset, cGray, res.addr, cReset)
		boxRow(line1)
		if res.ok {
			line2 := fmt.Sprintf("    RTT: %s%4dms%s  JIT: %3dms  LOSS: %3.0f%%  DL: %s%6.2f Mbps%s",
				cRed+cBold, res.avgRTT.Milliseconds(), cReset,
				res.jitter.Milliseconds(),
				res.lossPct,
				cWhite+cBold, res.dlMbps, cReset)
			boxRow(line2)
		} else {
			msg := res.errText
			if len(msg) > 48 {
				msg = msg[:45] + "..."
			}
			boxRow(fmt.Sprintf("    %sReason: %s%s", cGray, msg, cReset))
		}
		if i < len(results)-1 {
			boxSep()
		}
	}
	boxSep()
	if best != nil {
		boxBand(fmt.Sprintf("  %s★ BEST ROUTE: %s%s  %s(avg %dms │ %.2f Mbps)%s",
			cWhite+cBold, best.display, cReset, cSilver, best.avgRTT.Milliseconds(), best.dlMbps, cReset))
	} else {
		boxBand(fmt.Sprintf("  %s[!] NO REACHABLE ROUTE — CHECK FIREWALL & SERVICE%s", cWhite+cBold, cReset))
	}
	boxBot()
	return nil
}

func probeLocalListener(ep config.Endpoint, sp protocol.Spec) diagResult {
	res := diagResult{proto: sp.Name, display: sp.DisplayName, addr: ep.Address}
	_, port, err := net.SplitHostPort(ep.Address)
	if err != nil {
		res.errText = "invalid address"
		return res
	}
	target := "127.0.0.1:" + port
	network := "tcp"
	if sp.Transport == "udp" || sp.Transport == "dns" || sp.Transport == "icmp" {
		network = "udp"
	}
	start := time.Now()
	if network == "tcp" {
		c, err := net.DialTimeout("tcp", target, 1500*time.Millisecond)
		if err != nil {
			res.errText = "port not listening"
			return res
		}
		_ = c.Close()
		res.ok = true
		res.avgRTT = time.Since(start)
		res.quality = "EXCELLENT"
		return res
	}
	// For UDP local server check, try binding the port: if EADDRINUSE, service is listening.
	pc, err := net.ListenPacket("udp", ep.Address)
	if err != nil {
		res.ok = true
		res.avgRTT = time.Since(start)
		res.quality = "GOOD"
		return res
	}
	_ = pc.Close()
	res.errText = "udp listener inactive"
	return res
}

func probeRemoteEndpoint(ep config.Endpoint, cfg *config.Config, tr protocol.Transport) diagResult {
	res := diagResult{proto: ep.Protocol, display: tr.Spec().DisplayName, addr: ep.Address}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	conn, err := tr.Dial(ctx, ep, cfg)
	if err != nil {
		res.errText = err.Error()
		return res
	}
	defer conn.Close()

	const rounds = 3
	var rtts []time.Duration
	lost := 0

	for i := 1; i <= rounds; i++ {
		_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		var payload [8]byte
		binary.BigEndian.PutUint64(payload[:], uint64(time.Now().UnixNano()))
		sentAt := time.Now()
		if err := writeMuxFrame(conn, frame.Frame{Type: frame.TypeProbe, Seq: uint32(i), Payload: payload[:]}); err != nil {
			lost++
			continue
		}
		f, err := readMuxFrame(conn)
		if err != nil || f.Type != frame.TypeProbeAck {
			lost++
			continue
		}
		rtts = append(rtts, time.Since(sentAt))
	}

	if len(rtts) == 0 {
		res.errText = "no probe echo (timeout)"
		return res
	}

	var sum time.Duration
	res.minRTT = rtts[0]
	res.maxRTT = rtts[0]
	for _, d := range rtts {
		sum += d
		if d < res.minRTT {
			res.minRTT = d
		}
		if d > res.maxRTT {
			res.maxRTT = d
		}
	}
	res.avgRTT = sum / time.Duration(len(rtts))
	res.jitter = res.maxRTT - res.minRTT
	res.lossPct = float64(lost) / float64(rounds) * 100.0
	res.ok = true

	// Lightweight real download/echo burst test (4 x 1KB for survival transports, 4 x 8KB for fast transports).
	chunkSize := 8192
	if tr.Spec().Survival {
		chunkSize = 512
	}
	const bursts = 4
	dlPayload := make([]byte, chunkSize)
	dlStart := time.Now()
	rxBytes := 0
	for i := 0; i < bursts; i++ {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if err := writeMuxFrame(conn, frame.Frame{Type: frame.TypeProbe, Seq: uint32(100 + i), Payload: dlPayload}); err != nil {
			break
		}
		f, err := readMuxFrame(conn)
		if err != nil || f.Type != frame.TypeProbeAck {
			break
		}
		rxBytes += len(f.Payload)
	}
	dlDur := time.Since(dlStart)
	if rxBytes > 0 && dlDur > 0 {
		res.dlMbps = (float64(rxBytes) * 8.0) / (dlDur.Seconds() * 1_000_000.0)
	}

	switch {
	case res.lossPct == 0 && res.avgRTT < 120*time.Millisecond:
		res.quality = "EXCELLENT"
	case res.lossPct <= 35 && res.avgRTT < 260*time.Millisecond:
		res.quality = "GOOD"
	default:
		res.quality = "DEGRADED"
	}
	return res
}

func writeMuxFrame(w io.Writer, f frame.Frame) error {
	raw := f.Encode()
	pkt := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(pkt[:4], uint32(len(raw)))
	copy(pkt[4:], raw)
	_, err := w.Write(pkt)
	return err
}

func readMuxFrame(r io.Reader) (frame.Frame, error) {
	var lb [4]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return frame.Frame{}, err
	}
	n := int(binary.BigEndian.Uint32(lb[:]))
	if n < frame.HeaderSize || n > frame.HeaderSize+frame.MaxFramePayload {
		return frame.Frame{}, fmt.Errorf("bad frame size %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return frame.Frame{}, err
	}
	return frame.Decode(buf)
}
