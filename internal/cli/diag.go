package cli

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/frame"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
	"github.com/SpeedwiT/iT-Tunnel/internal/protocol"
	"github.com/SpeedwiT/iT-Tunnel/internal/proxy"
)

type diagResult struct {
	proto   string
	display string
	addr    string
	ok      bool
	minRTT  time.Duration
	avgRTT  time.Duration
	maxRTT  time.Duration
	jitter  time.Duration
	lossPct float64
	dlMbps  float64
	errText string
	quality string
}

// RunDiagnosticsMenu opens an interactive Red & Black diagnostics hub that works
// BOTH before a tunnel is configured (remote IP probe / pre-flight check) and after.
func RunDiagnosticsMenu(r *bufio.Reader, cfgPath string) {
	for {
		cfg, cfgErr := config.Load(cfgPath)
		cfgBadge := cGray + "not configured" + cReset
		if cfgErr == nil {
			cfgBadge = cWhite + cBold + strings.ToUpper(string(cfg.Role)) + cReset + cSilver + " ready" + cReset
		}

		clearScreen()
		boxTop()
		boxBand(fmt.Sprintf("  %s▸ SERVER & LINK DIAGNOSTICS%s   %s%s%s", cWhite+cBold, cReset, cSilver, "PRE & POST CONNECT", cReset))
		boxSep()
		boxRow(fmt.Sprintf("  Config status : %s", cfgBadge))
		boxSep()
		menuItem("1", "Probe Remote Server", "Ping & TCP test any IP")
		menuItem("2", "Test Active Tunnel", "All 9 protocols & DL Mbps")
		menuItem("3", "Pre-Flight Check", "Ports, DNS & internet")
		boxSep()
		menuItemExit("0", "Back", "Return to main menu")
		boxBot()

		fmt.Printf("\n  %s▸%s %sSelect test%s %s[0-3]%s %s›%s ", cRed+cBold, cReset, cWhite, cReset, cGray, cReset, cRed, cReset)
		ch := strings.TrimSpace(readLine(r))
		fmt.Println()

		switch ch {
		case "1":
			runRemoteProbeInteractive(r)
			pause(r)
		case "2":
			if err := RunDiagnostics(cfgPath); err != nil {
				printErrorBox(err.Error())
			}
			pause(r)
		case "3":
			runPreflightCheck()
			pause(r)
		case "0", "":
			return
		default:
			fmt.Printf("  %s[!] Invalid option — enter 0-3.%s\n", cRed, cReset)
			time.Sleep(600 * time.Millisecond)
		}
	}
}

func runRemoteProbeInteractive(r *bufio.Reader) {
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ PROBE REMOTE SERVER%s   %sNO CONFIG REQUIRED%s", cWhite+cBold, cReset, cSilver, cReset))
	boxBot()
	fmt.Println()
	host, ok := promptRequired(r, "Enter peer IP or Domain (Iran or Kharej)", func(v string) error {
		if strings.ContainsAny(v, " \t/") || len(v) < 3 {
			return fmt.Errorf("invalid IP or domain %q", v)
		}
		return nil
	})
	if !ok {
		return
	}
	fmt.Printf("  %s•%s Server side %s[1=Iran, 2=Kharej, default: 1]%s: ", cRed, cReset, cGray, cReset)
	side := "IRAN"
	if strings.TrimSpace(readLine(r)) == "2" {
		side = "KHAREJ"
	}
	fmt.Printf("  %s•%s TCP ports to test %s[default: 22,80,443,7002,7003]%s: ", cRed, cReset, cGray, cReset)
	portLine := strings.TrimSpace(readLine(r))
	if portLine == "" {
		portLine = "22,80,443,7002,7003"
	}

	fmt.Println()
	// 1. DNS Resolve
	dnsStart := time.Now()
	ips, dnsErr := net.LookupHost(host)
	dnsDur := time.Since(dnsStart)
	resolved := host
	if dnsErr == nil && len(ips) > 0 {
		resolved = ips[0]
	}

	// 2. ICMP Ping (via system ping if available)
	icmpOK, icmpAvg, icmpLoss := runSystemPing(resolved, 4)

	// 3. TCP multi-port latency & loss probe
	type tcpRes struct {
		port string
		ok   bool
		avg  time.Duration
		jit  time.Duration
		loss float64
	}
	var tcpResults []tcpRes
	for _, rawP := range strings.Split(portLine, ",") {
		p := strings.TrimSpace(rawP)
		if p == "" {
			continue
		}
		if _, err := strconv.Atoi(p); err != nil {
			continue
		}
		addr := net.JoinHostPort(resolved, p)
		var rtts []time.Duration
		lost := 0
		const rounds = 3
		for i := 0; i < rounds; i++ {
			t0 := time.Now()
			c, err := net.DialTimeout("tcp", addr, 1500*time.Millisecond)
			if err != nil {
				lost++
				continue
			}
			rtts = append(rtts, time.Since(t0))
			_ = c.Close()
		}
		tr := tcpRes{port: p, loss: float64(lost) / float64(rounds) * 100}
		if len(rtts) > 0 {
			tr.ok = true
			minD, maxD, sumD := rtts[0], rtts[0], time.Duration(0)
			for _, d := range rtts {
				sumD += d
				if d < minD {
					minD = d
				}
				if d > maxD {
					maxD = d
				}
			}
			tr.avg = sumD / time.Duration(len(rtts))
			tr.jit = maxD - minD
		}
		tcpResults = append(tcpResults, tr)
	}

	// Recommendation logic
	rec := "Ghost-DNS / ICMP-Pulse (Survival)"
	if icmpOK && icmpLoss < 10 && icmpAvg < 120*time.Millisecond {
		rec = "HyperBBR-X / QUIC-Masque (Fastest)"
	} else {
		for _, tr := range tcpResults {
			if tr.ok && tr.loss == 0 {
				rec = "Reality-Mux / Stealth-Raw (Stealth)"
				break
			}
		}
	}

	boxTop()
	boxBand(fmt.Sprintf("  %s▸ REMOTE PROBE REPORT%s   %sSIDE: %s%s", cWhite+cBold, cReset, cSilver, side, cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Target : %s%s%s (%s)", cWhite+cBold, host, cReset, resolved))
	if dnsErr != nil {
		boxRow(fmt.Sprintf("  DNS    : %sFAIL%s (%s)", cRed, cReset, trimStr(dnsErr.Error(), 40)))
	} else {
		boxRow(fmt.Sprintf("  DNS    : %sOK%s   (%dms)", cWhite+cBold, cReset, dnsDur.Milliseconds()))
	}
	if icmpOK {
		boxRow(fmt.Sprintf("  ICMP   : %sOK%s   avg=%s%dms%s  loss=%.0f%%", cWhite+cBold, cReset, cRed+cBold, icmpAvg.Milliseconds(), cReset, icmpLoss))
	} else {
		boxRow(fmt.Sprintf("  ICMP   : %sNO REPLY%s (ping blocked or unavailable)", cGray, cReset))
	}
	boxSep()
	for _, tr := range tcpResults {
		if tr.ok {
			boxRow(fmt.Sprintf("  TCP/%-5s %s[OPEN]%s   avg=%s%4dms%s  jit=%3dms  loss=%3.0f%%",
				tr.port, cWhite+cBold, cReset, cRed+cBold, tr.avg.Milliseconds(), cReset, tr.jit.Milliseconds(), tr.loss))
		} else {
			boxRow(fmt.Sprintf("  TCP/%-5s %s[FAIL]%s   loss=100%% (closed/filtered)", tr.port, cDark, cReset))
		}
	}
	boxSep()
	boxRow(fmt.Sprintf("  %s6-Protocol Readiness (based on live probe):%s", cSilver, cReset))
	tcpOpenMap := make(map[string]tcpRes, len(tcpResults))
	for _, tr := range tcpResults {
		tcpOpenMap[tr.port] = tr
	}
	for i, sp := range protocol.All() {
		status := cDark + "WAIT " + cReset
		detail := "run server to test"
		switch sp.Name {
		case "hyperbbrx":
			if icmpOK && icmpLoss < 15 {
				status = cWhite + cBold + "READY" + cReset
				detail = fmt.Sprintf("UDP/7000 est=%dms loss=%.0f%%", icmpAvg.Milliseconds(), icmpLoss)
			} else if icmpOK {
				status = cRed + "DEGRD" + cReset
				detail = fmt.Sprintf("UDP/7000 loss=%.0f%% (FEC on)", icmpLoss)
			}
		case "quicmasque":
			if icmpOK && icmpLoss < 20 {
				status = cWhite + cBold + "READY" + cReset
				detail = fmt.Sprintf("UDP/7001 est=%dms 0-RTT", icmpAvg.Milliseconds())
			}
		case "realitymux":
			if tr, ok := tcpOpenMap["7002"]; ok && tr.ok {
				status = cWhite + cBold + "OPEN " + cReset
				detail = fmt.Sprintf("TCP/7002 avg=%dms jit=%dms", tr.avg.Milliseconds(), tr.jit.Milliseconds())
			} else if tr, ok := tcpOpenMap["443"]; ok && tr.ok {
				status = cWhite + cBold + "READY" + cReset
				detail = fmt.Sprintf("TCP/443  avg=%dms jit=%dms", tr.avg.Milliseconds(), tr.jit.Milliseconds())
			} else {
				detail = "TCP/7002 not open yet"
			}
		case "stealthraw":
			if tr, ok := tcpOpenMap["7003"]; ok && tr.ok {
				status = cWhite + cBold + "OPEN " + cReset
				detail = fmt.Sprintf("TCP/7003 avg=%dms jit=%dms", tr.avg.Milliseconds(), tr.jit.Milliseconds())
			} else {
				detail = "TCP/7003 not open yet"
			}
		case "ghostdns":
			if dnsErr == nil {
				status = cSilver + "READY" + cReset
				detail = fmt.Sprintf("UDP/5353 dns=%dms", dnsDur.Milliseconds())
			} else {
				detail = "DNS blocked"
			}
		case "icmppulse":
			if icmpOK {
				status = cWhite + cBold + "READY" + cReset
				detail = fmt.Sprintf("ICMP avg=%dms loss=%.0f%%", icmpAvg.Milliseconds(), icmpLoss)
			} else {
				detail = "ICMP blocked"
			}
		case "espraw":
			if pc, e := net.ListenPacket("ip4:50", "0.0.0.0"); e == nil {
				_ = pc.Close()
				status = cWhite + cBold + "ESP★ " + cReset
				detail = "ip4:50 raw socket ready"
			} else {
				detail = "needs root (UDP fallback)"
			}
		case "titanl3":
			if pc, e := net.ListenPacket("ip4:50", "0.0.0.0"); e == nil {
				_ = pc.Close()
				status = cWhite + cBold + "4xL3★" + cReset
				detail = "ESP+AH+SCTP+ICMP bonded"
			} else {
				detail = "needs root (UDP fallback)"
			}
		case "emergencycore":
			if pc, e := net.ListenPacket("ip4:51", "0.0.0.0"); e == nil {
				_ = pc.Close()
				status = cWhite + cBold + "EMG★ " + cReset
				detail = "AH+SCTP 480B micro-frames"
			} else {
				detail = "needs root (UDP fallback)"
			}
		}
		boxRow(fmt.Sprintf("  %s%d.%s %-11s [%s]  %s%s%s", cRed+cBold, i+1, cReset, sp.DisplayName, status, cGray, detail, cReset))
	}
	boxSep()
	boxBand(fmt.Sprintf("  %s★ RECOMMENDED: %s%s", cWhite+cBold, rec, cReset))
	boxBot()
}

func runPreflightCheck() {
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ PRE-FLIGHT NODE CHECK%s   %sPORTS • DNS • NET%s", cWhite+cBold, cReset, cSilver, cReset))
	boxSep()

	// Check outbound targets
	checks := []struct {
		label string
		addr  string
	}{
		{"Cloudflare DNS", "1.1.1.1:53"},
		{"Google DNS", "8.8.8.8:53"},
		{"GitHub API", "api.github.com:443"},
	}
	for _, ck := range checks {
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", ck.addr, 2500*time.Millisecond)
		if err != nil {
			boxRow(fmt.Sprintf("  %s[FAIL]%s %-16s %s%s%s", cDark, cReset, ck.label, cGray, ck.addr, cReset))
		} else {
			_ = c.Close()
			boxRow(fmt.Sprintf("  %s[ OK ]%s %-16s %s%4dms%s  %s%s%s", cWhite+cBold, cReset, ck.label, cRed+cBold, time.Since(t0).Milliseconds(), cReset, cGray, ck.addr, cReset))
		}
	}
	boxSep()
	boxRow(fmt.Sprintf("  %sTunnel Default Ports:%s", cSilver, cReset))
	ports := []struct {
		proto string
		netw  string
		port  int
	}{
		{"hyperbbrx", "udp", 7000},
		{"quicmasque", "udp", 7001},
		{"realitymux", "tcp", 7002},
		{"stealthraw", "tcp", 7003},
		{"ghostdns", "udp", 5353},
		{"icmppulse", "udp", 7004},
		{"espraw", "udp", 7005},
		{"titanl3", "udp", 7006},
		{"emergencycore", "udp", 7007},
	}
	for _, pt := range ports {
		addr := fmt.Sprintf("0.0.0.0:%d", pt.port)
		busy := false
		if pt.netw == "tcp" {
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				busy = true
			} else {
				_ = ln.Close()
			}
		} else {
			pc, err := net.ListenPacket("udp", addr)
			if err != nil {
				busy = true
			} else {
				_ = pc.Close()
			}
		}
		state := cWhite + "FREE" + cReset
		if busy {
			state = cRed + "IN USE" + cReset
		}
		boxRow(fmt.Sprintf("    %-12s  %s/%-4d  [%s]", pt.proto, strings.ToUpper(pt.netw), pt.port, state))
	}
	boxSep()
	boxRow(fmt.Sprintf("  Safe-MSS (MTU 1280) : %s%d bytes%s", cWhite+cBold, mesh.SafeMSS(1280), cReset))
	boxBot()
}

var (
	pingLossRe = regexp.MustCompile(`(\d+(?:\.\d+)?)%\s+packet loss`)
	pingRttRe  = regexp.MustCompile(`=\s*[\d.]+/([\d.]+)/`)
)

func runSystemPing(target string, count int) (ok bool, avg time.Duration, loss float64) {
	if _, err := exec.LookPath("ping"); err != nil {
		return false, 0, 100
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ping", "-c", strconv.Itoa(count), "-W", "1", target).CombinedOutput()
	s := string(out)
	if m := pingLossRe.FindStringSubmatch(s); len(m) == 2 {
		if f, e := strconv.ParseFloat(m[1], 64); e == nil {
			loss = f
		}
	}
	if m := pingRttRe.FindStringSubmatch(s); len(m) == 2 {
		if ms, e := strconv.ParseFloat(m[1], 64); e == nil {
			avg = time.Duration(ms * float64(time.Millisecond))
			return true, avg, loss
		}
	}
	return err == nil && loss < 100, avg, loss
}

func trimStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

// RunDiagnostics tests connectivity, RTT/ping, jitter, packet loss, and download throughput
// across every enabled transport in the config file.
func RunDiagnostics(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("no config found at %s (use [1] Probe Remote Server before setup)", cfgPath)
	}

	// On Iran server, require a live connected peer before showing ping/speed diagnostics.
	if cfg.Role == config.RoleIran {
		var st proxy.LiveState
		connected := false
		statusLabel := "OFFLINE (service is stopped)"
		if data, rerr := os.ReadFile(proxy.LiveStatePath); rerr == nil {
			if json.Unmarshal(data, &st) == nil && time.Now().Unix()-st.UpdatedAt <= 12 && st.Running {
				if st.Connected > 0 && st.PeerIP != "" {
					connected = true
				} else {
					statusLabel = "WAITING (no Kharej peer connected yet)"
				}
			}
		}
		if !connected {
			boxTop()
			boxBand(fmt.Sprintf("  %s[!] NOT CONNECTED%s   %sDIAGNOSTICS UNAVAILABLE%s", cWhite+cBold, cReset, cSilver, cReset))
			boxSep()
			boxRow(fmt.Sprintf("  Status : %s%s%s", cYellow+cBold, statusLabel, cReset))
			boxRow(fmt.Sprintf("  %sConnect your Kharej node first, then retry this test.%s", cGray, cReset))
			boxBot()
			return nil
		}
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
			if res.dlMbps == 0 && res.errText != "" {
				boxRow(fmt.Sprintf("    %sDL note: %s%s", cYellow, trimStr(res.errText, 48), cReset))
			}
		} else {
			boxRow(fmt.Sprintf("    %sReason: %s%s", cGray, trimStr(res.errText, 48), cReset))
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
	if sp.Transport == "udp" || sp.Transport == "dns" || sp.Transport == "icmp" || sp.Transport == "esp" || sp.Transport == "titan" || sp.Transport == "emergency" {
		network = "udp"
	}
	listening := false
	if sp.Transport == "esp" || sp.Transport == "icmp" || sp.Transport == "titan" || sp.Transport == "emergency" {
		if data, rerr := os.ReadFile(proxy.LiveStatePath); rerr == nil {
			var st proxy.LiveState
			if json.Unmarshal(data, &st) == nil && st.Running && time.Now().Unix()-st.UpdatedAt <= 12 {
				if st.ActiveProto == sp.Name || st.Connected > 0 {
					listening = true
				}
			}
		}
	}
	if !listening && network == "tcp" {
		if c, e := net.DialTimeout("tcp", target, 1500*time.Millisecond); e == nil {
			_ = c.Close()
			listening = true
		}
	} else if !listening {
		if pc, e := net.ListenPacket("udp", ep.Address); e != nil {
			listening = true
		} else {
			_ = pc.Close()
		}
	}
	if !listening {
		res.errText = "listener inactive"
		return res
	}

	res.ok = true
	res.quality = "GOOD"

	// Measure REAL RTT & loss against the currently connected peer (from live state file)
	if data, rerr := os.ReadFile(proxy.LiveStatePath); rerr == nil {
		var st proxy.LiveState
		if json.Unmarshal(data, &st) == nil && st.PeerIP != "" {
			res.addr = ep.Address + " <-> " + st.PeerIP
			if ok, avg, loss := runSystemPing(st.PeerIP, 4); ok {
				res.avgRTT = avg
				res.lossPct = loss
				if loss == 0 && avg < 120*time.Millisecond {
					res.quality = "EXCELLENT"
				} else if loss > 35 || avg >= 260*time.Millisecond {
					res.quality = "DEGRADED"
				}
			} else if st.RTTMS > 0 {
				res.avgRTT = time.Duration(st.RTTMS) * time.Millisecond
			}
			if st.DLMbps > 0 {
				res.dlMbps = st.DLMbps
			}
		}
	}
	return res
}

func probeRemoteEndpoint(ep config.Endpoint, cfg *config.Config, tr protocol.Transport) diagResult {
	res := diagResult{proto: ep.Protocol, display: tr.Spec().DisplayName, addr: ep.Address}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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

	chunkSize := 1000
	totalTarget := 10 * 1024 * 1024 // 10 MB target
	maxTestDur := 8 * time.Second
	waveSize := 64
	if tr.Spec().Name == "ghostdns" {
		chunkSize = 180
		totalTarget = 32 * 1024
		maxTestDur = 5 * time.Second
		waveSize = 8
	}
	runBurst := func(cs int) (int64, time.Duration, string) {
		bursts := totalTarget / cs
		dlPayload := make([]byte, cs)
		dlStart := time.Now()
		var rxBytes atomic.Int64
		var errMsg atomic.Value
		errMsg.Store("")
		doneCh := make(chan struct{})

		go func() {
			defer close(doneCh)
			for i := 0; i < bursts; i++ {
				if time.Since(dlStart) >= maxTestDur {
					return
				}
				_ = conn.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
				f, err := readMuxFrame(conn)
				if err != nil {
					errMsg.Store("read: " + err.Error())
					return
				}
				if f.Type == frame.TypeProbeAck {
					rxBytes.Add(int64(len(f.Payload)))
				}
			}
		}()

		for i := 0; i < bursts; i++ {
			if errMsg.Load().(string) != "" || time.Since(dlStart) >= maxTestDur {
				break
			}
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if err := writeMuxFrame(conn, frame.Frame{Type: frame.TypeProbe, Seq: uint32(100 + i), Payload: dlPayload}); err != nil {
				errMsg.Store("write: " + err.Error())
				break
			}
			if (i+1)%waveSize == 0 {
				time.Sleep(15 * time.Millisecond)
			}
		}
		select {
		case <-doneCh:
		case <-time.After(1500 * time.Millisecond):
		}
		return rxBytes.Load(), time.Since(dlStart), errMsg.Load().(string)
	}

	got, dlDur, dlErr := runBurst(chunkSize)
	if got == 0 && chunkSize > 480 {
		// Retry with smaller 480-byte datagrams in case IXP filters large UDP packets.
		got, dlDur, dlErr = runBurst(480)
	}
	if got > 0 && dlDur > 0 {
		res.dlMbps = (float64(got) * 8.0) / (dlDur.Seconds() * 1_000_000.0)
	} else if dlErr != "" {
		res.errText = dlErr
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
