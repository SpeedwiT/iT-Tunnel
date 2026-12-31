package cli

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/frame"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
	"github.com/SpeedwiT/iT-Tunnel/internal/protocol"
)

const DefaultConfigPath = "/etc/ittunnel/config.json"

// Surgical Red & Black ANSI palette (256-color, crisp in Termius / iTerm2 / SSH).
const (
	cReset   = "\033[0m"
	cBold    = "\033[1m"
	cRed     = "\033[38;5;196m" // electric crimson
	cRedMid  = "\033[38;5;160m" // strong red
	cRedDim  = "\033[38;5;88m"  // dark blood border
	cRedBg   = "\033[48;5;52m"  // deep black-red header band
	cBadgeBg = "\033[48;5;124m" // keycap red badge
	cWhite   = "\033[38;5;255m" // crisp white
	cSilver  = "\033[38;5;250m" // soft white
	cGray    = "\033[38;5;244m" // muted slate
	cDark    = "\033[38;5;238m" // subtle rule
)

// boxInner is the exact visible character width inside every box (excluding borders).
const boxInner = 62

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func visibleLen(s string) int {
	return utf8.RuneCountInString(ansiRe.ReplaceAllString(s, ""))
}

func padRight(s string, width int) string {
	l := visibleLen(s)
	if l >= width {
		return s
	}
	return s + strings.Repeat(" ", width-l)
}

func center(s string, width int) string {
	l := visibleLen(s)
	if l >= width {
		return s
	}
	left := (width - l) / 2
	right := width - l - left
	return strings.Repeat(" ", left) + s + strings.Repeat(" ", right)
}

func boxTop() {
	fmt.Printf("  %s╔%s╗%s\n", cRed, strings.Repeat("═", boxInner), cReset)
}

func boxMid() {
	fmt.Printf("  %s╠%s╣%s\n", cRedDim, strings.Repeat("═", boxInner), cReset)
}

func boxSep() {
	fmt.Printf("  %s╟%s╢%s\n", cRedDim, strings.Repeat("─", boxInner), cReset)
}

func boxBot() {
	fmt.Printf("  %s╚%s╝%s\n", cRed, strings.Repeat("═", boxInner), cReset)
}

func boxRow(content string) {
	fmt.Printf("  %s║%s%s%s║%s\n", cRed, cReset, padRight(content, boxInner), cRed, cReset)
}

func boxBand(content string) {
	fmt.Printf("  %s║%s%s%s%s%s║%s\n", cRed, cReset, cRedBg, padRight(content, boxInner), cReset, cRed, cReset)
}

func boxEmpty() {
	boxRow("")
}

func clearScreen() {
	fmt.Print("\033[H\033[2J")
}

func printBanner(version string) {
	boxTop()
	boxEmpty()
	lines := []string{
		"██╗████████╗  ████████╗██╗   ██╗███╗   ██╗███╗   ██╗██╗     ",
		"██║╚══██╔══╝  ╚══██╔══╝██║   ██║████╗  ██║████╗  ██║██║     ",
		"██║   ██║        ██║   ██║   ██║██╔██╗ ██║██╔██╗ ██║██║     ",
		"██║   ██║        ██║   ██║   ██║██║╚██╗██║██║╚██╗██║██║     ",
		"██║   ██║        ██║   ╚██████╔╝██║ ╚████║██║ ╚████║███████╗",
		"╚═╝   ╚═╝        ╚═╝    ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝",
	}
	for i, ln := range lines {
		col := cRed
		if i >= 4 {
			col = cRedMid
		}
		boxRow(center(col+cBold+ln+cReset, boxInner))
	}
	boxEmpty()
	sub := fmt.Sprintf("%s%sSMART LOW-PING AUTO-MESH TUNNEL%s  %s│%s  %s%s%s  %s│%s  %sGO 1.22%s",
		cWhite, cBold, cReset, cRedDim, cReset, cRed, version, cReset, cRedDim, cReset, cGray, cReset)
	boxRow(center(sub, boxInner))
	boxMid()
}

func printStatusBar() {
	cfg, err := config.Load(DefaultConfigPath)
	if err != nil {
		line := fmt.Sprintf("  %s●%s %sSTATUS:%s %sNOT CONFIGURED%s   %s│%s  %s%s%s",
			cRed, cReset, cGray, cReset, cRed+cBold, cReset, cDark, cReset, cGray, DefaultConfigPath, cReset)
		boxBand(line)
		boxMid()
		return
	}
	enabled := 0
	for _, ep := range cfg.Endpoints {
		if ep.Enabled {
			enabled++
		}
	}
	meshTxt := cWhite + cBold + "ON" + cReset
	if !cfg.AutoMesh {
		meshTxt = cRed + "OFF" + cReset
	}
	line := fmt.Sprintf("  %s●%s %sACTIVE%s  %s│%s  ROLE: %s%s%s  %s│%s  MESH: %s  %s│%s  LINKS: %s%d/6%s",
		cRed, cReset, cWhite+cBold, cReset, cRedDim, cReset,
		cRed+cBold, strings.ToUpper(string(cfg.Role)), cReset,
		cRedDim, cReset, meshTxt, cRedDim, cReset, cWhite+cBold, enabled, cReset)
	boxBand(line)
	boxMid()
}

// RunMenu launches the precision-framed Red & Black English terminal wizard for iT Tunnel.
func RunMenu(version string) error {
	r := bufio.NewReader(os.Stdin)
	for {
		clearScreen()
		printBanner(version)
		printStatusBar()

		boxRow(fmt.Sprintf("  %s%sCONTROL PANEL%s", cRed, cBold, cReset))
		boxSep()

		menuItem("1", "Iran Server Setup", "Entry node + share link")
		menuItem("2", "Kharej Client Setup", "Connect via ittunnel://")
		menuItem("3", "List Protocols", "6 smart transport layers")
		menuItem("4", "Config Status", "Endpoints & port forwards")
		menuItem("5", "Self-Benchmark", "Adaptive FEC & Safe-MSS")
		boxSep()
		menuItemExit("0", "Exit", "Close iT Tunnel menu")
		boxBot()

		fmt.Printf("\n  %s▸%s %sSelect option%s %s[0-5]%s %s›%s ", cRed+cBold, cReset, cWhite, cReset, cGray, cReset, cRed, cReset)

		choice, _ := r.ReadString('\n')
		choice = strings.TrimSpace(choice)
		fmt.Println()

		switch choice {
		case "1":
			if err := setupIran(r); err != nil {
				printErrorBox(err.Error())
			}
			pause(r)
		case "2":
			if err := setupKharej(r); err != nil {
				printErrorBox(err.Error())
			}
			pause(r)
		case "3":
			PrintProtocols()
			pause(r)
		case "4":
			showStatus()
			pause(r)
		case "5":
			runBenchMenu()
			pause(r)
		case "0":
			fmt.Printf("  %s[%s■%s] %sSession closed.%s\n\n", cGray, cRed, cGray, cSilver, cReset)
			return nil
		default:
			fmt.Printf("  %s[!] Invalid selection — enter a digit between 0 and 5.%s\n", cRed, cReset)
			time.Sleep(850 * time.Millisecond)
		}
	}
}

func menuItem(key, title, desc string) {
	badge := fmt.Sprintf("%s%s %s %s", cBadgeBg, cWhite+cBold, key, cReset)
	line := fmt.Sprintf("   %s  %s%-22s%s %s│%s  %s%s%s", badge, cWhite+cBold, title, cReset, cRedDim, cReset, cGray, desc, cReset)
	boxRow(line)
}

func menuItemExit(key, title, desc string) {
	badge := fmt.Sprintf("%s %s %s", cDark, key, cReset)
	line := fmt.Sprintf("   %s  %s%-22s%s %s│%s  %s%s%s", badge, cSilver, title, cReset, cDark, cReset, cGray, desc, cReset)
	boxRow(line)
}

func printErrorBox(msg string) {
	boxTop()
	boxBand(fmt.Sprintf("  %s[!] ERROR%s", cWhite+cBold, cReset))
	boxSep()
	for _, chunk := range wrapText(msg, boxInner-4) {
		boxRow(fmt.Sprintf("  %s%s%s", cRed, chunk, cReset))
	}
	boxBot()
}

func pause(r *bufio.Reader) {
	fmt.Printf("\n  %s⏎%s %sPress Enter to return to menu...%s", cRed, cReset, cGray, cReset)
	_, _ = r.ReadString('\n')
}

func wrapText(s string, width int) []string {
	if width <= 0 || len(s) <= width {
		return []string{s}
	}
	words := strings.Fields(s)
	var lines []string
	cur := ""
	for _, w := range words {
		if cur == "" {
			cur = w
		} else if len(cur)+1+len(w) <= width {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func setupIran(r *bufio.Reader) error {
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ IRAN SERVER SETUP%s   %sEntry Node Configuration%s", cWhite+cBold, cReset, cSilver, cReset))
	boxBot()
	fmt.Println()

	fmt.Printf("  %s•%s Public IP or Domain of Iran server: ", cRed, cReset)
	pubHost, _ := r.ReadString('\n')
	pubHost = strings.TrimSpace(pubHost)

	fmt.Printf("  %s•%s Base tunnel port %s[default: 7000]%s: ", cRed, cReset, cGray, cReset)
	portStr, _ := r.ReadString('\n')
	basePort := 7000
	if p, err := strconv.Atoi(strings.TrimSpace(portStr)); err == nil && p > 0 && p < 65000 {
		basePort = p
	}

	fmt.Printf("  %s•%s Port forward %s(listen:target_ip:target_port) [8443:127.0.0.1:8443]%s: ", cRed, cReset, cGray, cReset)
	fwStr, _ := r.ReadString('\n')
	fwStr = strings.TrimSpace(fwStr)
	listenAddr := "0.0.0.0:8443"
	targetAddr := "127.0.0.1:8443"
	if fwStr != "" {
		parts := strings.SplitN(fwStr, ":", 2)
		if len(parts) == 2 {
			listenAddr = "0.0.0.0:" + strings.TrimSpace(parts[0])
			targetAddr = strings.TrimSpace(parts[1])
		}
	}

	cfg, err := config.DefaultConfig(config.RoleIran, "0.0.0.0", basePort)
	if err != nil {
		return err
	}
	cfg.Forwards = []config.Forward{{Listen: listenAddr, Target: targetAddr, Proto: "tcp"}}

	if err := cfg.Save(DefaultConfigPath); err != nil {
		return err
	}
	link, err := cfg.ShareLink(pubHost)
	if err != nil {
		return err
	}

	fmt.Println()
	boxTop()
	boxBand(fmt.Sprintf("  %s[✓] IRAN NODE CONFIGURED%s", cWhite+cBold, cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Config  : %s%s%s", cWhite, DefaultConfigPath, cReset))
	boxRow(fmt.Sprintf("  Forward : %s%s -> %s%s", cSilver, listenAddr, targetAddr, cReset))
	boxRow(fmt.Sprintf("  Start   : %ssudo ittunnel server -c %s%s", cRed, DefaultConfigPath, cReset))
	boxBot()

	fmt.Printf("\n  %s▸ Share link for Kharej server:%s\n\n  %s%s%s\n", cRed+cBold, cReset, cWhite+cBold, link, cReset)
	return nil
}

func setupKharej(r *bufio.Reader) error {
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ KHAREJ CLIENT SETUP%s   %sJoin Auto-Mesh Cluster%s", cWhite+cBold, cReset, cSilver, cReset))
	boxBot()
	fmt.Println()

	fmt.Printf("  %s•%s Paste %sittunnel://%s share link from Iran server:\n  %s›%s ", cRed, cReset, cWhite+cBold, cReset, cRed, cReset)
	link, _ := r.ReadString('\n')
	cfg, err := config.ParseShareLink(strings.TrimSpace(link))
	if err != nil {
		return err
	}
	if err := cfg.Save(DefaultConfigPath); err != nil {
		return err
	}
	fmt.Println()
	boxTop()
	boxBand(fmt.Sprintf("  %s[✓] KHAREJ CLIENT CONFIGURED%s", cWhite+cBold, cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Config    : %s%s%s", cWhite, DefaultConfigPath, cReset))
	boxRow(fmt.Sprintf("  Endpoints : %s%d Auto-Mesh transports loaded%s", cSilver, len(cfg.Endpoints), cReset))
	boxRow(fmt.Sprintf("  Start     : %ssudo ittunnel client -c %s%s", cRed, DefaultConfigPath, cReset))
	boxBot()
	return nil
}

func showStatus() {
	cfg, err := config.Load(DefaultConfigPath)
	if err != nil {
		boxTop()
		boxBand(fmt.Sprintf("  %s▸ CONFIGURATION STATUS%s", cWhite+cBold, cReset))
		boxSep()
		boxRow(fmt.Sprintf("  %s[!] No config found at %s%s", cRed, DefaultConfigPath, cReset))
		boxRow(fmt.Sprintf("  %s    Select [1] Iran Server or [2] Kharej Client.%s", cGray, cReset))
		boxBot()
		return
	}
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ CONFIGURATION STATUS%s   %sROLE: %s%s", cWhite+cBold, cReset, cSilver, strings.ToUpper(string(cfg.Role)), cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Name: %s%s%s  │  Mesh: %v  │  MTU: %d  │  SafeMSS: %d",
		cWhite+cBold, cfg.Name, cReset, cfg.AutoMesh, cfg.MTU, mesh.SafeMSS(cfg.MTU)))
	boxSep()
	for _, ep := range cfg.Endpoints {
		state := cRed + "● ON " + cReset
		if !ep.Enabled {
			state = cDark + "○ OFF" + cReset
		}
		boxRow(fmt.Sprintf("  %s  %-12s  %-26s  %sprio=%d%s", state, ep.Protocol, ep.Address, cGray, ep.Priority, cReset))
	}
	if len(cfg.Forwards) > 0 {
		boxSep()
		for _, fw := range cfg.Forwards {
			boxRow(fmt.Sprintf("  %s→%s %s  ⇒  %s %s(%s)%s", cRed, cReset, fw.Listen, fw.Target, cGray, fw.Proto, cReset))
		}
	}
	boxBot()
}

func runBenchMenu() {
	group := [][]byte{
		[]byte("packet-1-low-ping-data-0123456789"),
		[]byte("packet-2-adaptive-fec-9876543210"),
		[]byte("packet-3-zero-rtt-recovery-abcdef"),
		[]byte("packet-4-ixp-survival-mode-ghijkl"),
	}
	start := time.Now()
	const iters = 10000
	for i := 0; i < iters; i++ {
		parity := frame.ComputeParity(group)
		_ = frame.RecoverMissing(group[:3], parity)
	}
	elapsed := time.Since(start)

	boxTop()
	boxBand(fmt.Sprintf("  %s▸ ADAPTIVE FEC & SAFE-MSS BENCHMARK%s", cWhite+cBold, cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Parity + Recover : %s%d ops in %v%s", cWhite+cBold, iters, elapsed, cReset))
	boxSep()
	for _, loss := range []float64{0.0, 0.03, 0.08, 0.18, 0.30} {
		g := frame.RecommendedGroupSize(loss)
		label := fmt.Sprintf("1 parity / %d data", g)
		if g == 0 {
			label = "disabled (0 overhead)"
		}
		boxRow(fmt.Sprintf("  Loss %s%2.0f%%%s  %s→%s  %-22s  %sMSS=%d%s",
			cRed+cBold, loss*100, cReset, cRedDim, cReset, label, cGray, mesh.SafeMSS(1280), cReset))
	}
	boxBot()
}

// PrintProtocols renders all 6 engineered transports in a crisp, non-wrapping Red & Black table.
func PrintProtocols() {
	shortDesc := map[string]string{
		"hyperbbrx":  "Adaptive XOR FEC + paced UDP for lossy IXPs",
		"quicmasque": "Datagram tunnel + 0-RTT Connection Migration",
		"realitymux": "TLS 1.3 HTTPS-like stealth against DPI/SNI",
		"stealthraw": "TCP_NODELAY + AES-256-GCM (throttled UDP)",
		"ghostdns":   "AES-256-GCM inside DNS Query / TXT packets",
		"icmppulse":  "ICMP Echo pulse + auto UDP-encap fallback",
	}

	boxTop()
	boxBand(fmt.Sprintf("  %s▸ 6 ENGINEERED TRANSPORTS%s   %sAUTO-MESH ORDER%s", cWhite+cBold, cReset, cSilver, cReset))
	boxSep()
	for i, sp := range protocol.All() {
		tier := cWhite + cBold + "PERF" + cReset
		switch sp.Tier {
		case 2:
			tier = cSilver + "STLH" + cReset
		case 3:
			tier = cRed + cBold + "SURV" + cReset
		}
		desc := shortDesc[sp.Name]
		if desc == "" {
			desc = sp.Summary
		}
		header := fmt.Sprintf("  %s%d.%s %s%-12s%s  %s[%s%s%s│%s%-4s%s%s]%s",
			cRed+cBold, i+1, cReset, cWhite+cBold, sp.DisplayName, cReset,
			cRedDim, cReset, tier, cRedDim, cRed, strings.ToUpper(sp.Transport), cRedDim, "", cReset)
		boxRow(header)
		boxRow(fmt.Sprintf("     %s%s%s", cGray, desc, cReset))
		if i < len(protocol.All())-1 {
			boxSep()
		}
	}
	boxBot()
}
