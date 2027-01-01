package cli

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/frame"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
	"github.com/SpeedwiT/iT-Tunnel/internal/protocol"
	"github.com/SpeedwiT/iT-Tunnel/internal/proxy"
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
	cGreen   = "\033[38;5;46m"  // live emerald green (ACTIVE)
	cYellow  = "\033[38;5;220m" // live amber yellow (WAITING)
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
		"██╗████████╗ ████████╗██╗  ██╗███╗  ██╗██╗  ██╗███████╗██╗  ",
		"██║╚══██╔══╝ ╚══██╔══╝██║  ██║████╗ ██║████╗██║██╔════╝██║  ",
		"██║   ██║       ██║   ██║  ██║██╔██╗██║██╔██╗██║█████╗ ██║  ",
		"██║   ██║       ██║   ██║  ██║██║╚████║██║╚████║██╔══╝ ██║  ",
		"██║   ██║       ██║   ╚█████╔╝██║ ╚███║██║ ╚███║███████╗███╗",
		"╚═╝   ╚═╝       ╚═╝    ╚════╝ ╚═╝  ╚══╝╚═╝  ╚══╝╚══════╝╚══╝",
	}
	for i, ln := range lines {
		col := cRed
		if i >= 4 {
			col = cRedMid
		}
		boxRow(center(col+cBold+ln+cReset, boxInner))
	}
	boxEmpty()
	sub := fmt.Sprintf("%s%sSMART LOW-PING AUTO-MESH TUNNEL%s  %s│%s  %s%s%s  %s│%s  %s%sSpeediT%s",
		cWhite, cBold, cReset, cRedDim, cReset, cRed, version, cReset, cRedDim, cReset, cWhite, cBold, cReset)
	boxRow(center(sub, boxInner))
	boxMid()
}

func readTunnelLive(name string) (proxy.LiveState, bool) {
	var st proxy.LiveState
	data, err := os.ReadFile(proxy.LiveStatePathFor(name))
	if err != nil {
		return st, false
	}
	if json.Unmarshal(data, &st) != nil || time.Now().Unix()-st.UpdatedAt > 12 || !st.Running {
		return st, false
	}
	return st, true
}

func printStatusBar() {
	files := listTunnelConfigs()
	if len(files) == 0 {
		line := fmt.Sprintf("  %s●%s %sSTATUS:%s %sNOT CONFIGURED%s   %s│%s  %s%s%s",
			cRed, cReset, cGray, cReset, cRed+cBold, cReset, cDark, cReset, cGray, DefaultConfigPath, cReset)
		boxBand(line)
		boxMid()
		return
	}
	activeCount := 0
	waitingCount := 0
	role := ""
	meshOn := false
	enabledTotal := 0
	for _, f := range files {
		c, err := config.Load(f)
		if err != nil {
			continue
		}
		if role == "" {
			role = strings.ToUpper(string(c.Role))
		}
		if c.AutoMesh {
			meshOn = true
		}
		for _, ep := range c.Endpoints {
			if ep.Enabled {
				enabledTotal++
			}
		}
		if st, ok := readTunnelLive(c.Name); ok {
			if st.Connected > 0 {
				activeCount++
			} else {
				waitingCount++
			}
		}
	}
	stateDot := cRed + "○" + cReset
	stateTxt := cRed + cBold + "OFFLINE" + cReset
	if activeCount > 0 {
		stateDot = cGreen + "●" + cReset
		if len(files) > 1 {
			stateTxt = fmt.Sprintf("%sACTIVE %d/%d%s", cGreen+cBold, activeCount, len(files), cReset)
		} else {
			stateTxt = cGreen + cBold + "ACTIVE" + cReset
		}
	} else if waitingCount > 0 {
		stateDot = cYellow + "◐" + cReset
		stateTxt = cYellow + cBold + "WAITING" + cReset
	}
	meshTxt := cWhite + cBold + "ON" + cReset
	if !meshOn {
		meshTxt = cRed + "OFF" + cReset
	}
	line := fmt.Sprintf("  %s %s  %s│%s  ROLE: %s%s%s  %s│%s  TUNNELS: %s%d%s  %s│%s  MESH: %s",
		stateDot, stateTxt, cRedDim, cReset,
		cRed+cBold, role, cReset,
		cRedDim, cReset, cWhite+cBold, len(files), cReset, cRedDim, cReset, meshTxt)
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
		menuItem("2", "Kharej Client Setup", "Connect via iT-Tunnel://")
		menuItem("3", "Edit Tunnel & Ports", "Status, transports & ports")
		menuItem("4", "Test Server & Link", "Ping, jitter, loss & DL")
		menuItem("5", "Update", "SHA-256 verified update")
		menuItem("6", "Uninstall", "Remove binary & all data")
		boxSep()
		menuItemExit("0", "Exit", "Close iT Tunnel menu")
		boxBot()

		fmt.Printf("\n  %s▸%s %sSelect option%s %s[0-6]%s %s›%s ", cRed+cBold, cReset, cWhite, cReset, cGray, cReset, cRed, cReset)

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
			manageTunnel(r)
		case "4":
			RunDiagnosticsMenu(r, DefaultConfigPath)
		case "5":
			if err := RunUpdater(r, version, false); err != nil {
				printErrorBox(err.Error())
			}
			pause(r)
		case "6":
			if uninstallProject(r) {
				return nil
			}
			pause(r)
		case "0":
			fmt.Printf("  %s[%s■%s] %sSession closed.%s\n\n", cGray, cRed, cGray, cSilver, cReset)
			return nil
		default:
			fmt.Printf("  %s[!] Invalid selection — enter a digit between 0 and 6.%s\n", cRed, cReset)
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

func promptRequired(r *bufio.Reader, label string, validate func(string) error) (string, bool) {
	for {
		fmt.Printf("  %s•%s %s %s(0 = cancel)%s: ", cRed, cReset, label, cGray, cReset)
		val := strings.TrimSpace(readLine(r))
		if val == "0" {
			fmt.Printf("  %sCanceled.%s\n", cGray, cReset)
			return "", false
		}
		if val == "" {
			fmt.Printf("  %s[!] This field is required — please enter a value (or 0 to cancel).%s\n", cRed, cReset)
			continue
		}
		if validate != nil {
			if err := validate(val); err != nil {
				fmt.Printf("  %s[!] %s%s\n", cRed, err.Error(), cReset)
				continue
			}
		}
		return val, true
	}
}

func parseForwardPorts(raw string) ([]config.Forward, error) {
	seen := make(map[int]bool)
	var out []config.Forward
	parts := strings.Split(raw, ",")
	for _, part := range parts {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		p, err := strconv.Atoi(s)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q — enter port numbers only (1-65535), e.g. 8443 or 443,8443,2083", s)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, config.Forward{
			Listen: fmt.Sprintf("0.0.0.0:%d", p),
			Target: fmt.Sprintf("127.0.0.1:%d", p),
			Proto:  "tcp",
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("enter at least one port number (e.g. 8443 or 443,8443,2083)")
	}
	return out, nil
}

func protoDisplayName(name string) string {
	if tr, err := protocol.Get(name); err == nil {
		return tr.Spec().DisplayName
	}
	if name == "" {
		return name
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

func nextTunnelName() string {
	existing := listTunnelConfigs()
	used := make(map[string]bool)
	for _, f := range existing {
		base := strings.TrimSuffix(filepath.Base(f), ".json")
		used[base] = true
		if c, err := config.Load(f); err == nil && c.Name != "" {
			used[c.Name] = true
		}
	}
	for i := 0; i < 64; i++ {
		var b [2]byte
		_, _ = rand.Read(b[:])
		cand := "iT-" + hex.EncodeToString(b[:])
		if !used[cand] {
			return cand
		}
	}
	return fmt.Sprintf("iT-%d", time.Now().Unix()%10000)
}

func isPortInUseByOtherTunnel(port int) (string, bool) {
	pStr := fmt.Sprintf(":%d", port)
	for _, f := range listTunnelConfigs() {
		c, err := config.Load(f)
		if err != nil {
			continue
		}
		for _, ep := range c.Endpoints {
			if ep.Enabled && strings.HasSuffix(ep.Address, pStr) {
				return c.Name, true
			}
		}
		for _, fw := range c.Forwards {
			if strings.HasSuffix(fw.Listen, pStr) {
				return c.Name, true
			}
		}
	}
	return "", false
}

func setupIran(r *bufio.Reader) error {
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ IRAN SERVER SETUP%s   %sEntry Node Configuration%s", cWhite+cBold, cReset, cSilver, cReset))
	boxBot()
	fmt.Println()

	defaultName := nextTunnelName()
	fmt.Printf("  %s•%s Tunnel name %s[Enter = random: %s]%s: ", cRed, cReset, cGray, defaultName, cReset)
	tName := strings.TrimSpace(readLine(r))
	if tName == "" {
		tName = defaultName
	}
	tName = strings.Map(func(ch rune) rune {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			return ch
		}
		return '-'
	}, tName)

	pubHost, ok := promptRequired(r, "Public IP or Domain of Iran server", func(v string) error {
		if strings.ContainsAny(v, " \t/") || len(v) < 3 {
			return fmt.Errorf("invalid IP or domain %q", v)
		}
		return nil
	})
	if !ok {
		return nil
	}

	basePort := 7000
	for {
		fmt.Printf("  %s•%s Base tunnel port %s[default: 7000, 0 = cancel]%s: ", cRed, cReset, cGray, cReset)
		portStr := strings.TrimSpace(readLine(r))
		if portStr == "0" {
			fmt.Printf("  %sCanceled.%s\n", cGray, cReset)
			return nil
		}
		if portStr == "" {
			break
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p >= 65000 {
			fmt.Printf("  %s[!] Enter a valid port between 1 and 64999.%s\n", cRed, cReset)
			continue
		}
		basePort = p
		break
	}

	var forwards []config.Forward
	for {
		fmt.Printf("  %s•%s Forward port(s) %s(e.g. 8443 or 443,8443, 0 = cancel)%s: ", cRed, cReset, cGray, cReset)
		fwStr := strings.TrimSpace(readLine(r))
		if fwStr == "0" {
			fmt.Printf("  %sCanceled.%s\n", cGray, cReset)
			return nil
		}
		if fwStr == "" {
			fmt.Printf("  %s[!] Enter at least one port number (e.g. 8443).%s\n", cRed, cReset)
			continue
		}
		parsed, err := parseForwardPorts(fwStr)
		if err != nil {
			fmt.Printf("  %s[!] %s%s\n", cRed, err.Error(), cReset)
			continue
		}
		conflict := ""
		for _, fw := range parsed {
			if idx := strings.LastIndex(fw.Listen, ":"); idx != -1 {
				if p, e := strconv.Atoi(fw.Listen[idx+1:]); e == nil {
					if owner, busy := isPortInUseByOtherTunnel(p); busy {
						conflict = fmt.Sprintf("port %d is already used by tunnel %q", p, owner)
						break
					}
				}
			}
		}
		if conflict != "" {
			fmt.Printf("  %s[!] %s%s\n", cRed, conflict, cReset)
			continue
		}
		forwards = parsed
		break
	}

	cfg, err := config.DefaultConfig(config.RoleIran, "0.0.0.0", basePort)
	if err != nil {
		return err
	}
	cfg.Name = tName
	cfg.Forwards = forwards

	// Single-protocol selector with smart live readiness badges
	fmt.Println()
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ SELECT PROTOCOL%s   %sLIVE READINESS CHECK%s", cWhite+cBold, cReset, cSilver, cReset))
	boxSep()
	protoHint := map[string]string{
		"icmppulse":     "ICMP Raw Echo (DPI-proof)",
		"espraw":        "ESP  Raw ip4:50 (Fast★)",
		"titanl3":       "Dual ESP+ICMP Active-Active",
		"emergencycore": "Emergency AH+SCTP 480B",
	}
	for i, ep := range cfg.Endpoints {
		badge := cGreen + cBold + "READY" + cReset
		if ep.Protocol == "icmppulse" {
			if pc, e := net.ListenPacket("ip4:icmp", "0.0.0.0"); e == nil {
				_ = pc.Close()
				badge = cGreen + cBold + "RAW★ " + cReset
			} else {
				badge = cYellow + "UDP  " + cReset
			}
		} else if ep.Protocol == "espraw" {
			if pc, e := net.ListenPacket("ip4:50", "0.0.0.0"); e == nil {
				_ = pc.Close()
				badge = cGreen + cBold + "ESP★ " + cReset
			} else {
				badge = cYellow + "UDP  " + cReset
			}
		} else if ep.Protocol == "titanl3" {
			if pc, e := net.ListenPacket("ip4:50", "0.0.0.0"); e == nil {
				_ = pc.Close()
				badge = cGreen + cBold + "4xL3★" + cReset
			} else {
				badge = cYellow + "UDP  " + cReset
			}
		} else if ep.Protocol == "emergencycore" {
			if pc, e := net.ListenPacket("ip4:51", "0.0.0.0"); e == nil {
				_ = pc.Close()
				badge = cGreen + cBold + "EMG★ " + cReset
			} else {
				badge = cYellow + "UDP  " + cReset
			}
		} else if idx := strings.LastIndex(ep.Address, ":"); idx != -1 {
			if p, pe := strconv.Atoi(ep.Address[idx+1:]); pe == nil {
				if _, busy := isPortInUseByOtherTunnel(p); busy {
					badge = cRed + "BUSY " + cReset
				}
			}
		}
		boxRow(fmt.Sprintf("  %s[%d]%s %s%-12s%s [%s] %s%s%s", cRed+cBold, i+1, cReset, cWhite+cBold, protoDisplayName(ep.Protocol), cReset, badge, cGray, protoHint[ep.Protocol], cReset))
	}
	boxBot()

	chosenName := ""
	for {
		fmt.Printf("\n  %s▸%s Select protocol %s[1-%d, 0 = cancel]%s: ", cRed+cBold, cReset, cGray, len(cfg.Endpoints), cReset)
		psel := strings.TrimSpace(readLine(r))
		if psel == "0" {
			fmt.Printf("  %sCanceled.%s\n", cGray, cReset)
			return nil
		}
		n, e := strconv.Atoi(psel)
		if e != nil || n < 1 || n > len(cfg.Endpoints) {
			fmt.Printf("  %s[!] Enter exactly one number between 1 and %d.%s\n", cRed, len(cfg.Endpoints), cReset)
			continue
		}
		// Reject if that protocol's port is already occupied by another tunnel
		chosenEp := cfg.Endpoints[n-1]
		if idx := strings.LastIndex(chosenEp.Address, ":"); idx != -1 {
			if p, pe := strconv.Atoi(chosenEp.Address[idx+1:]); pe == nil {
				if owner, busy := isPortInUseByOtherTunnel(p); busy {
					fmt.Printf("  %s[!] Port %d (%s) is already used by tunnel %q. Choose another protocol or base port.%s\n",
						cRed, p, protoDisplayName(chosenEp.Protocol), owner, cReset)
					continue
				}
			}
		}
		for i := range cfg.Endpoints {
			cfg.Endpoints[i].Enabled = (i == n-1)
		}
		chosenName = protoDisplayName(chosenEp.Protocol)
		cfg.AutoMesh = false
		break
	}

	savePath := DefaultConfigPath
	if tName != "main" {
		savePath = filepath.Join(filepath.Dir(DefaultConfigPath), tName+".json")
	}
	if err := cfg.Save(savePath); err != nil {
		return err
	}
	link, err := cfg.ShareLink(pubHost)
	if err != nil {
		return err
	}

	portSummary := make([]string, 0, len(forwards))
	for _, fw := range forwards {
		if idx := strings.LastIndex(fw.Listen, ":"); idx != -1 {
			portSummary = append(portSummary, fw.Listen[idx+1:])
		}
	}

	svcStatus := cGreen + cBold + "RUNNING & ENABLED (systemd)" + cReset
	var svcErr error
	if savePath == DefaultConfigPath {
		svcErr = InstallAndStartService("server")
	} else {
		svcErr = InstallAndStartNamedService(tName, "server", savePath)
	}
	if svcErr != nil {
		svcStatus = cRed + trimStr(svcErr.Error(), 44) + cReset
	}

	fmt.Println()
	boxTop()
	boxBand(fmt.Sprintf("  %s[✓] IRAN NODE CONFIGURED%s   %s(%s)%s", cWhite+cBold, cReset, cSilver, tName, cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Config   : %s%s%s", cWhite, savePath, cReset))
	boxRow(fmt.Sprintf("  Protocol : %s%s%s", cWhite+cBold, chosenName, cReset))
	boxRow(fmt.Sprintf("  Forwards : %s%s%s %s(auto 0.0.0.0 -> 127.0.0.1)%s", cSilver, strings.Join(portSummary, ", "), cReset, cGray, cReset))
	boxRow(fmt.Sprintf("  Service  : %s", svcStatus))
	boxBot()

	fmt.Printf("\n  %s▸ Share Link (copy & paste on Kharej server):%s\n\n", cRed+cBold, cReset)
	fmt.Printf("  %s%s%s\n", cWhite+cBold, link, cReset)
	return nil
}

func setupKharej(r *bufio.Reader) error {
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ KHAREJ CLIENT SETUP%s   %sJoin Auto-Mesh Cluster%s", cWhite+cBold, cReset, cSilver, cReset))
	boxBot()
	fmt.Println()

	var cfg *config.Config
	for {
		fmt.Printf("  %s•%s Paste %siT-Tunnel://%s share link %s(0 = cancel)%s:\n  %s›%s ", cRed, cReset, cWhite+cBold, cReset, cGray, cReset, cRed, cReset)
		link := strings.TrimSpace(readLine(r))
		if link == "0" {
			fmt.Printf("  %sCanceled.%s\n", cGray, cReset)
			return nil
		}
		if link == "" {
			fmt.Printf("  %s[!] Share link is required — paste an iT-Tunnel:// link or enter 0 to cancel.%s\n", cRed, cReset)
			continue
		}
		parsed, err := config.ParseShareLink(link)
		if err != nil {
			fmt.Printf("  %s[!] Invalid share link: %s%s\n", cRed, err.Error(), cReset)
			continue
		}
		cfg = parsed
		break
	}
	if err := cfg.Save(DefaultConfigPath); err != nil {
		return err
	}
	svcStatus := cGreen + cBold + "RUNNING & ENABLED (systemd)" + cReset
	if svcErr := InstallAndStartService("client"); svcErr != nil {
		svcStatus = cRed + trimStr(svcErr.Error(), 44) + cReset
	}

	fmt.Println()
	boxTop()
	boxBand(fmt.Sprintf("  %s[✓] KHAREJ CLIENT CONFIGURED%s", cWhite+cBold, cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Config    : %s%s%s", cWhite, DefaultConfigPath, cReset))
	boxRow(fmt.Sprintf("  Service   : %s", svcStatus))
	boxRow(fmt.Sprintf("  Logs      : %sjournalctl -u ittunnel -f%s", cGray, cReset))
	boxBot()
	return nil
}

func showStatus() {
	files := listTunnelConfigs()
	if len(files) == 0 {
		boxTop()
		boxBand(fmt.Sprintf("  %s▸ CONFIGURATION STATUS%s", cWhite+cBold, cReset))
		boxSep()
		boxRow(fmt.Sprintf("  %s[!] No tunnel configs found.%s", cRed, cReset))
		boxRow(fmt.Sprintf("  %s    Select [1] Iran Server or [2] Kharej Client.%s", cGray, cReset))
		boxBot()
		return
	}
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ ALL TUNNELS STATUS%s   %sTOTAL: %d%s", cWhite+cBold, cReset, cSilver, len(files), cReset))
	boxSep()
	for i, f := range files {
		c, err := config.Load(f)
		if err != nil {
			continue
		}
		live, liveFresh := readTunnelLive(c.Name)
		state := cRed + "○ OFFLINE" + cReset
		pingTxt := cGray + "ping: --" + cReset
		if liveFresh && live.Connected > 0 {
			state = cGreen + cBold + "● ACTIVE " + cReset
			if live.RTTMS > 0 {
				pCol := cGreen + cBold
				if live.RTTMS >= 180 {
					pCol = cRed + cBold
				} else if live.RTTMS >= 90 {
					pCol = cYellow + cBold
				}
				pingTxt = fmt.Sprintf("ping: %s%dms%s", pCol, live.RTTMS, cReset)
			} else {
				pingTxt = fmt.Sprintf("ping: %sconnected%s", cGreen, cReset)
			}
		} else if liveFresh {
			state = cYellow + cBold + "◐ WAITING" + cReset
			pingTxt = cYellow + "waiting peer" + cReset
		}
		protoName := "-"
		addr := "-"
		for _, ep := range c.Endpoints {
			if ep.Enabled {
				protoName = protoDisplayName(ep.Protocol)
				addr = ep.Address
				break
			}
		}
		boxRow(fmt.Sprintf("  %s[%d]%s %s  %s%-10s%s  %s", cRed+cBold, i+1, cReset, state, cWhite+cBold, c.Name, cReset, pingTxt))
		boxRow(fmt.Sprintf("      %s%s%s  %s%s%s  %s(%d fw)%s", cWhite, protoName, cReset, cGray, addr, cReset, cSilver, len(c.Forwards), cReset))
		if i < len(files)-1 {
			boxSep()
		}
	}
	boxBot()
}

func _unusedOldShowStatus() {
	cfg, err := config.Load(DefaultConfigPath)
	if err != nil {
		return
	}
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ CONFIGURATION STATUS%s   %sROLE: %s%s", cWhite+cBold, cReset, cSilver, strings.ToUpper(string(cfg.Role)), cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Name: %s%s%s  │  Mesh: %v  │  MTU: %d  │  SafeMSS: %d",
		cWhite+cBold, cfg.Name, cReset, cfg.AutoMesh, cfg.MTU, mesh.SafeMSS(cfg.MTU)))
	boxSep()
	var live proxy.LiveState
	liveFresh := false
	if data, rerr := os.ReadFile(proxy.LiveStatePath); rerr == nil {
		if json.Unmarshal(data, &live) == nil && time.Now().Unix()-live.UpdatedAt <= 12 && live.Running {
			liveFresh = true
		}
	}
	shown := 0
	for _, ep := range cfg.Endpoints {
		if !ep.Enabled {
			continue
		}
		shown++
		state := cRed + "○ OFF" + cReset
		pingTxt := cGray + "ping: --" + cReset
		if liveFresh && live.Connected > 0 {
			state = cGreen + cBold + "● ON " + cReset
			if live.RTTMS > 0 {
				pCol := cGreen + cBold
				if live.RTTMS >= 180 {
					pCol = cRed + cBold
				} else if live.RTTMS >= 90 {
					pCol = cYellow + cBold
				}
				pingTxt = fmt.Sprintf("ping: %s%dms%s", pCol, live.RTTMS, cReset)
			} else {
				pingTxt = fmt.Sprintf("ping: %sactive%s", cGreen, cReset)
			}
		} else if liveFresh {
			state = cYellow + cBold + "◐ WAIT" + cReset
			pingTxt = cYellow + "waiting peer" + cReset
		}
		boxRow(fmt.Sprintf("  %s  %s%-12s%s  %-18s  %s", state, cWhite+cBold, protoDisplayName(ep.Protocol), cReset, ep.Address, pingTxt))
	}
	if shown == 0 {
		boxRow(fmt.Sprintf("  %s(no active protocol selected)%s", cGray, cReset))
	}
	if len(cfg.Forwards) > 0 {
		boxSep()
		for _, fw := range cfg.Forwards {
			boxRow(fmt.Sprintf("  %s→%s %s  ⇒  %s %s(%s)%s", cRed, cReset, fw.Listen, fw.Target, cGray, fw.Proto, cReset))
		}
	}
	boxBot()
}

func pickTunnelConfig(r *bufio.Reader) (string, *config.Config, bool) {
	files := listTunnelConfigs()
	if len(files) == 0 {
		printErrorBox("No tunnel config found. Create one via [1] or [2] first.")
		pause(r)
		return "", nil, false
	}
	if len(files) == 1 {
		c, err := config.Load(files[0])
		if err != nil {
			printErrorBox(err.Error())
			pause(r)
			return "", nil, false
		}
		return files[0], c, true
	}
	clearScreen()
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ SELECT TUNNEL%s   %s%d CONFIGURED%s", cWhite+cBold, cReset, cSilver, len(files), cReset))
	boxSep()
	for i, f := range files {
		c, err := config.Load(f)
		if err != nil {
			boxRow(fmt.Sprintf("  %s[%d]%s %s (invalid config)", cRed+cBold, i+1, cReset, filepath.Base(f)))
			continue
		}
		st, ok := readTunnelLive(c.Name)
		badge := cRed + "○ OFF " + cReset
		pingTxt := "--"
		if ok && st.Connected > 0 {
			badge = cGreen + cBold + "● UP  " + cReset
			if st.RTTMS > 0 {
				pingTxt = fmt.Sprintf("%dms", st.RTTMS)
			}
		} else if ok {
			badge = cYellow + cBold + "◐ WAIT" + cReset
		}
		proto := ""
		for _, ep := range c.Endpoints {
			if ep.Enabled {
				proto = protoDisplayName(ep.Protocol)
				break
			}
		}
		port := ""
		if len(c.Forwards) > 0 {
			if idx := strings.LastIndex(c.Forwards[0].Listen, ":"); idx != -1 {
				port = ":" + c.Forwards[0].Listen[idx+1:]
			}
		}
		boxRow(fmt.Sprintf("  %s[%d]%s %s %-9s %-14s %-6s %s%s%s",
			cRed+cBold, i+1, cReset, badge, c.Name, proto, port, cGreen+cBold, pingTxt, cReset))
	}
	boxSep()
	menuItemExit("0", "Back", "Return to main menu")
	boxBot()
	fmt.Printf("\n  %s▸%s %sSelect tunnel%s %s[1-%d, 0=back]%s %s›%s ",
		cRed+cBold, cReset, cWhite, cReset, cGray, len(files), cReset, cRed, cReset)
	sel := strings.TrimSpace(readLine(r))
	if sel == "0" || sel == "" {
		return "", nil, false
	}
	n, err := strconv.Atoi(sel)
	if err != nil || n < 1 || n > len(files) {
		return "", nil, false
	}
	c, err := config.Load(files[n-1])
	if err != nil {
		printErrorBox(err.Error())
		pause(r)
		return "", nil, false
	}
	return files[n-1], c, true
}

func saveAndReloadTunnel(cfgPath string, cfg *config.Config) error {
	if err := cfg.Save(cfgPath); err != nil {
		return err
	}
	role := "server"
	if cfg.Role == config.RoleKharej {
		role = "client"
	}
	if cfgPath == DefaultConfigPath {
		return InstallAndStartService(role)
	}
	name := strings.TrimSuffix(filepath.Base(cfgPath), ".json")
	return InstallAndStartNamedService(name, role, cfgPath)
}

func manageTunnel(r *bufio.Reader) {
	cfgPath, cfg, ok := pickTunnelConfig(r)
	if !ok {
		return
	}
	for {
		if reloaded, err := config.Load(cfgPath); err == nil {
			cfg = reloaded
		} else {
			return
		}
		clearScreen()
		boxTop()
		boxBand(fmt.Sprintf("  %s▸ MANAGE TUNNEL: %s%s   %s%s%s", cWhite+cBold, cfg.Name, cReset, cSilver, strings.ToUpper(string(cfg.Role)), cReset))
		boxSep()
		boxRow(fmt.Sprintf("  File: %s%s%s", cGray, filepath.Base(cfgPath), cReset))
		boxRow(fmt.Sprintf("  Mesh: %s%v%s  │  MTU: %s%d%s  │  Forwards: %s%d%s",
			cWhite, cfg.AutoMesh, cReset,
			cWhite, cfg.MTU, cReset,
			cWhite, len(cfg.Forwards), cReset))
		boxSep()
		menuItem("1", "Config Status", "All tunnels & live pings")
		menuItem("2", "Manage Transports", "Toggle, port, prio, domain")
		menuItem("3", "Manage Port Forwards", "Add, edit, or delete ports")
		menuItem("4", "Edit Tunnel Settings", "Auto-Mesh, MTU, probe ms")
		menuItem("5", "Delete Tunnel Config", "Remove config & service")
		boxSep()
		menuItemExit("0", "Back", "Return to main menu")
		boxBot()

		fmt.Printf("\n  %s▸%s %sSelect option%s %s[0-5]%s %s›%s ", cRed+cBold, cReset, cWhite, cReset, cGray, cReset, cRed, cReset)
		ch, _ := r.ReadString('\n')
		ch = strings.TrimSpace(ch)
		fmt.Println()

		switch ch {
		case "1":
			showStatus()
			pause(r)
		case "2":
			manageTransports(r, cfgPath, cfg)
		case "3":
			manageForwards(r, cfgPath, cfg)
		case "4":
			editTunnelSettings(r, cfgPath, cfg)
			pause(r)
		case "5":
			if deleteTunnelConfig(r) {
				pause(r)
				return
			}
			pause(r)
		case "0":
			return
		default:
			fmt.Printf("  %s[!] Invalid option — enter 0-5.%s\n", cRed, cReset)
			time.Sleep(700 * time.Millisecond)
		}
	}
}

func manageTransports(r *bufio.Reader, cfgPath string, cfg *config.Config) {
	for {
		clearScreen()
		boxTop()
		boxBand(fmt.Sprintf("  %s▸ MANAGE TRANSPORTS%s   %sSELECT TO EDIT OR TOGGLE%s", cWhite+cBold, cReset, cSilver, cReset))
		boxSep()
		for i, ep := range cfg.Endpoints {
			state := cRed + "● ON " + cReset
			if !ep.Enabled {
				state = cDark + "○ OFF" + cReset
			}
			boxRow(fmt.Sprintf("  %s[%d]%s %s  %s%-12s%s  %-21s %sp=%d%s",
				cRed+cBold, i+1, cReset, state, cWhite+cBold, protoDisplayName(ep.Protocol), cReset, ep.Address, cGray, ep.Priority, cReset))
		}
		boxSep()
		menuItemExit("0", "Back", "Return to Manage Tunnel")
		boxBot()

		fmt.Printf("\n  %s▸%s Select transport %s[1-%d, 0=back]%s %s›%s ", cRed+cBold, cReset, cGray, len(cfg.Endpoints), cReset, cRed, cReset)
		in, _ := r.ReadString('\n')
		in = strings.TrimSpace(in)
		if in == "0" || in == "" {
			return
		}
		idx, err := strconv.Atoi(in)
		if err != nil || idx < 1 || idx > len(cfg.Endpoints) {
			fmt.Printf("  %s[!] Invalid index.%s\n", cRed, cReset)
			time.Sleep(600 * time.Millisecond)
			continue
		}
		ep := &cfg.Endpoints[idx-1]
		fmt.Println()
		boxTop()
		boxBand(fmt.Sprintf("  %s▸ EDIT: %s%s", cWhite+cBold, strings.ToUpper(ep.Protocol), cReset))
		boxSep()
		boxRow(fmt.Sprintf("  Address  : %s%s%s", cWhite, ep.Address, cReset))
		boxRow(fmt.Sprintf("  Enabled  : %v  │  Priority: %d  │  Domain: %s", ep.Enabled, ep.Priority, ep.Domain))
		boxSep()
		menuItem("1", "Toggle ON / OFF", "Enable or disable transport")
		menuItem("2", "Edit Address / Port", "Change host:port binding")
		menuItem("3", "Edit Priority", "Lower value = higher pref")
		menuItem("4", "Edit Domain / SNI", "Reality-Mux / Ghost-DNS")
		menuItem("5", "Delete Transport", "Remove from config")
		boxSep()
		menuItemExit("0", "Cancel", "Keep unchanged")
		boxBot()

		fmt.Printf("\n  %s▸%s Action %s[0-5]%s %s›%s ", cRed+cBold, cReset, cGray, cReset, cRed, cReset)
		act, _ := r.ReadString('\n')
		act = strings.TrimSpace(act)
		switch act {
		case "1":
			ep.Enabled = !ep.Enabled
		case "2":
			fmt.Printf("  New address (host:port) [%s]: ", ep.Address)
			v, _ := r.ReadString('\n')
			v = strings.TrimSpace(v)
			if v != "" {
				ep.Address = v
			}
		case "3":
			fmt.Printf("  New priority (1-99) [%d]: ", ep.Priority)
			v, _ := r.ReadString('\n')
			if p, e := strconv.Atoi(strings.TrimSpace(v)); e == nil && p >= 1 && p <= 99 {
				ep.Priority = p
			}
		case "4":
			fmt.Printf("  New domain/SNI [%s]: ", ep.Domain)
			v, _ := r.ReadString('\n')
			ep.Domain = strings.TrimSpace(v)
		case "5":
			if len(cfg.Endpoints) <= 1 {
				printErrorBox("Cannot delete the last remaining transport.")
				pause(r)
				continue
			}
			cfg.Endpoints = append(cfg.Endpoints[:idx-1], cfg.Endpoints[idx:]...)
		case "0", "":
			continue
		default:
			continue
		}
		if err := saveAndReloadTunnel(cfgPath, cfg); err != nil {
			printErrorBox(err.Error())
		} else {
			fmt.Printf("  %s[✓] Transport updated & service reloaded.%s\n", cRed+cBold, cReset)
		}
		pause(r)
	}
}

func manageForwards(r *bufio.Reader, cfgPath string, cfg *config.Config) {
	for {
		clearScreen()
		boxTop()
		boxBand(fmt.Sprintf("  %s▸ MANAGE PORT FORWARDS%s   %sADD • EDIT • DELETE%s", cWhite+cBold, cReset, cSilver, cReset))
		boxSep()
		if len(cfg.Forwards) == 0 {
			boxRow(fmt.Sprintf("  %s(no port forwards configured)%s", cGray, cReset))
		} else {
			for i, fw := range cfg.Forwards {
				boxRow(fmt.Sprintf("  %s[%d]%s %s  %s→%s  %s %s(%s)%s",
					cRed+cBold, i+1, cReset, fw.Listen, cRed, cReset, fw.Target, cGray, fw.Proto, cReset))
			}
		}
		boxSep()
		menuItem("A", "Add Port Forward", "New listen -> target rule")
		menuItem("E", "Edit Port Forward", "Modify an existing rule")
		menuItem("D", "Delete Port Forward", "Remove a forward rule")
		boxSep()
		menuItemExit("0", "Back", "Return to Manage Tunnel")
		boxBot()

		fmt.Printf("\n  %s▸%s Action %s[A/E/D/0]%s %s›%s ", cRed+cBold, cReset, cGray, cReset, cRed, cReset)
		act := strings.ToUpper(strings.TrimSpace(readLine(r)))
		switch act {
		case "A":
			raw, ok := promptRequired(r, "Port(s) to forward (e.g. 8443 or 443,8443,2083)", func(v string) error {
				_, err := parseForwardPorts(v)
				return err
			})
			if !ok {
				pause(r)
				continue
			}
			added, _ := parseForwardPorts(raw)
			cfg.Forwards = append(cfg.Forwards, added...)
			if err := saveAndReloadTunnel(cfgPath, cfg); err != nil {
				printErrorBox(err.Error())
			} else {
				fmt.Printf("  %s[✓] Added %d port forward(s) & reloaded service.%s\n", cRed+cBold, len(added), cReset)
			}
			pause(r)
		case "E":
			if len(cfg.Forwards) == 0 {
				continue
			}
			fmt.Printf("  Rule number to edit [1-%d]: ", len(cfg.Forwards))
			idx, err := strconv.Atoi(strings.TrimSpace(readLine(r)))
			if err != nil || idx < 1 || idx > len(cfg.Forwards) {
				continue
			}
			fw := &cfg.Forwards[idx-1]
			newPort, ok := promptRequired(r, "New port number (1-65535)", func(v string) error {
				p, e := strconv.Atoi(v)
				if e != nil || p < 1 || p > 65535 {
					return fmt.Errorf("enter a valid port number (1-65535)")
				}
				return nil
			})
			if !ok {
				pause(r)
				continue
			}
			fw.Listen = "0.0.0.0:" + newPort
			fw.Target = "127.0.0.1:" + newPort
			if err := saveAndReloadTunnel(cfgPath, cfg); err != nil {
				printErrorBox(err.Error())
			} else {
				fmt.Printf("  %s[✓] Port forward updated to %s -> %s & reloaded.%s\n", cRed+cBold, fw.Listen, fw.Target, cReset)
			}
			pause(r)
		case "D":
			if len(cfg.Forwards) == 0 {
				continue
			}
			fmt.Printf("  Rule number to delete [1-%d]: ", len(cfg.Forwards))
			idx, err := strconv.Atoi(strings.TrimSpace(readLine(r)))
			if err != nil || idx < 1 || idx > len(cfg.Forwards) {
				continue
			}
			cfg.Forwards = append(cfg.Forwards[:idx-1], cfg.Forwards[idx:]...)
			if err := saveAndReloadTunnel(cfgPath, cfg); err != nil {
				printErrorBox(err.Error())
			} else {
				fmt.Printf("  %s[✓] Port forward deleted & reloaded.%s\n", cRed+cBold, cReset)
			}
			pause(r)
		case "0", "":
			return
		}
	}
}

func editTunnelSettings(r *bufio.Reader, cfgPath string, cfg *config.Config) {
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ EDIT TUNNEL SETTINGS%s", cWhite+cBold, cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Name: %s  │  Auto-Mesh: %v  │  MTU: %d  │  Probe: %dms", cfg.Name, cfg.AutoMesh, cfg.MTU, cfg.ProbeMS))
	boxBot()
	fmt.Println()
	fmt.Printf("  Tunnel name [%s]: ", cfg.Name)
	if v := strings.TrimSpace(readLine(r)); v != "" {
		cfg.Name = v
	}
	fmt.Printf("  Auto-Mesh failover (on/off) [%v]: ", cfg.AutoMesh)
	switch strings.ToLower(strings.TrimSpace(readLine(r))) {
	case "on", "true", "1", "yes":
		cfg.AutoMesh = true
	case "off", "false", "0", "no":
		cfg.AutoMesh = false
	}
	fmt.Printf("  Path MTU (576-1500) [%d]: ", cfg.MTU)
	if v, err := strconv.Atoi(strings.TrimSpace(readLine(r))); err == nil && v >= 576 && v <= 1500 {
		cfg.MTU = v
	}
	fmt.Printf("  Probe interval ms (500-10000) [%d]: ", cfg.ProbeMS)
	if v, err := strconv.Atoi(strings.TrimSpace(readLine(r))); err == nil && v >= 500 && v <= 10000 {
		cfg.ProbeMS = v
	}
	if err := saveAndReloadTunnel(cfgPath, cfg); err != nil {
		printErrorBox(err.Error())
	} else {
		fmt.Printf("\n  %s[✓] Tunnel settings saved & reloaded (SafeMSS=%d).%s\n", cRed+cBold, mesh.SafeMSS(cfg.MTU), cReset)
	}
}

func listTunnelConfigs() []string {
	dir := filepath.Dir(DefaultConfigPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if _, serr := os.Stat(DefaultConfigPath); serr == nil {
			return []string{DefaultConfigPath}
		}
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

func deleteTunnelConfig(r *bufio.Reader) bool {
	files := listTunnelConfigs()
	if len(files) == 0 {
		boxTop()
		boxBand(fmt.Sprintf("  %s▸ DELETE TUNNEL%s", cWhite+cBold, cReset))
		boxSep()
		boxRow(fmt.Sprintf("  %sNo tunnel configurations found.%s", cGray, cReset))
		boxBot()
		return false
	}

	boxTop()
	boxBand(fmt.Sprintf("  %s▸ DELETE TUNNEL%s   %sSELECT BY NUMBER%s", cWhite+cBold, cReset, cSilver, cReset))
	boxSep()
	for i, f := range files {
		summary := filepath.Base(f)
		if c, err := config.Load(f); err == nil {
			summary = fmt.Sprintf("%-10s  %s │ %d links │ %d fw", c.Name, strings.ToUpper(string(c.Role)), len(c.Endpoints), len(c.Forwards))
		}
		boxRow(fmt.Sprintf("  %s[%d]%s %s%s%s", cRed+cBold, i+1, cReset, cWhite, summary, cReset))
	}
	boxSep()
	menuItemExit("0", "Cancel", "Keep all tunnels")
	boxBot()

	fmt.Printf("\n  %s▸%s Select tunnel number to delete %s[1-%d, 0=cancel]%s: ", cRed+cBold, cReset, cGray, len(files), cReset)
	sel := strings.TrimSpace(readLine(r))
	if sel == "0" || sel == "" {
		fmt.Printf("  %sCanceled.%s\n", cGray, cReset)
		return false
	}
	idx, err := strconv.Atoi(sel)
	if err != nil || idx < 1 || idx > len(files) {
		fmt.Printf("  %s[!] Invalid tunnel number.%s\n", cRed, cReset)
		return false
	}
	target := files[idx-1]

	fmt.Printf("\n  %s▸%s Delete %s%s%s? Confirm %s[y/N]%s: ", cRed+cBold, cReset, cWhite+cBold, filepath.Base(target), cReset, cRed+cBold, cReset)
	ans := strings.ToLower(strings.TrimSpace(readLine(r)))
	if ans != "y" && ans != "yes" {
		fmt.Printf("  %sCanceled — configuration kept intact.%s\n", cGray, cReset)
		return false
	}
	if err := os.Remove(target); err != nil {
		printErrorBox(err.Error())
		return false
	}
	if target == DefaultConfigPath {
		StopAndRemoveService()
		_ = os.Remove(proxy.LiveStatePath)
	} else {
		name := strings.TrimSuffix(filepath.Base(target), ".json")
		StopAndRemoveNamedService(name)
		_ = os.Remove(proxy.LiveStatePathFor(name))
	}
	fmt.Printf("  %s[✓] Tunnel deleted successfully.%s\n", cRed+cBold, cReset)
	return true
}

func uninstallProject(r *bufio.Reader) bool {
	boxTop()
	boxBand(fmt.Sprintf("  %s[!] UNINSTALL iT TUNNEL%s   %sFULL REMOVAL%s", cWhite+cBold, cReset, cSilver, cReset))
	boxSep()
	boxRow(fmt.Sprintf("  %sThis will permanently remove:%s", cWhite, cReset))
	boxRow(fmt.Sprintf("    %s•%s All configs  (%s/etc/ittunnel%s)", cRed, cReset, cGray, cReset))
	boxRow(fmt.Sprintf("    %s•%s Live state   (%s/tmp/ittunnel.state%s)", cRed, cReset, cGray, cReset))
	boxRow(fmt.Sprintf("    %s•%s Binary       (%s/usr/local/bin/ittunnel%s)", cRed, cReset, cGray, cReset))
	boxBot()

	fmt.Printf("\n  %s▸%s Uninstall entire iT Tunnel project? %s[y/N]%s: ", cRed+cBold, cReset, cWhite+cBold, cReset)
	ans := strings.ToLower(strings.TrimSpace(readLine(r)))
	if ans != "y" && ans != "yes" {
		fmt.Printf("  %sCanceled — iT Tunnel kept intact.%s\n", cGray, cReset)
		return false
	}

	StopAndRemoveService()
	_ = os.RemoveAll(filepath.Dir(DefaultConfigPath))
	_ = os.Remove(proxy.LiveStatePath)

	exePath, err := os.Executable()
	if err == nil {
		if real, rerr := filepath.EvalSymlinks(exePath); rerr == nil {
			exePath = real
		}
		_ = os.Remove(exePath)
	}
	_ = os.Remove("/usr/local/bin/ittunnel")

	fmt.Printf("\n  %s[✓] iT Tunnel completely uninstalled from this server.%s\n\n", cRed+cBold, cReset)
	return true
}

func readLine(r *bufio.Reader) string {
	s, _ := r.ReadString('\n')
	return s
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

// PrintProtocols renders all 4 verified live transports in a crisp Red & Black table.
func PrintProtocols() {
	shortDesc := map[string]string{
		"icmppulse":     "Raw ICMP Echo (ip4:icmp) survival tunnel",
		"espraw":        "Raw IPsec ESP (ip4:50) low-jitter tunnel",
		"titanl3":       "Active-Active ESP+ICMP dual-channel bonding",
		"emergencycore": "Emergency AH+SCTP (+IPCOMP/UDPLite) 480B",
	}

	boxTop()
	boxBand(fmt.Sprintf("  %s▸ 4 VERIFIED TRANSPORTS%s   %sAUTO-MESH ORDER%s", cWhite+cBold, cReset, cSilver, cReset))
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
