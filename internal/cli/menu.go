package cli

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/frame"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
	"github.com/SpeedwiT/iT-Tunnel/internal/protocol"
)

const DefaultConfigPath = "/etc/ittunnel/config.json"

// ANSI palette for a crisp, modern terminal experience.
const (
	cReset  = "\033[0m"
	cBold   = "\033[1m"
	cDim    = "\033[2m"
	cCyan   = "\033[36m"
	cBlue   = "\033[34m"
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cRed    = "\033[31m"
	cMag    = "\033[35m"
	cWhite  = "\033[97m"
)

func clearScreen() {
	fmt.Print("\033[H\033[2J")
}

func printBanner(version string) {
	fmt.Printf("%s%s", cCyan, cBold)
	fmt.Println("  ██╗████████╗    ████████╗██╗   ██╗███╗   ██╗███╗   ██╗███████╗██╗")
	fmt.Println("  ██║╚══██╔══╝    ╚══██╔══╝██║   ██║████╗  ██║████╗  ██║██╔════╝██║")
	fmt.Println("  ██║   ██║          ██║   ██║   ██║██╔██╗ ██║██╔██╗ ██║█████╗  ██║")
	fmt.Println("  ██║   ██║          ██║   ██║   ██║██║╚██╗██║██║╚██╗██║██╔══╝  ██║")
	fmt.Println("  ██║   ██║          ██║   ╚██████╔╝██║ ╚████║██║ ╚████║███████╗███████╗")
	fmt.Println("  ╚═╝   ╚═╝          ╚═╝    ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚══════╝")
	fmt.Printf("%s", cReset)
	fmt.Printf("  %s%sSmart Low-Ping Auto-Mesh Tunnel%s  %s•%s  %s%s%s  %s•%s  %sPure Go 1.22%s\n\n",
		cWhite, cBold, cReset, cDim, cReset, cGreen, version, cReset, cDim, cReset, cMag, cReset)
}

func printStatusStrip() {
	cfg, err := config.Load(DefaultConfigPath)
	if err != nil {
		fmt.Printf("  %s● Status:%s %sNot configured%s  %s(%s)%s\n", cDim, cReset, cYellow, cReset, cDim, DefaultConfigPath, cReset)
		return
	}
	enabled := 0
	for _, ep := range cfg.Endpoints {
		if ep.Enabled {
			enabled++
		}
	}
	meshBadge := cGreen + "ON" + cReset
	if !cfg.AutoMesh {
		meshBadge = cRed + "OFF" + cReset
	}
	fmt.Printf("  %s● Status:%s %sConfigured%s  %s│%s  Role: %s%s%s  %s│%s  Auto-Mesh: %s  %s│%s  Transports: %s%d/6%s\n",
		cDim, cReset, cGreen, cReset, cDim, cReset, cCyan, strings.ToUpper(string(cfg.Role)), cReset,
		cDim, cReset, meshBadge, cDim, cReset, cWhite, enabled, cReset)
}

// RunMenu launches the sleek English interactive terminal setup wizard for iT Tunnel.
func RunMenu(version string) error {
	r := bufio.NewReader(os.Stdin)
	for {
		clearScreen()
		printBanner(version)
		printStatusStrip()
		fmt.Println()
		fmt.Printf("  %s╔══════════════════════════════════════════════════════════════╗%s\n", cCyan, cReset)
		fmt.Printf("  %s║%s  %sSELECT AN ACTION%s                                            %s║%s\n", cCyan, cReset, cDim, cReset, cCyan, cReset)
		fmt.Printf("  %s╠══════════════════════════════════════════════════════════════╣%s\n", cCyan, cReset)
		fmt.Printf("  %s║%s   %s[1]%s  %-24s %sEntry node + share link%s     %s║%s\n", cCyan, cReset, cGreen+cBold, cReset, "Iran Server Setup", cDim, cReset, cCyan, cReset)
		fmt.Printf("  %s║%s   %s[2]%s  %-24s %sJoin via ittunnel:// link%s   %s║%s\n", cCyan, cReset, cBlue+cBold, cReset, "Kharej Client Setup", cDim, cReset, cCyan, cReset)
		fmt.Printf("  %s║%s   %s[3]%s  %-24s %sView 6 smart transports%s     %s║%s\n", cCyan, cReset, cMag+cBold, cReset, "List Protocols", cDim, cReset, cCyan, cReset)
		fmt.Printf("  %s║%s   %s[4]%s  %-24s %sEndpoints & port forwards%s   %s║%s\n", cCyan, cReset, cYellow+cBold, cReset, "Config Status", cDim, cReset, cCyan, cReset)
		fmt.Printf("  %s║%s   %s[5]%s  %-24s %sAdaptive FEC & Safe-MSS%s     %s║%s\n", cCyan, cReset, cCyan+cBold, cReset, "Run Self-Benchmark", cDim, cReset, cCyan, cReset)
		fmt.Printf("  %s║%s   %s[0]%s  %-24s %sClose terminal menu%s         %s║%s\n", cCyan, cReset, cRed+cBold, cReset, "Exit", cDim, cReset, cCyan, cReset)
		fmt.Printf("  %s╚══════════════════════════════════════════════════════════════╝%s\n\n", cCyan, cReset)
		fmt.Printf("  %s›%s Enter choice %s[0-5]%s: ", cCyan+cBold, cReset, cDim, cReset)

		choice, _ := r.ReadString('\n')
		choice = strings.TrimSpace(choice)
		fmt.Println()

		switch choice {
		case "1":
			if err := setupIran(r); err != nil {
				fmt.Printf("  %s[!] Error:%s %v\n", cRed+cBold, cReset, err)
			}
			pause(r)
		case "2":
			if err := setupKharej(r); err != nil {
				fmt.Printf("  %s[!] Error:%s %v\n", cRed+cBold, cReset, err)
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
			fmt.Printf("  %sGoodbye.%s\n\n", cDim, cReset)
			return nil
		default:
			fmt.Printf("  %s[!] Invalid option. Please enter 0-5.%s\n", cYellow, cReset)
			time.Sleep(800 * time.Millisecond)
		}
	}
}

func pause(r *bufio.Reader) {
	fmt.Printf("\n  %sPress Enter to return to menu...%s", cDim, cReset)
	_, _ = r.ReadString('\n')
}

func setupIran(r *bufio.Reader) error {
	fmt.Printf("  %s▸ Iran Server Setup%s\n", cGreen+cBold, cReset)
	fmt.Printf("  %s────────────────────────────────────────────────────────────%s\n", cDim, cReset)

	fmt.Printf("  Public IP or Domain of Iran server: ")
	pubHost, _ := r.ReadString('\n')
	pubHost = strings.TrimSpace(pubHost)

	fmt.Printf("  Base tunnel port %s[default: 7000]%s: ", cDim, cReset)
	portStr, _ := r.ReadString('\n')
	basePort := 7000
	if p, err := strconv.Atoi(strings.TrimSpace(portStr)); err == nil && p > 0 && p < 65000 {
		basePort = p
	}

	fmt.Printf("  Port forward %s(listen:target_ip:target_port) [default: 8443:127.0.0.1:8443]%s: ", cDim, cReset)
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

	fmt.Printf("\n  %s[✓] Iran configuration saved:%s %s\n", cGreen+cBold, cReset, DefaultConfigPath)
	fmt.Printf("  %s[✓] Share link for your Kharej server:%s\n\n", cCyan+cBold, cReset)
	fmt.Printf("  %s%s%s\n\n", cWhite+cBold, link, cReset)
	fmt.Printf("  %sStart server:%s  sudo ittunnel server -c %s\n", cDim, cReset, DefaultConfigPath)
	return nil
}

func setupKharej(r *bufio.Reader) error {
	fmt.Printf("  %s▸ Kharej Client Setup%s\n", cBlue+cBold, cReset)
	fmt.Printf("  %s────────────────────────────────────────────────────────────%s\n", cDim, cReset)

	fmt.Printf("  Paste %sittunnel://%s share link from Iran server:\n  › ", cCyan, cReset)
	link, _ := r.ReadString('\n')
	cfg, err := config.ParseShareLink(strings.TrimSpace(link))
	if err != nil {
		return err
	}
	if err := cfg.Save(DefaultConfigPath); err != nil {
		return err
	}
	fmt.Printf("\n  %s[✓] Kharej configuration saved:%s %s\n", cGreen+cBold, cReset, DefaultConfigPath)
	fmt.Printf("  %s[✓] Auto-Mesh endpoints loaded:%s %d\n", cCyan+cBold, cReset, len(cfg.Endpoints))
	fmt.Printf("  %sStart client:%s  sudo ittunnel client -c %s\n", cDim, cReset, DefaultConfigPath)
	return nil
}

func showStatus() {
	fmt.Printf("  %s▸ Current Configuration Status%s\n", cYellow+cBold, cReset)
	fmt.Printf("  %s────────────────────────────────────────────────────────────%s\n", cDim, cReset)
	cfg, err := config.Load(DefaultConfigPath)
	if err != nil {
		fmt.Printf("  %s[!] No config found at %s%s\n", cYellow, DefaultConfigPath, cReset)
		fmt.Printf("  %s    Choose [1] Iran Server or [2] Kharej Client to create one.%s\n", cDim, cReset)
		return
	}
	fmt.Printf("  Name: %s%s%s  │  Role: %s%s%s  │  Auto-Mesh: %v  │  MTU: %d  │  Safe-MSS: %d\n\n",
		cWhite+cBold, cfg.Name, cReset, cCyan, cfg.Role, cReset, cfg.AutoMesh, cfg.MTU, mesh.SafeMSS(cfg.MTU))
	fmt.Printf("  %sTransports:%s\n", cBold, cReset)
	for _, ep := range cfg.Endpoints {
		state := cGreen + "ON " + cReset
		if !ep.Enabled {
			state = cRed + "OFF" + cReset
		}
		fmt.Printf("    [%s] %-12s %-24s %sprio=%d%s\n", state, ep.Protocol, ep.Address, cDim, ep.Priority, cReset)
	}
	if len(cfg.Forwards) > 0 {
		fmt.Printf("\n  %sPort Forwards:%s\n", cBold, cReset)
		for _, fw := range cfg.Forwards {
			fmt.Printf("    → %s  ⇒  %s %s(%s)%s\n", fw.Listen, fw.Target, cDim, fw.Proto, cReset)
		}
	}
}

func runBenchMenu() {
	fmt.Printf("  %s▸ Adaptive FEC & Safe-MSS Self-Benchmark%s\n", cCyan+cBold, cReset)
	fmt.Printf("  %s────────────────────────────────────────────────────────────%s\n", cDim, cReset)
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
	fmt.Printf("  FEC Parity+Recover: %s%d ops in %v%s\n\n", cGreen+cBold, iters, time.Since(start), cReset)
	fmt.Printf("  %sAdaptive FEC Policy:%s\n", cBold, cReset)
	for _, loss := range []float64{0.0, 0.03, 0.08, 0.18, 0.30} {
		g := frame.RecommendedGroupSize(loss)
		label := fmt.Sprintf("1 parity / %d data", g)
		if g == 0 {
			label = "disabled (zero overhead)"
		}
		fmt.Printf("    Loss %2.0f%%  →  %-26s %sSafeMSS(1280)=%d%s\n", loss*100, label, cDim, mesh.SafeMSS(1280), cReset)
	}
}

// PrintProtocols prints all 6 engineered iT Tunnel protocols in a sleek table.
func PrintProtocols() {
	fmt.Printf("  %s▸ iT Tunnel — 6 Engineered Transports (Auto-Mesh Order)%s\n", cMag+cBold, cReset)
	fmt.Printf("  %s────────────────────────────────────────────────────────────────────────%s\n", cDim, cReset)
	for i, sp := range protocol.All() {
		tierBadge := cGreen + "PERFORMANCE" + cReset
		switch sp.Tier {
		case 2:
			tierBadge = cBlue + "STEALTH    " + cReset
		case 3:
			tierBadge = cYellow + "SURVIVAL   " + cReset
		}
		fmt.Printf("  %s%d.%s %s%-12s%s  [%s │ %s%-4s%s]  %s\n",
			cDim, i+1, cReset, cWhite+cBold, sp.DisplayName, cReset,
			tierBadge, cCyan, strings.ToUpper(sp.Transport), cReset, sp.Summary)
	}
	fmt.Println()
}
