package cli

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/protocol"
)

const DefaultConfigPath = "/etc/ittunnel/config.json"

// RunMenu launches the interactive Persian/English setup wizard for iT Tunnel.
func RunMenu(version string) error {
	r := bufio.NewReader(os.Stdin)
	for {
		fmt.Println()
		fmt.Println("╔══════════════════════════════════════════════════════╗")
		fmt.Printf("║        iT Tunnel %-8s  |  Auto-Mesh Engine        ║\n", version)
		fmt.Println("║  Smart Low-Ping Tunnel for Unstable / IXP Networks   ║")
		fmt.Println("╠══════════════════════════════════════════════════════╣")
		fmt.Println("║  1) Iran Server Setup   (راه‌اندازی سرور ایران + لینک) ║")
		fmt.Println("║  2) Kharej Client Setup (راه‌اندازی سرور خارج با لینک)  ║")
		fmt.Println("║  3) List Protocols      (لیست ۶ پروتکل هوشمند)        ║")
		fmt.Println("║  4) Show Config Status  (نمایش وضعیت کانفیگ فعلی)     ║")
		fmt.Println("║  0) Exit                (خروج)                       ║")
		fmt.Println("╚══════════════════════════════════════════════════════╝")
		fmt.Print("Select [0-4]: ")
		choice, _ := r.ReadString('\n')
		choice = strings.TrimSpace(choice)

		switch choice {
		case "1":
			if err := setupIran(r); err != nil {
				fmt.Println("Error:", err)
			}
		case "2":
			if err := setupKharej(r); err != nil {
				fmt.Println("Error:", err)
			}
		case "3":
			PrintProtocols()
		case "4":
			showStatus()
		case "0":
			return nil
		default:
			fmt.Println("Invalid choice.")
		}
	}
}

func setupIran(r *bufio.Reader) error {
	fmt.Print("Public IP/Domain of Iran server: ")
	pubHost, _ := r.ReadString('\n')
	pubHost = strings.TrimSpace(pubHost)

	fmt.Print("Base tunnel port [default 7000]: ")
	portStr, _ := r.ReadString('\n')
	basePort := 7000
	if p, err := strconv.Atoi(strings.TrimSpace(portStr)); err == nil && p > 0 && p < 65000 {
		basePort = p
	}

	fmt.Print("Forward listen:target (e.g. 8443:127.0.0.1:8443) [default 8443:127.0.0.1:8443]: ")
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
	fmt.Println("\n[OK] Iran config saved to", DefaultConfigPath)
	fmt.Println("[OK] Paste this share link on your Kharej server:")
	fmt.Println()
	fmt.Println(link)
	fmt.Println()
	fmt.Println("Start service:  ittunnel server -c", DefaultConfigPath)
	return nil
}

func setupKharej(r *bufio.Reader) error {
	fmt.Print("Paste ittunnel:// share link from Iran server: ")
	link, _ := r.ReadString('\n')
	cfg, err := config.ParseShareLink(strings.TrimSpace(link))
	if err != nil {
		return err
	}
	if err := cfg.Save(DefaultConfigPath); err != nil {
		return err
	}
	fmt.Println("\n[OK] Kharej config saved to", DefaultConfigPath)
	fmt.Println("Start client:   ittunnel client -c", DefaultConfigPath)
	return nil
}

func showStatus() {
	cfg, err := config.Load(DefaultConfigPath)
	if err != nil {
		fmt.Println("No config found at", DefaultConfigPath, "—", err)
		return
	}
	fmt.Printf("Name: %s | Role: %s | AutoMesh: %v | MTU: %d\n", cfg.Name, cfg.Role, cfg.AutoMesh, cfg.MTU)
	for _, ep := range cfg.Endpoints {
		fmt.Printf("  - %-12s %s (priority=%d, enabled=%v)\n", ep.Protocol, ep.Address, ep.Priority, ep.Enabled)
	}
	for _, fw := range cfg.Forwards {
		fmt.Printf("  -> forward %s => %s (%s)\n", fw.Listen, fw.Target, fw.Proto)
	}
}

// PrintProtocols prints all 6 engineered iT Tunnel protocols.
func PrintProtocols() {
	fmt.Println("\n  iT Tunnel Next-Gen Protocols (Auto-Mesh Priority Order):")
	fmt.Println("  ---------------------------------------------------------")
	for i, sp := range protocol.All() {
		tierName := "Performance"
		switch sp.Tier {
		case 2:
			tierName = "Stealth"
		case 3:
			tierName = "Survival"
		}
		fmt.Printf("  %d. %-12s [%-11s | %-4s] %s\n", i+1, sp.DisplayName, tierName, sp.Transport, sp.Summary)
		fmt.Printf("     %s\n", sp.SummaryFA)
	}
	fmt.Println()
}
