package cli

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/proxy"
)

// RunDoctor performs a complete self-diagnostic of raw L3 socket capabilities,
// kernel TCP/UDP tuning, and every configured tunnel service.
// When fix is true, it automatically enables/restarts stopped services and writes
// optimal sysctl tuning for low-ping, high-throughput operation.
func RunDoctor(fix bool) {
	boxTop()
	title := "▸ SYSTEM DOCTOR   AUDIT MODE"
	if fix {
		title = "▸ SYSTEM DOCTOR   AUDIT + AUTO-REPAIR"
	}
	boxBand(fmt.Sprintf("  %s%s%s", cWhite+cBold, title, cReset))
	boxSep()

	// 1. Raw L3 Socket Checks
	boxRow(fmt.Sprintf("  %sRaw Layer-3 Socket Capabilities:%s", cSilver, cReset))
	rawChecks := []struct {
		label string
		netw  string
	}{
		{"ICMP-Pulse  (ip4:icmp)", "ip4:icmp"},
		{"ESP-Raw     (ip4:50)  ", "ip4:50"},
		{"AH / EMG    (ip4:51)  ", "ip4:51"},
	}
	for _, rc := range rawChecks {
		pc, err := net.ListenPacket(rc.netw, "0.0.0.0")
		if err != nil {
			boxRow(fmt.Sprintf("    %s[FAIL]%s %s %s(run as root)%s", cRed, cReset, rc.label, cGray, cReset))
		} else {
			_ = pc.Close()
			boxRow(fmt.Sprintf("    %s[ OK ]%s %s %sready%s", cGreen+cBold, cReset, rc.label, cGray, cReset))
		}
	}

	// 2. Kernel BBR / Buffer Tuning
	boxSep()
	boxRow(fmt.Sprintf("  %sKernel Low-Ping Tuning:%s", cSilver, cReset))
	sysChecks := []struct {
		key  string
		want string
	}{
		{"net.ipv4.tcp_congestion_control", "bbr"},
		{"net.core.default_qdisc", "fq"},
		{"net.ipv4.tcp_mtu_probing", "1"},
		{"net.core.rmem_max", "268435456"},
		{"net.core.wmem_max", "268435456"},
	}
	needsSysctl := false
	for _, sc := range sysChecks {
		cur := readSysctl(sc.key)
		if cur == sc.want {
			boxRow(fmt.Sprintf("    %s[ OK ]%s %-31s = %s%s%s", cGreen+cBold, cReset, sc.key, cWhite, cur, cReset))
		} else {
			needsSysctl = true
			if cur == "" {
				cur = "n/a"
			}
			boxRow(fmt.Sprintf("    %s[WARN]%s %-31s = %s%s%s (want %s)", cYellow+cBold, cReset, sc.key, cYellow, cur, cReset, sc.want))
		}
	}
	if fix && needsSysctl {
		if err := applySysctlTuning(); err != nil {
			boxRow(fmt.Sprintf("    %s[!] sysctl apply failed: %s%s", cRed, trimStr(err.Error(), 34), cReset))
		} else {
			boxRow(fmt.Sprintf("    %s[FIXED] Applied BBR + FQ + 256MB buffers%s", cGreen+cBold, cReset))
		}
	}

	// 3. Configured Tunnels & Services
	boxSep()
	boxRow(fmt.Sprintf("  %sConfigured Tunnels & Live State:%s", cSilver, cReset))
	dir := filepath.Dir(DefaultConfigPath)
	entries, err := os.ReadDir(dir)
	found := 0
	if err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			found++
			cfgPath := filepath.Join(dir, e.Name())
			cfg, lerr := config.Load(cfgPath)
			if lerr != nil {
				boxRow(fmt.Sprintf("    %s[ERR ]%s %-14s invalid config", cRed, cReset, e.Name()))
				continue
			}
			unit := "ittunnel.service"
			if cfgPath != DefaultConfigPath {
				unit = fmt.Sprintf("ittunnel-%s.service", strings.TrimSuffix(e.Name(), ".json"))
			}
			active := isSystemdActive(unit)
			if !active && fix {
				role := "server"
				if cfg.Role == config.RoleKharej {
					role = "client"
				}
				if cfgPath == DefaultConfigPath {
					_ = InstallAndStartService(role)
				} else {
					_ = InstallAndStartNamedService(strings.TrimSuffix(e.Name(), ".json"), role, cfgPath)
				}
				active = isSystemdActive(unit)
			}
			proto := ""
			for _, ep := range cfg.Endpoints {
				if ep.Enabled {
					proto = ep.Protocol
					break
				}
			}
			stateTxt := cRed + "DOWN" + cReset
			if active {
				stateTxt = cGreen + cBold + "UP  " + cReset
			}
			rttTxt := "--"
			if data, rerr := os.ReadFile(proxy.LiveStatePathFor(cfg.Name)); rerr == nil {
				var st proxy.LiveState
				if json.Unmarshal(data, &st) == nil && time.Now().Unix()-st.UpdatedAt <= 15 && st.RTTMS > 0 {
					rttTxt = fmt.Sprintf("%dms", st.RTTMS)
				}
			}
			boxRow(fmt.Sprintf("    [%s] %-10s %-14s %s%s%s", stateTxt, cfg.Name, protoDisplayName(proto), cRed+cBold, rttTxt, cReset))
		}
	}
	if found == 0 {
		boxRow(fmt.Sprintf("    %sNo tunnels configured yet in %s%s", cGray, dir, cReset))
	}

	boxBot()
}

func readSysctl(key string) string {
	out, err := exec.Command("sysctl", "-n", key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func applySysctlTuning() error {
	conf := `# Managed by iT Tunnel Doctor
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_mtu_probing = 1
net.core.rmem_max = 268435456
net.core.wmem_max = 268435456
`
	const path = "/etc/sysctl.d/99-ittunnel.conf"
	if err := os.WriteFile(path, []byte(conf), 0o644); err != nil {
		return err
	}
	return exec.Command("sysctl", "-p", path).Run()
}

func isSystemdActive(unit string) bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	out, err := exec.Command("systemctl", "is-active", unit).Output()
	return err == nil && strings.TrimSpace(string(out)) == "active"
}
