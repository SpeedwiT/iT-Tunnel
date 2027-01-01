package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
)

const (
	systemdUnitPath     = "/etc/systemd/system/ittunnel.service"
	systemdTemplatePath = "/etc/systemd/system/ittunnel@.service"
)

func detectBinaryPath() string {
	binPath := "/usr/local/bin/ittunnel"
	if exe, err := os.Executable(); err == nil {
		if real, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			binPath = real
		}
	}
	return binPath
}

// InstallAndStartService creates, enables on boot, and starts the default background systemd unit.
func InstallAndStartService(role string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl not found (run manually: sudo ittunnel %s)", role)
	}
	unit := fmt.Sprintf(`[Unit]
Description=iT Tunnel (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s %s -c %s
Restart=always
RestartSec=2
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
`, strings.ToUpper(role), detectBinaryPath(), role, DefaultConfigPath)

	if err := os.WriteFile(systemdUnitPath, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w (run with sudo)", err)
	}
	return runSystemctl(
		[]string{"daemon-reload"},
		[]string{"enable", "--now", "ittunnel.service"},
		[]string{"restart", "ittunnel.service"},
	)
}

// InstallAndStartNamedService creates, enables on boot, and starts an independent systemd unit
// for a specific tunnel config file (/etc/ittunnel/<name>.json) so multiple tunnels run in parallel.
func InstallAndStartNamedService(name, role, cfgPath string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl not found (run manually: sudo ittunnel %s -c %s)", role, cfgPath)
	}
	unitName := fmt.Sprintf("ittunnel-%s.service", name)
	unitPath := filepath.Join("/etc/systemd/system", unitName)
	unit := fmt.Sprintf(`[Unit]
Description=iT Tunnel %s (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s %s -c %s
Restart=always
RestartSec=2
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
`, name, strings.ToUpper(role), detectBinaryPath(), role, cfgPath)

	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w (run with sudo)", err)
	}
	return runSystemctl(
		[]string{"daemon-reload"},
		[]string{"enable", "--now", unitName},
		[]string{"restart", unitName},
	)
}

// EnsureAllServicesRunning scans /etc/ittunnel/*.json and automatically enables on boot
// and restarts every tunnel's systemd service. Returns the number of services started.
func EnsureAllServicesRunning() int {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return 0
	}
	dir := filepath.Dir(DefaultConfigPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		cfg, err := config.Load(path)
		if err != nil {
			continue
		}
		role := "server"
		if cfg.Role == config.RoleKharej {
			role = "client"
		}
		if path == DefaultConfigPath {
			if InstallAndStartService(role) == nil {
				count++
			}
		} else {
			name := strings.TrimSuffix(e.Name(), ".json")
			if InstallAndStartNamedService(name, role, path) == nil {
				count++
			}
		}
	}
	return count
}

// StopAndRemoveNamedService stops, disables, and removes a named tunnel's systemd unit.
func StopAndRemoveNamedService(name string) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return
	}
	unitName := fmt.Sprintf("ittunnel-%s.service", name)
	unitPath := filepath.Join("/etc/systemd/system", unitName)
	_ = exec.Command("systemctl", "stop", unitName).Run()
	_ = exec.Command("systemctl", "disable", unitName).Run()
	if _, err := os.Stat(unitPath); err == nil {
		_ = os.Remove(unitPath)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	}
}

// StopAndRemoveService stops, disables, and removes the default ittunnel systemd unit
// as well as any named ittunnel-*.service units.
func StopAndRemoveService() {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return
	}
	_ = exec.Command("systemctl", "stop", "ittunnel.service").Run()
	_ = exec.Command("systemctl", "disable", "ittunnel.service").Run()
	if _, err := os.Stat(systemdUnitPath); err == nil {
		_ = os.Remove(systemdUnitPath)
	}
	if _, err := os.Stat(systemdTemplatePath); err == nil {
		_ = os.Remove(systemdTemplatePath)
	}
	if entries, err := os.ReadDir("/etc/systemd/system"); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "ittunnel-") && strings.HasSuffix(e.Name(), ".service") {
				_ = exec.Command("systemctl", "stop", e.Name()).Run()
				_ = exec.Command("systemctl", "disable", e.Name()).Run()
				_ = os.Remove(filepath.Join("/etc/systemd/system", e.Name()))
			}
		}
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
}

func runSystemctl(commands ...[]string) error {
	for _, args := range commands {
		if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %s (%w)", strings.Join(args, " "), strings.TrimSpace(string(out)), err)
		}
	}
	return nil
}
