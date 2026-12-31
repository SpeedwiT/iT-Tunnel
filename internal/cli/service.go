package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const systemdUnitPath = "/etc/systemd/system/ittunnel.service"

// InstallAndStartService creates, enables, and starts the background systemd unit
// so the tunnel stays connected after closing SSH and across reboots.
func InstallAndStartService(role string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl not found (run manually: sudo ittunnel %s)", role)
	}
	binPath := "/usr/local/bin/ittunnel"
	if exe, err := os.Executable(); err == nil {
		if real, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			binPath = real
		}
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
`, strings.ToUpper(role), binPath, role, DefaultConfigPath)

	if err := os.WriteFile(systemdUnitPath, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w (run with sudo)", err)
	}
	cmds := [][]string{
		{"systemctl", "daemon-reload"},
		{"systemctl", "enable", "ittunnel.service"},
		{"systemctl", "restart", "ittunnel.service"},
	}
	for _, args := range cmds {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %s (%w)", strings.Join(args, " "), strings.TrimSpace(string(out)), err)
		}
	}
	return nil
}

// StopAndRemoveService stops, disables, and removes the ittunnel systemd unit if present.
func StopAndRemoveService() {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return
	}
	_ = exec.Command("systemctl", "stop", "ittunnel.service").Run()
	_ = exec.Command("systemctl", "disable", "ittunnel.service").Run()
	if _, err := os.Stat(systemdUnitPath); err == nil {
		_ = os.Remove(systemdUnitPath)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	}
}
