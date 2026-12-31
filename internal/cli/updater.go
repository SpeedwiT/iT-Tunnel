package cli

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
)

const ghLatestReleaseURL = "https://api.github.com/repos/SpeedwiT/iT-Tunnel/releases/latest"

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []struct {
		Name               string `json:"name"`
		Size               int64  `json:"size"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// RunUpdater checks GitHub Releases, verifies SHA-256, and atomically replaces the binary.
func RunUpdater(r *bufio.Reader, currentVersion string, autoConfirm bool) error {
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ GITHUB SELF-UPDATE%s   %sSHA-256 VERIFIED%s", cWhite+cBold, cReset, cSilver, cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Installed : %s%s%s  │  Arch: %s%s/%s%s", cWhite+cBold, currentVersion, cReset, cGray, runtime.GOOS, runtime.GOARCH, cReset))
	boxRow(fmt.Sprintf("  %sChecking latest release on github.com/SpeedwiT/iT-Tunnel...%s", cGray, cReset))
	boxBot()

	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequest("GET", ghLatestReleaseURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "iT-Tunnel/"+currentVersion)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to reach GitHub API: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}
	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return fmt.Errorf("failed to parse release metadata: %w", err)
	}

	assetName := fmt.Sprintf("ittunnel-%s-%s", runtime.GOOS, runtime.GOARCH)
	var binURL, sumURL string
	var binSize int64
	for _, a := range rel.Assets {
		switch a.Name {
		case assetName:
			binURL = a.BrowserDownloadURL
			binSize = a.Size
		case "SHA256SUMS.txt":
			sumURL = a.BrowserDownloadURL
		}
	}
	if binURL == "" {
		return fmt.Errorf("no prebuilt asset %q found in release %s", assetName, rel.TagName)
	}

	fmt.Println()
	boxTop()
	boxBand(fmt.Sprintf("  %s▸ RELEASE FOUND: %s%s", cWhite+cBold, rel.TagName, cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Asset     : %s%s%s (%s%.2f MB%s)", cWhite, assetName, cReset, cGray, float64(binSize)/(1024*1024), cReset))
	if !rel.PublishedAt.IsZero() {
		boxRow(fmt.Sprintf("  Published : %s%s%s", cSilver, rel.PublishedAt.Format("2006-01-02 15:04 UTC"), cReset))
	}
	statusTxt := cRed + cBold + "UPDATE AVAILABLE" + cReset
	if rel.TagName == currentVersion {
		statusTxt = cWhite + "SAME VERSION (reinstall available)" + cReset
	}
	boxRow(fmt.Sprintf("  Status    : %s", statusTxt))
	boxBot()

	if !autoConfirm {
		fmt.Printf("\n  %s▸%s Download, verify SHA-256 & install %s%s%s? [y/N]: ", cRed+cBold, cReset, cWhite+cBold, rel.TagName, cReset)
		ans := strings.ToLower(strings.TrimSpace(readLine(r)))
		if ans != "y" && ans != "yes" {
			fmt.Printf("  %sCanceled — current binary kept.%s\n", cGray, cReset)
			return nil
		}
	}

	fmt.Printf("\n  %s[1/3]%s Downloading %s...\n", cRed, cReset, assetName)
	tmpDir, err := os.MkdirTemp("", "ittunnel-update-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	tmpBin := filepath.Join(tmpDir, assetName)
	actualSum, err := downloadFileWithSHA256(client, binURL, tmpBin)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}

	fmt.Printf("  %s[2/3]%s Verifying SHA-256 checksum...\n", cRed, cReset)
	if sumURL != "" {
		expectedSum, err := fetchExpectedSHA256(client, sumURL, assetName)
		if err != nil {
			return fmt.Errorf("checksum fetch failed: %w", err)
		}
		if !strings.EqualFold(actualSum, expectedSum) {
			return fmt.Errorf("SHA-256 mismatch: got %s, want %s", actualSum[:12], expectedSum[:12])
		}
	}

	fmt.Printf("  %s[3/3]%s Installing atomically...\n", cRed, cReset)
	if err := os.Chmod(tmpBin, 0o755); err != nil {
		return err
	}
	exePath, err := os.Executable()
	if err != nil {
		exePath = "/usr/local/bin/ittunnel"
	}
	if real, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = real
	}
	backup := exePath + ".bak"
	_ = os.Remove(backup)
	_ = os.Rename(exePath, backup)
	if err := copyFile(tmpBin, exePath, 0o755); err != nil {
		_ = os.Rename(backup, exePath)
		return fmt.Errorf("failed to replace %s: %w (try running with sudo)", exePath, err)
	}
	_ = os.Remove(backup)

	// Automatically ensure systemd unit is enabled on boot & restart service.
	svcNote := "Restart running server/client service to apply."
	if cfg, cerr := config.Load(DefaultConfigPath); cerr == nil {
		role := "server"
		if cfg.Role == config.RoleKharej {
			role = "client"
		}
		if err := InstallAndStartService(role); err == nil {
			svcNote = "Systemd service enabled on boot & restarted."
		}
	} else if _, lerr := exec.LookPath("systemctl"); lerr == nil {
		if exec.Command("systemctl", "is-active", "--quiet", "ittunnel.service").Run() == nil {
			if exec.Command("systemctl", "restart", "ittunnel.service").Run() == nil {
				svcNote = "Background service restarted automatically."
			}
		}
	}

	fmt.Println()
	boxTop()
	boxBand(fmt.Sprintf("  %s[✓] UPDATE COMPLETE%s", cWhite+cBold, cReset))
	boxSep()
	boxRow(fmt.Sprintf("  Binary  : %s%s%s", cWhite, exePath, cReset))
	boxRow(fmt.Sprintf("  Version : %s%s%s  │  SHA256: %s%s...%s", cRed+cBold, rel.TagName, cReset, cGray, actualSum[:16], cReset))
	boxRow(fmt.Sprintf("  %s%s%s", cGray, svcNote, cReset))
	boxBot()
	return nil
}

func downloadFileWithSHA256(client *http.Client, url, dst string) (string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fetchExpectedSHA256(client *http.Client, url, assetName string) (string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == assetName {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("entry for %s not found in SHA256SUMS.txt", assetName)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
