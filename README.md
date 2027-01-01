<p align="center">
  <img src="assets/logo.png" alt="iT Tunnel Logo" width="160"/>
</p>

<h1 align="center">iT Tunnel</h1>

<p align="center">
  <b>Smart, Low-Ping, Zero-Dependency Raw Layer-3 Tunnel Engineered for Severely Restricted Networks</b><br/>
  Pure Go 1.22 stdlib · AES-256-GCM · Self-Syncing Mux Framing · SHA-256 Auto-Update
</p>

<p align="center">
  <a href="README_FA.md">🇮🇷 نسخه فارسی (Persian README)</a> ·
  <a href="https://github.com/SpeedwiT/iT-Tunnel/releases/tag/v1.0.0">📦 Release v1.0.0</a>
</p>

---

## Verified Protocols (v1.0.0)

Legacy TCP/UDP/DNS transports that suffered post-handshake packet drops on restricted routes were removed. **iT Tunnel** ships strictly with **4 empirically verified raw Layer-3 protocols**:

| # | Protocol | Carrier | Live RTT | Jitter | Loss | Live DL (Kharej → Iran) |
| :-: | :--- | :--- | :---: | :---: | :---: | :---: |
| 1 | **ICMP-Pulse** | Raw `ip4:icmp` (`iTQ1`/`iTA1` directional magic) | `40ms` | `0ms` | `0%` | `30.67 Mbps` (peak `55.92`) |
| 2 | **ESP-Raw** | Raw `ip4:50` (IPsec ESP, zero kernel auto-echo) | `41ms` | `2ms` | `0%` | `30.31 Mbps` |
| 3 | **Titan-L3** | Active-Active `ESP (50) + ICMP` + standby `AH (51)` | `41ms` | `3ms` | `0%` | `19.34 Mbps` (peak `55.23`) |
| 4 | **Emergency-Core** | Active-Active `AH (51) + ESP (50)` + `IPCOMP/UDP-Lite` | `40ms` | `1ms` | `0%` | `29.50 Mbps` (peak `31.06`) |

> Note: Unprivileged environments automatically fall back to UDP encapsulation for unit tests (`go test -race`).

## Key Engineering Highlights

- **Self-Syncing Mux Framing (`0xA7 0x5E`):** A single lost or reordered datagram never tears down the uplink for other users — the reader resynchronizes automatically on the next frame boundary.
- **Atomic `1000B` Frames + `TCP_NODELAY` + `1.5s WriteDeadline` + `90s IdleTimeout`:** One slow mobile client can never stall the tunnel loop for everyone else.
- **Anti-Replay Protection:** Independent per-session `ReplayGuard` across all 4 protocols.
- **Compact `iT-Tunnel://` Share Links:** Binary v2 URI (~78 chars) encoding base port, PSK, host, and enabled-protocol bitmask.
- **Multi-Tunnel Systemd Management:** Independent `/etc/ittunnel/<name>.json` configs, `ittunnel-<name>.service` units, auto-enabled on boot.
- **Built-in Diagnostics & Auto-Repair:** `ittunnel test`, `ittunnel doctor --fix`, and `ittunnel update`.

## Quick Install

```bash
curl -fsSL https://raw.githubusercontent.com/SpeedwiT/iT-Tunnel/main/install.sh | bash
sudo ittunnel menu
```

## CLI Commands

```bash
ittunnel menu                    # Red & Black interactive control panel
ittunnel test [-c config.json]   # Live ping, jitter, loss & DL throughput test
ittunnel doctor [--fix]          # Check raw sockets, BBR/sysctl & auto-repair services
ittunnel update [-y]             # SHA-256 verified update from GitHub v1.0.0
ittunnel protocols               # List all 4 verified L3 protocols
ittunnel version                 # Print version (v1.0.0)
```

## Author

Built and maintained by **SpeediT**.
