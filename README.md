<div align="center">

<img src="assets/logo.png" alt="iT Tunnel Logo" width="160" style="border-radius: 24px;" />

# iT Tunnel

**Smart, ultra-low-ping, high-speed Auto-Mesh tunnel engineered in pure Go 1.22 for unstable, high-loss, and restricted IXP networks.**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(stdlib)-22D3EE?style=flat-square)](#architecture)
[![Protocols](https://img.shields.io/badge/Transports-6%20Smart%20Protocols-6366F1?style=flat-square)](#6-engineered-protocols)
[![Encryption](https://img.shields.io/badge/Crypto-AES--256--GCM-10B981?style=flat-square)](#security-model)
[![License](https://img.shields.io/badge/License-MIT-gray?style=flat-square)](LICENSE)

[**English**](README.md) · [**راهنمای فارسی**](README_FA.md)

</div>

---

## Why iT Tunnel?

Traditional single-protocol tunnels collapse when IXP links suffer packet loss, jitter spikes, UDP throttling, or sudden routing changes. **iT Tunnel** replaces brittle single-pipe tunnels with a **zero-dependency Go binary** running **6 purpose-built protocols** coordinated by a live **Auto-Mesh** telemetry engine.

- **Sub-50ms intelligent failover** — continuously measures EWMA `RTT`, `Jitter`, and `Packet Loss`, scoring every path and shifting instantly when a route degrades.
- **Adaptive XOR Parity FEC** — dynamically adjusts parity density (`1:6` → `1:2`) as packet loss rises so dropped packets are reconstructed **with 0 retransmit RTT**.
- **Pure Go 1.22 standard library** — zero external packages, tiny static binary, minimal RAM/CPU footprint, rock-solid builds.
- **0-RTT Connection Migration** — authenticated 16-byte roaming tokens survive mobile IP & NAT port flips without dropping sessions.
- **Built-in interactive English terminal wizard** — configure Iran server, generate `ittunnel://` share link, join Kharej node, inspect status, and run self-benchmarks in seconds.

---

## Architecture

```mermaid
flowchart LR
    U[User Traffic] --> IR["Iran Entry Node\n(ittunnel server)"]
    IR --> M{"Auto-Mesh Engine\n(RTT / Jitter / Loss)"}
    M -->|Tier 1: Performance| P1["HyperBBR-X (UDP + FEC)"]
    M -->|Tier 1: Performance| P2["QUIC-Masque (0-RTT Roam)"]
    M -->|Tier 2: Stealth| P3["Reality-Mux (TLS 1.3)"]
    M -->|Tier 2: Stealth| P4["Stealth-Raw (TCP_NODELAY)"]
    M -->|Tier 3: Survival| P5["Ghost-DNS (Query/TXT)"]
    M -->|Tier 3: Survival| P6["ICMP-Pulse (Echo/UDP)"]
    P1 & P2 & P3 & P4 & P5 & P6 --> KH["Kharej Client Node\n(ittunnel client)"]
    KH --> T[Target Service]
```

---

## 6 Engineered Protocols

| # | Protocol | Tier | Transport | Key Engineering |
|---|---|---|---|---|
| 1 | **HyperBBR-X** | Performance | `UDP` | Paced framing + **Adaptive XOR Parity FEC** (instant single-packet recovery with zero retransmit RTT) + 2 MB socket buffers |
| 2 | **QUIC-Masque** | Performance | `UDP` | RFC 9221/9298-style datagram tunnel with **0-RTT Connection Migration** for unstable NAT/IP links |
| 3 | **Reality-Mux** | Stealth | `TCP / TLS 1.3` | Standard HTTPS-like TLS 1.3 encapsulation with auto-generated ephemeral ECDSA cert or custom cert/key |
| 4 | **Stealth-Raw** | Stealth | `TCP` | Zero-bloat `TCP_NODELAY` + length-prefixed AES-256-GCM records for throttled-UDP networks |
| 5 | **Ghost-DNS** | Survival | `DNS / UDP` | Base32-encoded AES-256-GCM payloads inside valid DNS Query / TXT wire-format packets |
| 6 | **ICMP-Pulse** | Survival | `ICMP / UDP` | Survival pulse framing (`iTP1` magic + RFC 1071 checksum) with seamless UDP-encap fallback |

### Adaptive FEC Policy (`HyperBBR-X`)

| Live Packet Loss | Parity Ratio | Latency Overhead |
|---|---|---|
| `< 1%` (clean link) | Disabled | `0` bytes |
| `1% – 5%` | `1 parity / 6 data` | Minimal |
| `5% – 12%` | `1 parity / 4 data` | Low |
| `12% – 25%` | `1 parity / 3 data` | Medium |
| `≥ 25%` (extreme IXP drop) | `1 parity / 2 data` | Strong recovery |

> **Honest engineering note:** During a total physical/BGP blackout where zero packets can cross the border, no software tunnel can establish a link. `Ghost-DNS` and `ICMP-Pulse` are built for severe partial shutdowns and whitelist scenarios where DNS or ICMP traffic still passes.

---

## Quick Install

```bash
curl -fsSL https://raw.githubusercontent.com/SpeedwiT/iT-Tunnel/main/install.sh | bash
sudo ittunnel menu
```

### Interactive Setup Wizard (`ittunnel menu`)

1. **On your Iran server:** run `sudo ittunnel menu` → choose `[1] Iran Server Setup` → enter public IP/domain, base port (default `7000`), and port forward (e.g. `8443:127.0.0.1:8443`). Copy the generated `ittunnel://...` share link.
2. **On your Kharej server:** run `sudo ittunnel menu` → choose `[2] Kharej Client Setup` → paste the `ittunnel://...` link.
3. Start the services:
   ```bash
   # Iran server
   sudo ittunnel server -c /etc/ittunnel/config.json

   # Kharej client
   sudo ittunnel client -c /etc/ittunnel/config.json
   ```

---

## CLI Reference

| Command | Description |
|---|---|
| `ittunnel menu` | Launch the interactive English terminal setup wizard |
| `ittunnel server -c config.json` | Run Iran entry node & forward public ports |
| `ittunnel client -c config.json` | Run Kharej Auto-Mesh client with live health probes |
| `ittunnel protocols` | Display all 6 engineered transports in priority order |
| `ittunnel link generate -host IP [-c path]` | Print an `ittunnel://` share link for the Kharej node |
| `ittunnel link parse <ittunnel://...>` | Inspect endpoints and settings inside a share link |
| `ittunnel bench` | Run the built-in Adaptive FEC & Safe-MSS benchmark |
| `ittunnel version` | Print installed version |

---

## Security Model

- **AES-256-GCM** authenticated encryption across every transport.
- Per-protocol **HMAC-SHA256 derived keys** from a single 256-bit hex pre-shared key (`PSK`).
- **1024-packet sliding-window anti-replay** guard rejecting duplicated or stale packets.
- Deterministic **16-byte migration tokens** preventing unauthenticated session hijacking during IP roaming.
- Configuration files automatically saved with strict `0600` permissions.

---

## Build & Test from Source

```bash
git clone https://github.com/SpeedwiT/iT-Tunnel.git
cd iT-Tunnel
go vet ./...
go test -v -race ./...
make linux
```

Binaries are written to `dist/ittunnel-linux-amd64` and `dist/ittunnel-linux-arm64` along with `SHA256SUMS.txt`.

GitHub Actions automatically runs `go vet`, `go test -v -race ./...`, builds `linux-amd64` & `linux-arm64` static binaries, and publishes a release on `v*` tags via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## License

MIT License — see [LICENSE](LICENSE).
