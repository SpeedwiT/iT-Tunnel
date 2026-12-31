# iT Tunnel

**Smart, low-ping, high-speed Go tunnel engineered for unstable / degraded IXP networks.**

[راهنمای فارسی](README_FA.md)

iT Tunnel is built with **pure Go 1.22 standard library** (zero third-party dependencies) producing tiny static binaries with fast startup and minimal CPU/RAM overhead. It combines **6 next-generation protocols** under an **Auto-Mesh** engine that continuously scores RTT, jitter, and packet loss to pick the fastest working route and fail over automatically.

## 6 Engineered Protocols

| # | Protocol | Tier | Transport | Purpose |
|---|---|---|---|---|
| 1 | **HyperBBR-X** | Performance | UDP | Paced congestion-friendly framing + **Adaptive XOR Parity FEC** (0-RTT recovery of lost packets) + anti-replay |
| 2 | **QUIC-Masque** | Performance | UDP | RFC 9221/9298-style datagram tunnel with **0-RTT Connection Migration** on IP/NAT changes |
| 3 | **Reality-Mux** | Stealth | TCP/TLS 1.3 | Standard HTTPS-like TLS 1.3 encapsulation with ephemeral ECDSA or custom cert/key |
| 4 | **Stealth-Raw** | Stealth | TCP | Ultra-light `TCP_NODELAY` + length-prefixed AES-256-GCM frames when UDP is throttled |
| 5 | **Ghost-DNS** | Survival | DNS/UDP | Base32-encoded AES-256-GCM payloads inside valid DNS Query / TXT wire-format packets |
| 6 | **ICMP-Pulse** | Survival | ICMP/UDP | Survival pulse framing (`iTP1` magic + RFC 1071 checksum) with automatic UDP-encap fallback |

> **Engineering note:** During a complete physical/BGP blackout where zero packets cross the border, no software tunnel can communicate. `Ghost-DNS` and `ICMP-Pulse` are specifically designed for severe partial shutdowns and whitelist scenarios where DNS or ICMP remains reachable.

## Security Model
- **AES-256-GCM** authenticated encryption with per-protocol HMAC-SHA256 derived keys from a 256-bit hex PSK.
- **1024-packet sliding-window anti-replay** guard.
- Deterministic **16-byte migration tokens** for seamless 0-RTT roaming.
- Config files written with `0600` permissions.

## Quick Install

```bash
curl -fsSL https://raw.githubusercontent.com/SpeedwiT/iT-Tunnel/main/install.sh | bash
sudo ittunnel menu
```

## CLI Usage

```bash
ittunnel menu                                   # Interactive Iran/Kharej wizard
ittunnel server -c /etc/ittunnel/config.json    # Run Iran entry server
ittunnel client -c /etc/ittunnel/config.json    # Run Kharej Auto-Mesh client
ittunnel protocols                              # List all 6 protocols
ittunnel link generate -host YOUR_IRAN_IP       # Print ittunnel:// share link
ittunnel link parse "ittunnel://..."            # Inspect a share link
ittunnel bench                                  # Self-benchmark Adaptive FEC & Auto-Mesh
ittunnel version                                # Show version
```

## Build & Test

```bash
go vet ./...
go test -v -race ./...
make linux
```

## License

MIT — see [LICENSE](LICENSE).
