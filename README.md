# SplitGate

Lightweight, single-binary **Go** (`CGO_ENABLED=0`) self-hosted split-tunnel proxy and traffic quota monitor.

> **Version:** `v0.1.1` — local SOCKS5/HTTP proxy, userspace WireGuard inbound & outbound (`wireguard-go` + `gvisor/netstack`), UDP/QUIC over WireGuard upstream, peer CLI + QR, DNS IP→domain cache, passive TLS SNI peek, token-protected loopback Web UI, `splitgate doctor`, hardened systemd & Docker packaging.  
> Russian guide: [docs/GUIDE_RU.md](docs/GUIDE_RU.md) · Topologies: [docs/TOPOLOGIES.md](docs/TOPOLOGIES.md) / [docs/TOPOLOGIES_RU.md](docs/TOPOLOGIES_RU.md) · Changes: [CHANGELOG.md](CHANGELOG.md)

## Features (Stage 1)

- **Single static binary** (`CGO_ENABLED=0`) using pure-Go SQLite (`modernc.org/sqlite`, WAL mode).
- **Local SOCKS5 & HTTP proxy** bound to `127.0.0.1` by default (`127.0.0.1:1080` and `127.0.0.1:8080`).
- **Rule-based split routing** (`block` -> `direct` -> `upstream` -> `rules.default_action`) with hot-reload:
  - exact domains (`example.com`),
  - wildcard suffixes (`*.example.net`, matches apex and subdomains),
  - IPv4/IPv6 CIDR ranges and single IPs.
- **Traffic & quota accounting**: exact `rx`/`tx` bytes per billing period, today summary, top domains, threshold alerts (`80%`, `95%`), optional `hard_cap`.
- **Privacy by default**: `privacy.aggregate_only` (omit domain names completely) and `privacy.retention_days` auto-pruning.
- **Security defaults**:
  - Loopback-only listeners unless `listen.allow_non_loopback: true` **and** proxy auth are explicitly enabled (constant-time credential check).
  - Default-deny **SSRF guard** blocking loopback, RFC 1918, CGNAT, link-local / cloud metadata (`169.254.169.254`), multicast, reserved, and zoned IPv6 addresses. Post-DNS IP validation (DNS-rebinding defense) runs on `direct` dials only; for `upstream` routes, only the target `host`/IP literal is checked locally (DNS resolution happens on the upstream proxy).
  - Supports `password_env` so secrets never need to sit in `config.json`. On Unix systems config files are written with `0600` permissions (dir `0700`); on Windows, use `password_env` for secrets (DPAPI is not enabled in Stage 1).

- **Userspace WireGuard inbound & outbound (Stage 2A/2B)**:
  - Runs in pure Go (`CGO_ENABLED=0`) via `wireguard-go` + `gvisor/netstack` with zero OS route, `wg-quick`, or firewall changes. Inbound (`wg.enabled`) defaults to `false`.
  - Built-in tunnel DNS (`<serverIP>:53`): blocks `block`/SSRF domains with `NXDOMAIN` (incrementing `blocked`), limits concurrent forwards (`64`, returning `SERVFAIL` when full), forwards allowed queries to `wg.upstream_dns`, and populates a bounded peer-isolated LRU TTL cache (`(peerIP, dstIP) -> domain`).
  - On TCP/443, passive read-only TLS ClientHello SNI peek runs even on DNS cache hit (max ~16 KiB): valid non-ECH SNI overrides the cache; ECH (`0xFE0D`), non-TLS, or missing SNI falls back to DNS cache → destination IP (or `"unknown"`). CIDR rules are always evaluated against the resolved `dstIP` for both TCP and UDP.
  - Client private keys are generated with CSPRNG, shown/written **once** on `splitgate peer add`, and never stored in `peers.json`. Client `.conf` parsing enforces `<= 64 KiB`, exactly one `[Interface]` and one `[Peer]` section, no duplicate keys, and rejects script keys (`PostUp`/`PreDown`/`SaveConfig`). Revoked peers are removed from the live WireGuard IPC config and disconnected automatically.
  - `upstream.type: "wireguard"` loads `upstream.wg_config_file` and relays both TCP and UDP/QUIC through the WireGuard tunnel (checking target `dstIP` against SSRF guard). When `DNS` is omitted in the upstream `.conf`, `DialResolved` passes `dstIP` directly instead of attempting remote hostname lookup. For `socks5`/`http`/`none` upstreams, upstream-routed UDP fails closed (dropped without leaking to `direct`).
- **Loopback Web UI & diagnostics (Stage 3, `webui.enabled: false` by default)**:
  - Strictly loopback-only (`127.0.0.1` / `::1` / `localhost`, default `127.0.0.1:0`), embedded pure HTML/CSS/vanilla JS (`//go:embed`, zero CDN/frameworks, zero `innerHTML`/`eval`/inline scripts).
  - Protected by a per-process 32-byte CSPRNG token exchanged via `/?token=...` -> `303` redirect into an `HttpOnly; SameSite=Strict` cookie, plus strict `Host` check (DNS rebinding defense), `Origin`/`Sec-Fetch-Site` check (CSRF defense), strict CSP, and `Cache-Control: no-store` on `/api/*`.
  - Provides quota progress bar, daily SVG bar chart + table, quick domain routing (`direct`/`upstream`/`block`), device list/revoke, and one-time peer creation modal with PNG QR data URL and `.conf` download.
  - `splitgate doctor [--config PATH] [--json]` validates config/permissions/env secrets, `rules.txt`, port availability, SQLite WAL, upstream reachability/`.conf`/DNS, and WireGuard inbound NAT/DNS checks without leaking secrets.

## Non-Goals

SplitGate does **not** implement custom VPN/obfuscation protocols, TLS interception (MITM), DPI/billing circumvention, or hardcoded country domain lists.

## Install from Release & Verify

Download the archive/binary for your platform (`windows-amd64`, `linux-amd64`, `linux-arm64`, `darwin-amd64`, `darwin-arm64`) and `checksums.txt` from [GitHub Releases](https://github.com/aspensors/splitgate/releases):

```bash
# Verify SHA-256 checksum
sha256sum -c checksums.txt --ignore-missing

# Verify GitHub build provenance attestation
gh attestation verify splitgate-linux-amd64 -R aspensors/splitgate
```

On Windows PowerShell:

```powershell
Get-FileHash .\splitgate-windows-amd64.exe -Algorithm SHA256
gh attestation verify .\splitgate-windows-amd64.exe -R aspensors/splitgate
```

## Quick Start

```bash
go build -trimpath -ldflags="-s -w" ./cmd/splitgate

# 1. Create config.json and rules.txt in your user config dir
./splitgate init

# 2. Run diagnostics (does not create splitgate.db if missing)
./splitgate doctor

# 3. Check how a domain is routed
./splitgate check example.com

# 4. Run local SOCKS5 (127.0.0.1:1080) and HTTP (127.0.0.1:8080) proxy
./splitgate run

# 5. Inspect usage & top domains
./splitgate status --top 15
```

Pass `--config /path/to/config.json` to keep multiple isolated configs.

## systemd & Rootless Docker

- **systemd (system service):** copy [packaging/systemd/splitgate.service](packaging/systemd/splitgate.service) to `/etc/systemd/system/`, create user `splitgate`, place config in `/etc/splitgate/config.json` (`0600`) with mutable files (`storage.db_path`, `rules.file`, `wg.peers_file`, `wg.server_private_key_file`) under `/var/lib/splitgate/` so `/etc/splitgate` stays read-only, and use ports `>= 1024`.
- **systemd (user service):** copy [packaging/systemd/splitgate-user.service](packaging/systemd/splitgate-user.service) to `~/.config/systemd/user/`, configure `~/.config/splitgate/config.json`, then `systemctl --user enable --now splitgate-user.service`.
- **Docker / rootless Docker:** build from [Dockerfile](Dockerfile) (`golang:1.27.5-alpine` → `alpine:3.22`, non-root `USER splitgate`) and adapt [packaging/docker-compose.example.yml](packaging/docker-compose.example.yml) (`read_only: true`, `no-new-privileges`, `cap_drop: ["ALL"]`, `tmpfs /tmp`).

## Compatibility

- **External clients exposing a local SOCKS5/HTTP proxy** (e.g. Happ, INCY, or Cloudflare WARP in Proxy mode on `127.0.0.1:40000`) work via `upstream.type: "socks5"` or `"http"`. TCP is supported; UDP/QUIC from WireGuard peers remains fail-closed.
- **Standard WireGuard `.conf` files** work via `upstream.type: "wireguard"` for both TCP and UDP/QUIC. The strict parser rejects non-standard extensions (`Reserved`, AmneziaWG fields) and script directives (`PostUp`/`PreDown`/`SaveConfig`).
- **Kernel-level packet interceptors** (`nfqueue` / `WinDivert`) are not integrated because they do not expose a proxy port and conflict with SplitGate's single-binary, unprivileged, driver-free model.

## Honest Limitations

- **ECH (`0xFE0D`)**: outer cover SNI is intentionally ignored; falls back to DNS cache → destination IP (or `"unknown"`).
- **Raw QUIC/UDP without DNS cache hit**: cannot reveal a hostname passively and is attributed to destination IP (or `"unknown"`).
- **IPv4-only WireGuard tunnel pool**: Stage 2A/2B assigns IPv4 (`10.66.0.0/24`) only; IPv6 tunnel addressing is not implemented.
- **Windows secrets**: use `password_env` (DPAPI / Windows Credential Manager is not enabled; POSIX `0600`/`0700` permission warnings apply only on non-Windows OSes).
- **DDNS endpoints**: WireGuard upstream hostname endpoints are resolved once at startup.
- **Server key generation before enabling WG**: calling `POST /api/peers` (Web UI) or `splitgate peer add` creates `wg_server.key` (`0600`) if missing even while `wg.enabled` is `false`.
- **SSRF check scope**: post-DNS IP validation runs on `direct` dials (and `wireguard` upstream hostname lookups); for `socks5`/`http` upstreams, DNS resolves on the upstream proxy.
- **Upstream UDP**: requires `upstream.type: "wireguard"`; for `socks5`/`http`/`none`, upstream-routed UDP fails closed.

## Configuration Highlights

```json
{
  "listen": { "socks5": "127.0.0.1:1080", "http": "127.0.0.1:8080", "allow_non_loopback": false },
  "rules": { "file": "rules.txt", "default_action": "direct" },
  "upstream": { "type": "none", "address": "", "username": "", "password_env": "", "timeout_seconds": 15 },
  "quota": { "monthly_limit_bytes": 53687091200, "warn_thresholds": [80, 95], "hard_cap": false, "reset_day": 1 },
  "privacy": { "aggregate_only": false, "retention_days": 90 },
  "ssrf": { "allow_private_cidrs": [] }
}
```

To route selected rules through an existing local or remote SOCKS5/HTTP upstream, set `upstream.type` to `"socks5"` or `"http"`, set `upstream.address`, and add `upstream *.example.net` in `rules.txt`. Optional `wg.peers_file` (default `"peers.json"`, relative to `config.json`) lets you store peer state in a writable directory such as `/var/lib/splitgate/peers.json` when `/etc/splitgate` is mounted read-only.

## Release Status

- **Stage 1:** Local SOCKS5/HTTP proxy, routing rules, SSRF guard, SQLite quota tracking. ✅
- **Stage 2A/2B:** Userspace WireGuard inbound & outbound (`wireguard-go` + `gvisor/netstack`), QR peer provisioning, DNS cache, passive SNI peek, UDP/QUIC over WireGuard upstream. ✅
- **Stage 3:** Token-protected loopback Web UI (`127.0.0.1:0`), `splitgate doctor`. ✅
- **Stage 4:** Hardened systemd/Docker packaging, cross-platform release CI, `checksums.txt`, and `attest-build-provenance`. ✅

## License

MIT — see [LICENSE](LICENSE).
