# Changelog

All notable changes to SplitGate are documented in this file.

## [0.1.2] - 2026-12-30

### Fixed
- **WireGuard inbound packet drop (`internal/inbound/wg/tun.go`)**: changed gVisor `stack.Options.HandleLocal` from `true` to `false`. With `HandleLocal: true` and `SetPromiscuousMode(true)`, gVisor calls `AcquireAssignedAddress(srcIP, true)` and drops 100% of incoming peer packets as `InvalidSourceAddressesReceived`.
- **Streaming `rx`/`tx` accounting for long-lived connections (`internal/router/router.go`, `internal/inbound/wg/server.go`)**: both TCP `Relay` and UDP `relayUDP` now record `requests=1` once and flush accumulated `rx`/`tx` byte deltas (`atomic.Int64.Swap(0)` via `RecordBytes`) periodically (`DefaultRelayFlushFreq = 5s`, configurable via `router.Options.RelayFlushFreq`) and once on close, so quota usage and `hard_cap` update while streams are still open.

### Tests
- Added `TestFullEncryptedWGTunnelEndToEnd` verifying a real encrypted WireGuard tunnel (with PSK) between `outbound.WireGuardDialer` and `wg.Server` for blocked DNS (`NXDOMAIN`), allowed DNS (`NOERROR`), TCP HTTP GET (`200 OK`), and per-peer SQLite accounting (`peer="phone-1"`).
- Added `TestRelayStreamsBytesAndTriggersHardCapBeforeClose` confirming live byte flushing and `hard_cap` enforcement before a long-lived connection closes.

## [0.1.1] - 2026-12-30

### Changed & Added
- Added configurable `wg.peers_file` (default `"peers.json"`, resolved relative to `config.json`) in `WGConfig`, preserving backward compatibility with existing configs that omit `peers_file`.
- Replaced hardcoded `peers.json` path lookups in `cmdRun`, `cmdPeerAdd`, `cmdPeerList`, and `cmdPeerRevoke` with `cfg.WG.PeersFile`.
- Updated `splitgate doctor` to check `0600` permissions (on non-Windows) for `cfg.WG.PeersFile` when present (it may contain `preshared_key`).
- Clarified read-only `/etc/splitgate` deployment in `packaging/systemd/splitgate.service` and container port-forwarding (`0.0.0.0` + `allow_non_loopback=true` + `listen.auth`), writable `/var/lib/splitgate/` paths, and loopback Web UI note in `packaging/docker-compose.example.yml`.
- Bumped `Dockerfile` default `ARG VERSION=0.1.1` and `packaging/docker-compose.example.yml` image tag to `splitgate:0.1.1`.
- Documented `wg.peers_file` and neutral third-party client compatibility notes in `README.md` and `docs/GUIDE_RU.md`.
- Added unit tests covering `wg.peers_file` resolution/CLI paths and `doctor` behavior when `peers_file` is missing or in a separate directory.

## [0.1.0] - 2026-12-29

Initial public release covering Stages 1–4.

### Stage 1 — Local Proxy MVP
- Pure-Go static binary (`CGO_ENABLED=0`) using `modernc.org/sqlite` (WAL mode).
- Local SOCKS5 (`CONNECT`) and HTTP (`CONNECT` + plain HTTP) proxy defaulting to `127.0.0.1:1080` and `127.0.0.1:8080`.
- Rule engine (`block` -> `direct` -> `upstream` -> `rules.default_action`) for exact domains, `*.suffix` wildcards, IP literals, and IPv4/IPv6 CIDRs with hot-reload.
- Default-deny SSRF guard blocking loopback, RFC 1918, CGNAT, link-local/metadata (`169.254.169.254`), multicast, reserved, and zoned IPv6 addresses, with post-DNS rebinding defense on `direct` dials.
- Hard `64 KiB` HTTP request header limit (`431 Request Header Fields Too Large`, unrestricted body/tunnel after `\r\n\r\n`) and `max_conns` semaphore (default `1024`) with rate-limited rejection logging.
- Traffic and quota accounting (`rx`/`tx` bytes, billing cycle, `80%`/`95%` alerts, optional `hard_cap`, `privacy.aggregate_only`, `privacy.retention_days`).

### Stage 2A & 2B — Userspace WireGuard Inbound/Outbound & Topologies
- Optional userspace WireGuard inbound (`wg.enabled: false` by default) built on `wireguard-go` + `gvisor/netstack` with zero `wg-quick`, shell calls, or OS route changes.
- Built-in tunnel DNS (`10.66.0.1:53`) enforcing `block`/SSRF rules (`NXDOMAIN` + blocked metrics), `1232`-byte query cap, per-peer rate limit (`60 QPS`), bounded forward semaphore (`64`, returning `SERVFAIL` when full), and peer-isolated LRU TTL DNS cache (`8192` entries, `30s..3600s`).
- Passive read-only TLS ClientHello SNI peek on TCP/443 (`<= 16 KiB`) taking precedence over DNS cache for non-ECH SNI, while honestly falling back to `DNSCache -> dstIP` (or `"unknown"`) on ECH (`0xFE0D`), non-TLS, or raw QUIC/UDP.
- CIDR rule evaluation via `Router.DecideResolved(domain, dstIP)` for both TCP and UDP.
- Peer provisioning (`splitgate peer add|list|revoke`) with CSPRNG keys, strict `^[a-z0-9_-]{1,32}$` validation, unique IPv4 pool allocation, strict `<= 64 KiB` `.conf` parser (single `[Interface]`/`[Peer]`, no duplicates or script keys), terminal half-block QR, one-time client private key delivery (never stored in `peers.json`), and live IPC removal + connection termination on revoke.
- Userspace WireGuard outbound (`upstream.type: "wireguard"`, `upstream.wg_config_file`) supporting TCP and UDP/QUIC with `HasDNS()` fallback to `dstIP`, while TCP-only upstreams (`socks5`/`http`/`none`) fail closed for UDP.
- Added [docs/TOPOLOGIES.md](docs/TOPOLOGIES.md) and [docs/TOPOLOGIES_RU.md](docs/TOPOLOGIES_RU.md).

### Stage 3 — Loopback Web UI & Diagnostics
- Added `Store.DailySeries` (`GROUP BY day, route`) and `Store.JournalMode`.
- Embedded loopback-only Web UI (`webui.enabled: false` by default, `127.0.0.1:0`, pure HTML/CSS/vanilla JS via `//go:embed`, zero CDN or `innerHTML`/`eval`/inline scripts).
- Per-process 32-byte CSPRNG session token (`/?token=...` -> `303` redirect to `HttpOnly; SameSite=Strict` cookie), strict `Host`/`Origin`/`Sec-Fetch-Site` validation, strict CSP, and `Cache-Control: no-store` on `/api/*`.
- Quota progress bar, daily SVG chart + table, quick domain routing (`direct`/`upstream`/`block`), device list/revoke, and one-time peer creation modal with PNG QR data URL and `.conf` download.
- Added `splitgate doctor [--config PATH] [--json]` (non-destructive on fresh configs without creating `splitgate.db`, checks permissions, `rules.txt`, ports, SQLite WAL, upstream TCP/WG `.conf`/DNS/DDNS, WG inbound UDP/NAT/DNS, Web UI loopback).

### Stage 4 — Packaging, Hardening & Release Automation
- Added hardened `Dockerfile`, `.dockerignore`, `packaging/systemd/splitgate.service`, `packaging/systemd/splitgate-user.service`, and `packaging/docker-compose.example.yml`.
- Added `.github/workflows/release.yml` building 5 static `CGO_ENABLED=0` binaries with `-trimpath -ldflags="-s -w -X main.version=..."`, `checksums.txt`, and `actions/attest-build-provenance@v4`.
- Enabled `go test -race -count=1 ./...` on `ubuntu-latest` in CI.
