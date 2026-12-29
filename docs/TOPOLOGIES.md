# SplitGate Topologies

SplitGate supports three practical deployment layouts without OS route manipulation, `wg-quick`, or TLS MITM.

## 1. Single PC (Stage 1: Local Proxy)

```text
Browser / App  --->  127.0.0.1:1080 (SOCKS5) / 127.0.0.1:8080 (HTTP)
                                |
                          SplitGate (rules + quota + SSRF guard)
                         /                                \
                     direct                            upstream
                                               (socks5 / http / wireguard)
```

- **When to use:** You only need split routing and traffic quota tracking on one workstation.
- **Requirements:** No inbound ports, no port forwarding, no public IP, `wg.enabled: false`.
- **Notes:**
  - On Windows, store upstream/proxy credentials via `password_env` (DPAPI is not enabled).
  - Post-DNS SSRF validation runs on `direct` dials; for `socks5`/`http` upstreams, DNS resolves on the upstream proxy.
  - With `upstream.type: "wireguard"`, SplitGate runs a userspace WireGuard client (`wireguard-go` + `gvisor/netstack`) with zero host route changes.

## 2. Home Host with Public IPv4 (or Routable IPv6)

```text
Phone / Laptop (WireGuard app)
        |  UDP :51820 (encrypted)
        v
Home Router (forward 1 UDP port -> PC)
        |
        v
Home PC running SplitGate (wg.enabled: true, built-in DNS 10.66.0.1:53)
        |
        +-- direct  ---> Home ISP
        +-- upstream ---> SOCKS5 / HTTP / WireGuard upstream
```

- **When to use:** Your ISP gives you a public IPv4 (or routable IPv6) and you want phone/tablet traffic split-routed through your home PC.
- **Requirements:**
  - One forwarded UDP port (default `51820/udp`) on your home router.
  - Home PC stays powered on while remote clients connect.
  - Sufficient **home upload bandwidth**: every byte returned to the phone consumes home download **and** upload.
- **Caveats:**
  - Stage 2A tunnel pool is **IPv4-only** (`10.66.0.0/24`); IPv6 tunnel addressing is not assigned yet.
  - Client `PrivateKey` is emitted once on `splitgate peer add` and is not stored in `peers.json`.
  - ECH (`0xFE0D`) and raw QUIC/UDP without a DNS cache hit cannot reveal a domain name and are honestly attributed to destination IP (or `"unknown"`).
  - UDP traffic matching an `upstream` rule requires `upstream.type: "wireguard"`; for `socks5`/`http`/`none` upstreams it fails closed (dropped, never leaked via `direct`).

## 3. Home Host Behind CGNAT (Tailscale or Minimal VPS Relay)

```text
Option A (Tailscale mesh — no public port forwarding):
Phone (WireGuard) --over Tailscale--> Home PC (SplitGate wg.enabled: true) -> direct / upstream

Option B (Minimal VPS UDP relay):
Phone (WireGuard) ---> VPS (UDP forwarder / relay, public IP) ---> Home PC (SplitGate) -> direct / upstream
```

- **When to use:** Your home ISP uses CGNAT (no inbound IPv4 forwarding possible).
- **Requirements:**
  - Option A: Tailscale installed on phone and home PC (note: running two system VPN profiles simultaneously on iOS/Android is generally unsupported by the OS, so Option A is easiest from a laptop or router/subnet node, whereas Option B works natively with the phone's WireGuard app).
  - Option B: A minimal VPS with a public IP forwarding a single UDP port to the home PC over a persistent tunnel.
  - Same home PC uptime and upload-bandwidth constraints as Topology 2.

## Legal / Provider Notice

Always check your ISP, VPS, and upstream proxy terms of service and billing quotas. SplitGate does not bypass carrier billing, DPI, or access restrictions, and does not ship country-specific domain lists.
