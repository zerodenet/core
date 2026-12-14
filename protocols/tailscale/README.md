# tailscale

First-party Tailscale node protocol crate for Zero.

- **Upstream baseline**: [tailscale/tailscale](https://github.com/tailscale/tailscale) tag `v1.106.4` (commit `495fc46e0376ace00c2c941cafd9d43a7be01e73`).
- **Advertised capability version**: `151` (`CAPABILITY_VERSION`). Upstream `v1.106.4` is at `152` (which enables hybrid post-quantum WireGuard handshakes); advertising `151` keeps peers on classic WireGuard handshakes reused from `protocols/wireguard`.
- **Feature status**: opt-in (`--features tailscale`), experimental.

## Feature alignment

| Capability | Status | Notes |
|---|---|---|
| Control plane ts2021 (Noise IK + HTTP/1.1 Upgrade + h2) | ✅ | `/key?v=151`, port 80/443 race, early-payload handling, big-endian transport nonces |
| Auth-key registration (Tailscale & Headscale) | ✅ | `/machine/register`, `NodeKeyExpired` rotation, optional `state_path` persistence; `--TL` tailnet-lock keys rejected |
| Streaming NetMap (`/machine/map`) | ✅ | 4-byte LE + zstd framing, keepalive watchdog (120 s), full & delta updates, lite updates, Noise `PingRequest` HEAD |
| WireGuard data plane | ✅ | Reuses `wireguard::runtime::DynamicDevice` (O(1) multi-peer demux, zero PSK) |
| DERP v2 relay & failover | ✅ | HTTP/1.1 Upgrade, NaCl `crypto_box` handshake, token-bucket rate limit, multi-region pool, IPv4/IPv6/hostname fallback dialing, cross-region home failover with cooldown/backoff, concurrent Netcheck RTT probing with hysteresis & `DERPLatency` reporting |
| Disco, STUN & Portmap NAT traversal | ✅ | `TS💬` NaCl precomputed boxes, Ping/Pong latency scoring with hysteresis, DERP CallMeMaybe, multi-region STUN fallback, symmetric NAT (`MappingVariesByDestIP`) & IPv6 detection, PCP/NAT-PMP/UPnP IGD port mapping, multi-NIC IP discovery, host network-change refresh |
| Exit node & subnet routes | ✅ | Client-side exit selection (IP / name / StableID), fail-closed blackhole when missing, `accept_routes`, SNAT masq |
| Packet filter & inbound reachability | ✅ | ACL rules, TCP SYN vs non-SYN, outbound UDP/SCTP LRU, ICMP/TSMP, fail-closed empty filter |
| MagicDNS | ✅ | `100.100.100.100` / `fd7a:115c:a1e0::53` A/AAAA/PTR wire responder, `ExtraRecords`, split DNS, exit-node DoH target |
| Interactive browser login / Tailnet Lock / Hybrid PQ | ❌ | Out of scope for initial delivery |

## Crate layout

- `src/validation.rs`: `#![no_std]` config validation surface consumed by `zero-config`.
- `src/key.rs`: typed `mkey:` / `nodekey:` / `discokey:` / `nlpub:` / `privkey:` keys.
- `src/tailcfg.rs` + `src/tailcfg/`: Tailscale v1.106.4 control-plane JSON ADTs.
- `src/netmap.rs`: `NetMap` state and delta application.
- `src/http1.rs`: minimal HTTP/1.1 `GET` and `101 Upgrade` client over caller streams.
- `src/noise.rs` + `src/noise/`: ts2021 Noise IK handshake and `0x04` transport framing.
- `src/control.rs` + `src/control/`: `Ts2021Client` (`h2`), `/machine/register`, `/machine/map`.
- `src/derp.rs` + `src/derp/`: DERP v2 framing, handshake, client, and token-bucket limiter.
- `src/disco.rs` & `src/stun.rs`: Disco NaCl box codec and STUN Binding codec.
- `src/routes.rs`, `src/filter.rs`, `src/dns.rs`, `src/magicsock.rs`, `src/state.rs`: sans-IO routing, ACL/SNAT filter, MagicDNS, magicsock path selector, and key persistence.
- `src/runtime.rs` + `src/runtime/`: async `TailscaleNode` orchestrated exclusively through host-provided `NodeTransport` and `NodeTaskSpawner`.
