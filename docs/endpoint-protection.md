# Endpoint Protection — Design

This document describes how `my-reverse-proxy` defends listening endpoints from noisy or malicious clients with the **minimum** amount of work per dropped connection. Defenses are layered: a per-IP blocklist short-circuits known-bad sources at accept-time, and silent-drop semantics make the proxy indistinguishable from a closed port for unknown SNI / Host.

## Goals

- Spend zero CPU on TLS handshake / HTTP parsing for IPs that have already misbehaved.
- Reveal nothing about which endpoints are configured: unknown SNI / Host → just close TCP, no TLS Alert, no HTTP response.
- Never block legitimate clients: a successful TLS handshake or successful endpoint resolution forgives the soft failures of the IP. The hard ones - a wrong key, a wrong password - stay for their window.
- Bound memory: blocklist self-prunes via a periodic GC tick.

## Layers

```
                  TCP accept
                      │
                      ▼
        ┌───────────────────────────┐
        │   ip_blocklist.is_blocked │ ── yes ──► drop tcp_stream, continue
        └───────────────────────────┘
                      │ no
                      ▼
       ┌──────────────────────────────┐
       │  TLS lazy_accept (10s timeout)│
       └──────────────────────────────┘
              │ ok                │ err
              ▼                   ▼
   register_success(ip)    register_failure(ip)
              │                   │
              ▼                   ▼
       endpoint_info        drop tcp_stream
              │
              ▼
   ┌──────────────────────────┐
   │  H1: read_headers + Host │
   └──────────────────────────┘
        │ ok          │ err / garbage
        ▼             ▼
register_success(ip)  register_failure(ip), drop
        │
        ▼
   ┌────────────────────────────────────┐
   │ every request, h1 and hyper alike: │
   │ too_many_requests(client)          │ ── blocked, or over rate_limit ──► 429
   └────────────────────────────────────┘
        │ no
        ▼
   oauth, sign-in, api_keys_auth ── a wrong secret ──► register_failure(client, Hard)
```

The accept-time check is about the peer of the connection. The check of a request is about its **client**: the same address or, on a connection from Cloudflare, the one of `CF-Connecting-IP`, and on one of the endpoint's `load_balancer`, the one the balancer tells - neither is ever counted itself, so a client behind them is only ever refused here. It also covers the connections a client had before it was blocked.

## Per-IP blocklist — `IpBlocklist`

Implementation: [src/app/ip_blocklist.rs](../src/app/ip_blocklist.rs). Backed by `parking_lot::Mutex<AHashMap<ClientKey, IpEntry>>`; a `ClientKey` ([src/types/client_key.rs](../src/types/client_key.rs)) is an IPv4 address or the /64 network of an IPv6 one, as in `rate_limit`.

Parameters (constants in the same file):

| Constant | Value | Purpose |
|---|---|---|
| `WINDOW_SECS` | 15 | Window for fail counting |
| `HARD_FAIL_THRESHOLD` | 5 | Hard failures within the window that trigger a block |
| `SOFT_FAIL_THRESHOLD` | 30 | Soft failures within the window that trigger a block |
| `BLOCK_SECS` | 300 (5 min) | Duration of an active block |

Never counted and never blocked: an address of `global_settings.ip_blocklist_white_list`, the `load_balancer` of an endpoint, and a server of Cloudflare.

### API

- `is_blocked(&IpAddr) -> bool` — called from the accept-loop.
- `blocked_for(&IpAddr) -> Option<u64>` — the seconds left of the block, for the `Retry-After` of a refused request. Called for every request (`HttpEndpointInfo::too_many_requests`), so it takes no lock while nobody is blocked.
- `register_failure(IpAddr, FailureSeverity)` — increments the counter of the severity; sets `blocked_until = now + 5m` once its threshold is hit.
- `register_success(&IpAddr)` — forgives the soft failures.
- `unblock(&IpAddr) -> bool` — admin override (Swagger endpoint).
- `cleanup() -> usize` — drops expired blocks and stale window entries; returns the count of currently active blocks (used to push the prometheus gauge).

## What counts as a failure

| Source | Severity | When | Where |
|---|---|---|---|
| Credentials | hard | A wrong key of `api_keys_auth`, a wrong client secret or consent password of `oauth` | [src/api_keys/mod.rs](../src/api_keys/mod.rs), [src/h1_proxy_server/pipeline/oauth_gate.rs](../src/h1_proxy_server/pipeline/oauth_gate.rs), [src/http_proxy_pass/handle_oauth.rs](../src/http_proxy_pass/handle_oauth.rs) |
| No key | soft | A request without an `X-Api-Key` where `api_keys_auth` asks for one | [src/api_keys/mod.rs](../src/api_keys/mod.rs) |
| Not TLS | hard | Bytes on a TLS port which are no ClientHello | [src/tcp_listener/https/utils.rs](../src/tcp_listener/https/utils.rs) (`TlsAcceptError::block_severity`) |
| TLS handshake | soft | No matching SNI, no client certificate where one is required, a handshake which fails | the same |
| H1 garbage payload | soft | `HeadersParseError`, `ChunkHeaderParseError`, `ParsingPayloadError` from the client | [src/h1_proxy_server/pipeline/reader.rs](../src/h1_proxy_server/pipeline/reader.rs) |

A request whose `Host` no endpoint of the port has (`HttpConfigurationIsNotFound`) is **not** a failure: a browser reuses its connection for another name of the certificate, and an endpoint may have been taken away under a connection.

`BufferAllocationFail` is **not** a failure — it's a server-side OOM, not the client's fault.

H2 traffic is not counted at the framing layer: hyper closes a connection which breaks it. The credentials of its requests are counted as those of h1.

## What clears the counter

| Trigger | What it clears | Where |
|---|---|---|
| TLS handshake completes successfully | the soft failures | [src/tcp_listener/https/handle_connection.rs](../src/tcp_listener/https/handle_connection.rs) |
| H1 endpoint info resolves on the first request of a connection | the soft failures | [src/h1_proxy_server/pipeline/reader.rs](../src/h1_proxy_server/pipeline/reader.rs) |
| Admin calls `POST /api/IpBlocklist/Unblock` | everything, the block too | [src/http_server/controllers/ip_blocklist/unblock_action.rs](../src/http_server/controllers/ip_blocklist/unblock_action.rs) |

## Silent-drop semantics

Unknown SNI or Host **never** triggers a TLS Alert or HTTP response. The TCP socket is just closed. From an attacker's perspective the port is indistinguishable from a closed/firewalled port. This:

- Prevents endpoint enumeration (no `404 Configuration is missing` page).
- Avoids handing the attacker timing/protocol oracles.
- Keeps work per dropped connection minimal: no template render, no socket write.

## Garbage Collection

`IpBlocklistGcTimer` ([src/timers/ip_blocklist_gc_timer.rs](../src/timers/ip_blocklist_gc_timer.rs)) ticks every 60 s as part of the existing `gc_connections_time` timer schedule. Each tick:

1. `cleanup()` drops entries whose block has expired and whose fail-window is over.
2. The remaining count of currently-blocked IPs is pushed to the `ip_blocklist_size` Prometheus gauge.

Memory is therefore bounded by the active blocks and the clients which failed between two ticks. An address has to finish a TCP handshake to be there, so it can not be made up.

## Swagger / Admin endpoints

Both registered in [src/http_server/builder.rs](../src/http_server/builder.rs) under controller name `IpBlocklist`:

- `GET /api/IpBlocklist/Check?ip=1.2.3.4` → `{ ip, blocked }`
- `POST /api/IpBlocklist/Unblock` (form `ip=1.2.3.4`) → `{ ip, removed }`

Use these for verification ("am I banning myself?") and for unblocking after a false positive.

## Metrics

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `ip_blocklist_size` | gauge | — | IPs with `blocked_until > now` at last GC tick |
| `domain_rps` | gauge | `domain` | RPS by Host. Only counted **after** endpoint resolution succeeded — unknown Host headers do not pollute the label set. An endpoint with `track_metrics_by_all_domains: true` counts by the `Host` of the request: the first 1000 names on their own, everything else under `other`. |
| `http1_server_connections` / `http2_server_connections` | gauge | `endpoint` | Currently-open inbound connections **after** they passed routing. |

`tcp_pending_handshake` (TCP coverage between accept and routing) is not tracked yet — see [TODO.md](TODO.md).

## What this does NOT cover

- **Distributed botnets** with many source IPs each below threshold. Defense at this scale belongs to a CDN / fingerprinting layer.
- **SYN flood** — kernel/iptables territory.
- **Volumetric DDoS** — provider/CDN territory.
- **Slowloris-style** held-open TCP sessions: `tls_handshake_timeout`, `header_read_timeout` and the other client timeouts of an endpoint, with `max_connections` and `max_connections_per_ip` of `global_settings` over all of them - see the README.

The whole point is to cheaply absorb **single-source noise** so the rest of the proxy doesn't have to.

## Defaults & tuning

The thresholds (5 hard or 30 soft failures in 15 s, 5 min block) are compiled-in constants. Move them to runtime config if a deployment needs to tune them per environment. The map and timestamps already support hot reconfiguration; no schema migration needed.
