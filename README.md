# `overwire` — Mesh L3 WireGuard & ip6tnl Tunnel Controller for Fabric

Public, independently published pure-Rust component repository for **[Fabric](https://github.com/ExaDev/fabric)** (Workstream **W2**, Layer 1; tracked in [`ExaDev/fabric#5`](https://github.com/ExaDev/fabric/issues/5)).

## Scope & Strict Architectural Boundary

- **In Scope:** Derives self-certifying `underlay_ula/128` and `wg_vip` addresses, configures 1:1 WireGuard tunnels and `ip6tnl external` encapsulation (`encaplimit none`, proto-41 drop, bilateral `PeeringGrant` binding), manages `MPTCP_PM_TYPE_USERSPACE` / ECMP subflows, NAT46/NAT64, blind UDP relays, `.fabric.internal` DNS, out-of-band `PSK_*` rotation, and `P0`–`P5` QoS shaping (implementing `WgVipController`).
- **Observability Boundary:** Instruments strictly against the **OpenTelemetry Rust API** (`traces`/`metrics`/`logs`) and W3C Trace Context—zero OTLP SDK or collector coupling.
- **Out of Scope:** MicroVM lifecycle, OCI unpacking, storage write leases, and terminal/client proxies.
- **Language Policy:** 100% pure Rust in git (all bindings, eBPF, and tooling compiled/emitted from Rust).
