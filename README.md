# `overwire` — Mesh L3 WireGuard & ip6tnl Tunnel Controller for Fabric

Public, independently published pure-Rust component repository for **[Fabric](https://github.com/ExaDev/fabric)** (Workstream **W2**, Layer 1; tracked in [`ExaDev/fabric#5`](https://github.com/ExaDev/fabric/issues/5)).

## Scope & Strict Architectural Boundary

- **In Scope:** Derives self-certifying `underlay_ula/128` and `wg_vip` addresses, configures 1:1 WireGuard tunnels and `ip6tnl external` encapsulation (`encaplimit none`, proto-41 drop, bilateral `PeeringGrant` binding), manages `MPTCP_PM_TYPE_USERSPACE` / ECMP subflows, NAT46/NAT64, blind UDP relays, `.fabric.internal` DNS, out-of-band `PSK_*` rotation, and `P0`–`P5` QoS shaping (implementing `WgVipController`).
- **Observability Boundary:** Instruments strictly against the **OpenTelemetry Rust API** (`traces`/`metrics`/`logs`) and W3C Trace Context—zero OTLP SDK or collector coupling.
- **Out of Scope:** MicroVM lifecycle, OCI unpacking, storage write leases, and terminal/client proxies.
- **Language Policy:** 100% pure Rust in git (all bindings, eBPF, and tooling compiled/emitted from Rust).

## Modules

- **`underlay`** sorts the addresses of a host into tiers by the medium that `linkd` reports, never by the address itself. A `169.254.0.0/16` cable address or a `/32` transit route counts as a direct link.
- **`direct_links`** turns `linkd-fabric` into `UnderlayDiscovery`. `DirectLinkMonitor` probes the direct links of each peer when they change and at a fixed period, and drains the MPTCP path of a cable that is gone.
- **`multipath`** ranks the addresses of a peer. An address that failed ranks behind the others until it answers a probe after its cooldown, and a direct link that takes `DIRECT_LINK_RTT` or longer to answer ranks as a WAN path.
- **`vip`** and **`tunnel`** decide which packets a tunnel may unpack: those from the owner of the inner source, those that the previous host of an address forwards for a short time after it moved, and those under a `PeeringGrant`.
- **`tunnel_filter`** (Linux, feature `loader`) enforces the same decisions in the kernel.
- **`psk`** asks a peer for a new preshared key when traffic meets a `last_handshake` that does not advance.
- **`route_table`** is the `RouteTableSync` that a host gives to `sockbridge`.

## Kernel filter

`TunnelFilter::attach` needs root and Linux 6.6 or later. It filters for as long as it is alive, so keep it until the tunnel is down. Call `set_rules` with `OverwireController::admission_rules` after every change of an owner, a move or a grant, and `guard_new_interfaces` after an interface is added.

The feature `ebpf` also compiles the programs in `overwire-ebpf` and embeds them. That needs `bpf-linker` and the nightly toolchain that `overwire-ebpf/rust-toolchain.toml` names. With `loader` alone the caller passes the object in.

## Pins

`fabric-schema`, `fabric-traits` and `linkd-fabric` have to name one fabric revision. Cargo builds two revisions of a repository as two crates, whose traits do not match, and `[patch]` cannot replace a git source by another revision of the same one. A new fabric revision therefore goes into `linkd` first, then here, then into whatever uses `overwire`.
