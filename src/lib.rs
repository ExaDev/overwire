#![forbid(unsafe_code)]
//! `overwire` — Mesh L3 WireGuard & ip6tnl Tunnel Controller for Fabric
//!
//! Derives self-certifying `underlay_ula/128` and `wg_vip` addresses, configures 1:1 WireGuard tunnels and `ip6tnl external` encapsulation (`encaplimit none`, proto-41 drop, bilateral `PeeringGrant` binding), manages `MPTCP_PM_TYPE_USERSPACE` / ECMP subflows, NAT46/NAT64, blind UDP relays, `.fabric.internal` DNS, out-of-band `PSK_*` rotation, and `P0`–`P5` QoS shaping (implementing `WgVipController`).
//!
//! Instrumentation adheres strictly to the OpenTelemetry API boundary.

/// Crate scaffold version aligned with Track 0 contract freeze.
pub const CONTRACT_REVISION: &str = "track-0-scaffold";
