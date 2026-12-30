//! Underlay tiers, taken from the physical medium that the discovery adapter reports. An address range or an interface name says nothing about the medium, so neither is ever consulted.

use std::net::{IpAddr, SocketAddr};

use fabric_schema::identity::{derive_underlay_ula, FabricId, HostId};
use fabric_schema::resources::PairwiseLinkTier;
use fabric_traits::{UnderlayMedium, UnderlayPath};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

/// Order in which the paths to a peer are preferred.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(index_only)]
pub enum UnderlayTier {
    #[n(0)]
    DirectThunderbolt,
    #[n(1)]
    DirectLan,
    #[n(2)]
    Wan,
}

impl UnderlayTier {
    pub const fn from_medium(medium: UnderlayMedium) -> Self {
        match medium.link_tier() {
            PairwiseLinkTier::ThunderboltUsb4 => Self::DirectThunderbolt,
            PairwiseLinkTier::LanDirect => Self::DirectLan,
            PairwiseLinkTier::WanDirect | PairwiseLinkTier::BlindRelay => Self::Wan,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectThunderbolt => "direct-thunderbolt",
            Self::DirectLan => "direct-lan",
            Self::Wan => "wan",
        }
    }
}

/// Address at which a host answers its peers, with the tier of the medium behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct UnderlayAddr {
    #[n(0)]
    pub tier: UnderlayTier,
    /// `host:port`.
    #[n(1)]
    pub addr: String,
    #[n(2)]
    pub iface: String,
    #[n(3)]
    pub ula_v6: String,
}

/// Tier of a local underlay, or `None` when no peer can be given its address: the medium is unknown, there is no usable address, or the address is link-local on something other than a direct cable.
pub fn classify_underlay_path(path: &UnderlayPath) -> Option<UnderlayTier> {
    let medium = path.medium?;
    let ip = path.local_addr;
    let link_local = match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    if ip.is_unspecified() || ip.is_loopback() || (link_local && !path.is_link_local_cable()) {
        return None;
    }
    Some(UnderlayTier::from_medium(medium))
}

/// Addresses for this host to advertise: those of its classified underlays, best tier first, then `advertise_addr`, which the operator configures for peers beyond the site and which may be empty.
///
/// An IPv6 link-local address is left out, because it means nothing without the scope id of the peer's own interface.
pub fn advertised_underlays(
    paths: &[UnderlayPath],
    fabric_id: FabricId,
    host_id: &HostId,
    listen_port: u16,
    advertise_addr: &str,
) -> Vec<UnderlayAddr> {
    let mut found: Vec<UnderlayAddr> = Vec::new();
    let mut add = |tier, addr: String, iface: &str| {
        if !found.iter().any(|known| known.addr == addr) {
            found.push(UnderlayAddr {
                tier,
                addr,
                iface: iface.to_owned(),
                ula_v6: derive_underlay_ula(fabric_id, host_id, iface).to_string(),
            });
        }
    };
    for path in paths {
        let Some(tier) = classify_underlay_path(path) else {
            continue;
        };
        if matches!(path.local_addr, IpAddr::V6(ip) if ip.is_unicast_link_local()) {
            continue;
        }
        let addr = SocketAddr::new(path.local_addr, listen_port).to_string();
        add(tier, addr, &path.interface_name);
    }
    if !advertise_addr.is_empty() {
        add(UnderlayTier::Wan, advertise_addr.to_owned(), "wan");
    }
    found.sort_by(|a, b| (a.tier, &a.addr).cmp(&(b.tier, &b.addr)));
    found
}

/// The addresses a peer advertised, with the tier each has from this host.
///
/// - An address that a `/32` transit route leads to, or that is the neighbour such a route goes through, has the tier of the cable the route leaves by.
/// - Any other address has the tier the peer gave it, but none better than the best medium of this host, since both ends of a cable have its medium. For a link-local address only the link-local cables of this host count, and without one the address is dropped.
/// - An IPv6 link-local address is always dropped, because a peer cannot know the scope id that this host would need.
pub fn reachable_underlays(
    local: &[UnderlayPath],
    advertised: &[UnderlayAddr],
) -> Vec<UnderlayAddr> {
    advertised
        .iter()
        .filter_map(|peer| {
            let ip = peer.addr.parse::<SocketAddr>().ok().map(|addr| addr.ip());
            let tier = match ip.and_then(|ip| routed_tier(local, ip)) {
                Some(tier) => tier,
                None => peer.tier.max(best_local_tier(local, ip)?),
            };
            Some(UnderlayAddr {
                tier,
                ..peer.clone()
            })
        })
        .collect()
}

/// Best tier at which this host could reach `ip`, which is `None` for a host name, or `None` when no local underlay leads to a link-local `ip`.
fn best_local_tier(local: &[UnderlayPath], ip: Option<IpAddr>) -> Option<UnderlayTier> {
    match ip {
        Some(IpAddr::V6(ip)) if ip.is_unicast_link_local() => None,
        Some(IpAddr::V4(ip)) if ip.is_link_local() => local
            .iter()
            .filter(|path| path.is_link_local_cable())
            .filter_map(classify_underlay_path)
            .min(),
        _ => Some(
            local
                .iter()
                .filter_map(classify_underlay_path)
                .min()
                .unwrap_or(UnderlayTier::Wan),
        ),
    }
}

/// Tier of the best direct cable that a transit route to or through `ip` leaves by.
fn routed_tier(local: &[UnderlayPath], ip: IpAddr) -> Option<UnderlayTier> {
    local
        .iter()
        .filter(|path| path.medium.is_some_and(UnderlayMedium::is_direct_cable))
        .filter(|path| {
            path.transit_routes
                .iter()
                .any(|route| ip == route.destination || ip == route.via)
        })
        .filter_map(classify_underlay_path)
        .min()
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use fabric_traits::TransitRoute;

    use super::*;

    const PORT: u16 = 19471;

    fn path(name: &str, medium: Option<UnderlayMedium>, ip: [u8; 4]) -> UnderlayPath {
        UnderlayPath {
            underlay_id: name.into(),
            interface_name: name.into(),
            medium,
            local_addr: IpAddr::from(ip),
            mtu: 1500,
            transit_routes: Vec::new(),
        }
    }

    fn peer(tier: UnderlayTier, addr: &str) -> UnderlayAddr {
        UnderlayAddr {
            tier,
            addr: addr.into(),
            iface: "peer0".into(),
            ula_v6: "fd00::1".into(),
        }
    }

    fn advertised(paths: &[UnderlayPath], advertise_addr: &str) -> Vec<(UnderlayTier, String)> {
        advertised_underlays(
            paths,
            FabricId([1; 5]),
            &HostId([2; 32]),
            PORT,
            advertise_addr,
        )
        .into_iter()
        .map(|found| (found.tier, found.addr))
        .collect()
    }

    fn reachable(
        local: &[UnderlayPath],
        advertised: &[UnderlayAddr],
    ) -> Vec<(UnderlayTier, String)> {
        reachable_underlays(local, advertised)
            .into_iter()
            .map(|found| (found.tier, found.addr))
            .collect()
    }

    #[test]
    fn the_medium_alone_sets_the_tier() {
        // Each interface name and address suggests another tier than the medium.
        for (name, medium, ip, tier) in [
            (
                "en5",
                UnderlayMedium::Thunderbolt,
                [169, 254, 12, 1],
                UnderlayTier::DirectThunderbolt,
            ),
            (
                "eth0",
                UnderlayMedium::UsbNcm,
                [192, 0, 2, 1],
                UnderlayTier::DirectThunderbolt,
            ),
            (
                "bridge0",
                UnderlayMedium::DirectEthernet,
                [169, 254, 12, 1],
                UnderlayTier::DirectLan,
            ),
            (
                "tb0",
                UnderlayMedium::Lan,
                [198, 51, 100, 7],
                UnderlayTier::DirectLan,
            ),
            (
                "tb2",
                UnderlayMedium::Wifi,
                [198, 51, 100, 8],
                UnderlayTier::DirectLan,
            ),
            (
                "tb1",
                UnderlayMedium::Wan,
                [192, 0, 2, 9],
                UnderlayTier::Wan,
            ),
        ] {
            assert_eq!(
                classify_underlay_path(&path(name, Some(medium), ip)),
                Some(tier),
                "{name}"
            );
        }
    }

    #[test]
    fn a_path_of_unknown_medium_has_no_tier() {
        for name in ["bridge0", "tb0", "eth0", "wan"] {
            for ip in [[169, 254, 12, 1], [192, 0, 2, 1]] {
                assert_eq!(
                    classify_underlay_path(&path(name, None, ip)),
                    None,
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn a_link_local_address_counts_only_on_a_direct_cable() {
        for (medium, tier) in [
            (
                UnderlayMedium::Thunderbolt,
                Some(UnderlayTier::DirectThunderbolt),
            ),
            (
                UnderlayMedium::UsbNcm,
                Some(UnderlayTier::DirectThunderbolt),
            ),
            (
                UnderlayMedium::DirectEthernet,
                Some(UnderlayTier::DirectLan),
            ),
            (UnderlayMedium::Lan, None),
            (UnderlayMedium::Wifi, None),
            (UnderlayMedium::Wan, None),
        ] {
            let link_local = path("if0", Some(medium), [169, 254, 3, 4]);
            assert_eq!(classify_underlay_path(&link_local), tier, "{medium:?}");
        }
    }

    #[test]
    fn an_address_no_peer_can_use_is_not_advertised() {
        let cable = Some(UnderlayMedium::Thunderbolt);
        let scoped = UnderlayPath {
            local_addr: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            ..path("tb0", cable, [0; 4])
        };
        let paths = [
            path("tb1", cable, [0; 4]),
            path("lo", Some(UnderlayMedium::Lan), [127, 0, 0, 1]),
            scoped,
        ];
        assert_eq!(advertised(&paths, ""), []);
    }

    #[test]
    fn advertised_addresses_are_ordered_by_tier_and_named_once() {
        let paths = [
            path("eth0", Some(UnderlayMedium::Lan), [192, 0, 2, 1]),
            path("tb0", Some(UnderlayMedium::Thunderbolt), [169, 254, 12, 1]),
            path("eth1", Some(UnderlayMedium::Lan), [192, 0, 2, 1]),
        ];
        assert_eq!(
            advertised(&paths, "relay.example:19471"),
            [
                (
                    UnderlayTier::DirectThunderbolt,
                    "169.254.12.1:19471".to_owned()
                ),
                (UnderlayTier::DirectLan, "192.0.2.1:19471".to_owned()),
                (UnderlayTier::Wan, "relay.example:19471".to_owned()),
            ]
        );
        // The operator's own address is no reason to call a cable a WAN.
        assert_eq!(advertised(&paths[1..2], "169.254.12.1:19471").len(), 1);
    }

    #[test]
    fn a_transit_route_gives_its_ends_the_tier_of_the_cable() {
        let cable = UnderlayPath {
            transit_routes: vec![TransitRoute {
                destination: Ipv4Addr::new(198, 51, 100, 9),
                via: Ipv4Addr::new(192, 0, 2, 2),
            }],
            ..path("usb0", Some(UnderlayMedium::UsbNcm), [169, 254, 12, 1])
        };
        let lan = path("eth0", Some(UnderlayMedium::Lan), [192, 0, 2, 1]);
        let peers = [
            peer(UnderlayTier::Wan, "198.51.100.9:19471"),
            peer(UnderlayTier::DirectLan, "192.0.2.2:19471"),
            peer(UnderlayTier::Wan, "198.51.100.10:19471"),
        ];
        let tiers: Vec<_> = reachable(&[lan, cable.clone()], &peers)
            .into_iter()
            .map(|(tier, _)| tier)
            .collect();
        assert_eq!(
            tiers,
            [
                UnderlayTier::DirectThunderbolt,
                UnderlayTier::DirectThunderbolt,
                UnderlayTier::Wan
            ]
        );
        // A route that leaves by a shared segment says nothing about a cable.
        let shared = UnderlayPath {
            medium: Some(UnderlayMedium::Lan),
            ..cable
        };
        assert_eq!(reachable(&[shared], &peers[..1])[0].0, UnderlayTier::Wan);
    }

    #[test]
    fn a_peer_cannot_claim_a_better_tier_than_this_host_has() {
        let claims = [peer(UnderlayTier::DirectThunderbolt, "192.0.2.7:19471")];
        for (local, tier) in [
            (vec![], UnderlayTier::Wan),
            (vec![path("en0", None, [192, 0, 2, 1])], UnderlayTier::Wan),
            (
                vec![path("en0", Some(UnderlayMedium::Lan), [192, 0, 2, 1])],
                UnderlayTier::DirectLan,
            ),
            (
                vec![path(
                    "en5",
                    Some(UnderlayMedium::Thunderbolt),
                    [169, 254, 1, 1],
                )],
                UnderlayTier::DirectThunderbolt,
            ),
        ] {
            assert_eq!(reachable(&local, &claims)[0].0, tier, "{local:?}");
        }
    }

    #[test]
    fn a_link_local_peer_is_reached_only_over_a_link_local_cable() {
        let claims = [
            peer(UnderlayTier::DirectThunderbolt, "169.254.12.2:19471"),
            peer(UnderlayTier::DirectThunderbolt, "[fe80::2]:19471"),
        ];
        let lan = path("eth0", Some(UnderlayMedium::Lan), [192, 0, 2, 1]);
        let routed = path("tb0", Some(UnderlayMedium::Thunderbolt), [192, 0, 2, 5]);
        assert_eq!(reachable(&[lan, routed.clone()], &claims), []);
        let cable = path(
            "eth1",
            Some(UnderlayMedium::DirectEthernet),
            [169, 254, 12, 1],
        );
        assert_eq!(
            reachable(&[routed, cable], &claims),
            [(UnderlayTier::DirectLan, "169.254.12.2:19471".to_owned())]
        );
    }

    #[test]
    fn an_advertised_address_keeps_its_wire_form() -> Result<(), minicbor::decode::Error> {
        let addr = peer(UnderlayTier::DirectLan, "a:1");
        let bytes = b"\xa4\x00\x01\x01\x63a:1\x02\x65peer0\x03\x67fd00::1";
        assert_eq!(minicbor::to_vec(&addr).as_deref().ok(), Some(&bytes[..]));
        assert_eq!(minicbor::decode::<UnderlayAddr>(bytes)?, addr);
        Ok(())
    }
}
