//! Choice of the path to each peer.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;

use crate::underlay::{UnderlayAddr, UnderlayTier};

/// Round trip below which two hosts count as directly linked.
pub const DIRECT_LINK_RTT: Duration = Duration::from_millis(2);

/// Cooldown after the first failure of an address. Each further failure doubles it, up to [`MAX_COOLDOWN_MS`].
pub const BASE_COOLDOWN_MS: u64 = 60_000;
pub const MAX_COOLDOWN_MS: u64 = 4 * BASE_COOLDOWN_MS;

#[derive(Debug, Clone, Copy, Default)]
struct PathHealth {
    rtt: Option<Duration>,
    failures: u32,
    /// Until then the address is a last resort and is not probed.
    cooling_until: Option<BootTime>,
    /// Round trip of the last probe, absent when the address was never probed or has failed since.
    probe_rtt: Option<Duration>,
    /// When an address whose probe was too slow for a direct link is probed again.
    probe_again_at: Option<BootTime>,
}

impl PathHealth {
    fn is_cooling(&self, now: BootTime) -> bool {
        self.cooling_until.is_some_and(|until| now < until)
    }

    /// Whether the last probe showed that the address is not directly linked.
    fn is_distant(&self) -> bool {
        self.probe_rtt.is_some_and(|rtt| rtt >= DIRECT_LINK_RTT)
    }
}

/// Ranks the addresses of each peer by tier and round trip.
///
/// An address that failed rests for a cooldown, during which it is neither probed nor preferred. After the cooldown it is offered for a probe, and it takes its place by tier again as soon as it answers, so traffic returns from a WAN relay to a direct link by itself and never waits on a link that is still dead.
///
/// Health belongs to a peer and an address together, since two peers can have the same link-local address on different cables. Every method that depends on time takes the current [`BootTime`], which must not go backwards between calls.
#[derive(Debug, Default)]
pub struct MultipathRouter {
    health: BTreeMap<HostId, BTreeMap<String, PathHealth>>,
}

impl MultipathRouter {
    /// Records that `peer` answered a request on `addr` in `rtt`. The time includes the work of the peer, so it orders addresses of one tier and does not decide whether the link is direct.
    pub fn record_success(&mut self, peer: HostId, addr: &str, rtt: Duration) {
        let health = self.health_mut(peer, addr);
        health.rtt = Some(rtt);
        health.failures = 0;
        health.cooling_until = None;
    }

    /// Records the bare round trip a probe measured, which decides whether `addr` is directly linked.
    pub fn record_probe(&mut self, peer: HostId, addr: &str, rtt: Duration, now: BootTime) {
        self.record_success(peer, addr, rtt);
        let health = self.health_mut(peer, addr);
        health.probe_rtt = Some(rtt);
        health.probe_again_at = health.is_distant().then(|| later(now, BASE_COOLDOWN_MS));
    }

    /// Puts an address that did not answer into cooldown. A further failure during the cooldown changes nothing, so requests that fail together count once.
    pub fn record_failure(&mut self, peer: HostId, addr: &str, now: BootTime) {
        let health = self.health_mut(peer, addr);
        if health.is_cooling(now) {
            return;
        }
        let doubled = BASE_COOLDOWN_MS.saturating_mul(2u64.saturating_pow(health.failures));
        health.failures = health.failures.saturating_add(1);
        health.probe_rtt = None;
        health.cooling_until = Some(later(now, doubled.min(MAX_COOLDOWN_MS)));
    }

    /// The addresses of `peer`, best first. `fallback` is one more WAN address, such as a relay, and may be empty.
    ///
    /// Addresses in cooldown come last, after those that failed and have not answered since. The others are ordered by tier, then by round trip, with an address that was never measured after the measured ones of its tier.
    pub fn rank_candidates(
        &self,
        peer: HostId,
        underlays: &[UnderlayAddr],
        fallback: &str,
        now: BootTime,
    ) -> Vec<(UnderlayTier, String)> {
        let mut seen = BTreeSet::new();
        let mut ranked: Vec<_> = underlays
            .iter()
            .map(|underlay| (underlay.tier, underlay.addr.as_str()))
            .chain([(UnderlayTier::Wan, fallback)])
            .filter(|(_, addr)| !addr.is_empty() && seen.insert(*addr))
            .map(|(claimed, addr)| {
                let health = self.health(peer, addr).copied().unwrap_or_default();
                let tier = if health.is_distant() {
                    UnderlayTier::Wan
                } else {
                    claimed
                };
                let rtt = health.rtt.unwrap_or(Duration::MAX);
                (health.is_cooling(now), health.failures > 0, tier, rtt, addr)
            })
            .collect();
        ranked.sort_unstable();
        ranked
            .into_iter()
            .map(|(_, _, tier, _, addr)| (tier, addr.to_owned()))
            .collect()
    }

    /// Direct addresses of `peer` worth a probe now: those outside a cooldown that were never probed, that failed since their last probe, or whose last probe is due again because it was too slow for a direct link.
    pub fn stale_higher_tier_candidates(
        &self,
        peer: HostId,
        underlays: &[UnderlayAddr],
        now: BootTime,
    ) -> Vec<String> {
        underlays
            .iter()
            .filter(|underlay| underlay.tier < UnderlayTier::Wan)
            .filter(|underlay| {
                let health = self
                    .health(peer, &underlay.addr)
                    .copied()
                    .unwrap_or_default();
                let due = health.probe_again_at.is_some_and(|at| now >= at);
                !health.is_cooling(now) && (health.probe_rtt.is_none() || due)
            })
            .map(|underlay| underlay.addr.clone())
            .collect()
    }

    /// The address of `peer` that ranks first, with its tier and last round trip.
    pub fn active_summary(
        &self,
        peer: HostId,
        underlays: &[UnderlayAddr],
        fallback: &str,
        now: BootTime,
    ) -> Option<(UnderlayTier, Option<Duration>, String)> {
        let (tier, addr) = self
            .rank_candidates(peer, underlays, fallback, now)
            .into_iter()
            .next()?;
        let rtt = self.health(peer, &addr).and_then(|health| health.rtt);
        Some((tier, rtt, addr))
    }

    /// Forgets everything measured about `peer`, for a host that left the fabric.
    pub fn forget_peer(&mut self, peer: HostId) {
        self.health.remove(&peer);
    }

    fn health(&self, peer: HostId, addr: &str) -> Option<&PathHealth> {
        self.health.get(&peer)?.get(addr)
    }

    fn health_mut(&mut self, peer: HostId, addr: &str) -> &mut PathHealth {
        self.health
            .entry(peer)
            .or_default()
            .entry(addr.to_owned())
            .or_default()
    }
}

fn later(now: BootTime, delta_ms: u64) -> BootTime {
    BootTime::from_millis(now.as_millis().saturating_add(delta_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: HostId = HostId([1; 32]);
    const CABLE: &str = "169.254.12.1:19471";
    const LAN: &str = "192.0.2.1:19471";
    const RELAY: &str = "198.51.100.1:19471";

    fn at(millis: u64) -> BootTime {
        BootTime::from_millis(millis)
    }

    fn underlays() -> Vec<UnderlayAddr> {
        [
            (UnderlayTier::DirectLan, LAN),
            (UnderlayTier::DirectThunderbolt, CABLE),
        ]
        .map(|(tier, addr)| UnderlayAddr {
            tier,
            addr: addr.into(),
            iface: "if0".into(),
            ula_v6: "fd00::1".into(),
        })
        .into()
    }

    fn order(router: &MultipathRouter, peer: HostId, now: BootTime) -> Vec<String> {
        router
            .rank_candidates(peer, &underlays(), RELAY, now)
            .into_iter()
            .map(|(_, addr)| addr)
            .collect()
    }

    fn stale(router: &MultipathRouter, now: BootTime) -> Vec<String> {
        router.stale_higher_tier_candidates(PEER, &underlays(), now)
    }

    #[test]
    fn a_cable_comes_before_a_lan_and_a_lan_before_a_relay() {
        let mut router = MultipathRouter::default();
        assert_eq!(order(&router, PEER, at(0)), [CABLE, LAN, RELAY]);
        router.record_success(PEER, RELAY, Duration::from_micros(10));
        assert_eq!(order(&router, PEER, at(0)), [CABLE, LAN, RELAY]);
    }

    #[test]
    fn a_shorter_round_trip_comes_first_within_a_tier() {
        let mut router = MultipathRouter::default();
        let mut lans = underlays();
        lans[1].tier = UnderlayTier::DirectLan;
        router.record_success(PEER, LAN, Duration::from_micros(900));
        let first = |router: &MultipathRouter| {
            router
                .active_summary(PEER, &lans, "", at(0))
                .map(|(_, rtt, addr)| (rtt, addr))
        };
        assert_eq!(
            first(&router),
            Some((Some(Duration::from_micros(900)), LAN.to_owned()))
        );
        router.record_success(PEER, CABLE, Duration::from_micros(300));
        assert_eq!(
            first(&router),
            Some((Some(Duration::from_micros(300)), CABLE.to_owned()))
        );
    }

    #[test]
    fn each_failure_doubles_the_cooldown_up_to_the_maximum() {
        let mut router = MultipathRouter::default();
        let mut now = 0;
        for cooldown in [60_000, 120_000, 240_000, 240_000, 240_000] {
            router.record_failure(PEER, CABLE, at(now));
            assert_eq!(order(&router, PEER, at(now)), [LAN, RELAY, CABLE]);
            assert!(!stale(&router, at(now + cooldown - 1)).contains(&CABLE.to_owned()));
            now += cooldown;
            assert!(
                stale(&router, at(now)).contains(&CABLE.to_owned()),
                "{cooldown}"
            );
        }
        router.record_success(PEER, CABLE, Duration::from_micros(300));
        router.record_failure(PEER, CABLE, at(now));
        assert!(stale(&router, at(now + BASE_COOLDOWN_MS)).contains(&CABLE.to_owned()));
    }

    #[test]
    fn requests_that_fail_together_count_as_one_failure() {
        let mut router = MultipathRouter::default();
        for now in 0..5 {
            router.record_failure(PEER, CABLE, at(now));
        }
        assert!(stale(&router, at(BASE_COOLDOWN_MS)).contains(&CABLE.to_owned()));
    }

    #[test]
    fn a_failed_link_carries_traffic_again_only_once_it_answers() {
        let mut router = MultipathRouter::default();
        router.record_failure(PEER, CABLE, at(0));
        let recovered = at(BASE_COOLDOWN_MS);
        assert_eq!(order(&router, PEER, recovered), [LAN, RELAY, CABLE]);
        router.record_probe(PEER, CABLE, Duration::from_micros(300), recovered);
        assert_eq!(order(&router, PEER, recovered), [CABLE, LAN, RELAY]);
    }

    #[test]
    fn a_probe_of_two_milliseconds_or_more_is_not_a_direct_link() {
        for (rtt, direct) in [
            (DIRECT_LINK_RTT - Duration::from_nanos(1), true),
            (DIRECT_LINK_RTT, false),
            (Duration::from_millis(40), false),
        ] {
            let mut router = MultipathRouter::default();
            router.record_probe(PEER, CABLE, rtt, at(0));
            let first = order(&router, PEER, at(0)).remove(0);
            assert_eq!(first == CABLE, direct, "{rtt:?}");
            // A distant address may have been slow for a moment only, so it is measured again.
            assert!(!stale(&router, at(BASE_COOLDOWN_MS - 1)).contains(&CABLE.to_owned()));
            assert_eq!(
                stale(&router, at(BASE_COOLDOWN_MS)).contains(&CABLE.to_owned()),
                !direct
            );
        }
    }

    #[test]
    fn an_answered_request_does_not_stand_in_for_a_probe() {
        let mut router = MultipathRouter::default();
        router.record_success(PEER, CABLE, Duration::from_millis(40));
        assert_eq!(order(&router, PEER, at(0))[0], CABLE);
        assert_eq!(stale(&router, at(0)), [LAN, CABLE]);
        router.record_probe(PEER, CABLE, Duration::from_micros(300), at(0));
        assert_eq!(stale(&router, at(0)), [LAN]);
    }

    #[test]
    fn peers_with_the_same_address_do_not_share_its_health() {
        let mut router = MultipathRouter::default();
        let other = HostId([2; 32]);
        router.record_failure(PEER, CABLE, at(0));
        assert_eq!(order(&router, PEER, at(0))[0], LAN);
        assert_eq!(order(&router, other, at(0))[0], CABLE);
        router.forget_peer(PEER);
        assert_eq!(order(&router, PEER, at(0))[0], CABLE);
    }
}
