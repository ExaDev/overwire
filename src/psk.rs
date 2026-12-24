//! Out-of-band `PSK_*` WireGuard post-quantum key rotation state machine
//! strictly bound to physical underlays / mailboxes outside `wg-*` interfaces.

use std::collections::BTreeMap;
use std::time::SystemTime;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult, PskProposal};

use crate::ipam::WG_INTERFACE_PREFIX;

/// Retry interval (`5 s`) and active-demand watchdog ceiling (`15 s`) on `CLOCK_BOOTTIME`.
pub const PSK_RETRY_INTERVAL_MS: u64 = 5_000;
pub const PSK_WATCHDOG_TIMEOUT_MS: u64 = 15_000;

/// Age above which a `last_handshake` is stalled. WireGuard starts a new handshake after 120 s (`REKEY_AFTER_TIME`) while there is traffic, and the watchdog allows its own timeout on top.
pub const HANDSHAKE_STALLED_MS: u64 = 120_000 + PSK_WATCHDOG_TIMEOUT_MS;

/// Longest pause between two `PSK_RESYNC_REQ` for one stall. The first pause is [`PSK_WATCHDOG_TIMEOUT_MS`], and each is twice the one before.
pub const MAX_RESYNC_BACKOFF_MS: u64 = 16 * PSK_WATCHDOG_TIMEOUT_MS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Handshake {
    /// As WireGuard reports it, on the wall clock.
    completed: SystemTime,
    /// The same moment on `CLOCK_BOOTTIME`, which a later step of the wall clock does not move.
    completed_boot: BootTime,
}

/// Traffic towards a peer whose handshake is stalled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StalledDemand {
    since: BootTime,
    latest: BootTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Backoff {
    pause_ms: u64,
    until: BootTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct PskSession {
    boot_nonce: [u8; 16],
    current_epoch: u64,
    /// Epoch that the peer has not acknowledged, and when it was last proposed.
    pending: Option<(u64, BootTime)>,
    handshake: Option<Handshake>,
    stalled_demand: Option<StalledDemand>,
    resync: Option<Backoff>,
}

impl PskSession {
    fn is_stalled(&self, now: BootTime) -> bool {
        self.handshake.is_none_or(|handshake| {
            now.saturating_sub_ms(handshake.completed_boot) > HANDSHAKE_STALLED_MS
        })
    }

    /// Whether traffic has met a stalled handshake for [`PSK_WATCHDOG_TIMEOUT_MS`] and still does.
    fn needs_resync(&self, now: BootTime) -> bool {
        self.is_stalled(now)
            && self.stalled_demand.is_some_and(|demand| {
                now.saturating_sub_ms(demand.since) >= PSK_WATCHDOG_TIMEOUT_MS
                    && now.saturating_sub_ms(demand.latest) < PSK_WATCHDOG_TIMEOUT_MS
            })
            && self.resync.is_none_or(|backoff| now >= backoff.until)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PskWatchdogAction {
    RetryProposal { peer_id: HostId, psk_epoch: u64 },
    EmitPskResyncReq { peer_id: HostId, psk_epoch: u64 },
}

/// Manages asymmetric (`node_id_A < node_id_B`) OOB `PSK_*` negotiation and watchdog recovery.
#[derive(Debug)]
pub struct PskCoordinator {
    local_host_id: HostId,
    sessions: BTreeMap<HostId, PskSession>,
}

impl PskCoordinator {
    pub fn new(local_host_id: HostId) -> Self {
        Self {
            local_host_id,
            sessions: BTreeMap::new(),
        }
    }

    /// Reject any attempt to transport OOB `PSK_*` messages over an encrypted `wg-*` interface
    /// (deadlock invariant: PSK must traverse physical underlays or blind relays outside `wg-*`).
    pub fn validate_oob_interface(iface: &str) -> FabricResult<()> {
        if iface.starts_with(WG_INTERFACE_PREFIX) {
            return Err(FabricError::InvalidState(format!(
                "OOB PSK_* forbidden over WireGuard tunnel '{iface}' (would deadlock)"
            )));
        }
        Ok(())
    }

    /// Propose a new PQ PSK epoch; only allowed when `local_host_id < peer_id` (no split glare).
    pub fn propose(
        &mut self,
        oob_iface: &str,
        proposal: PskProposal,
        now_boot: BootTime,
    ) -> FabricResult<()> {
        Self::validate_oob_interface(oob_iface)?;
        if self.local_host_id >= proposal.peer_id {
            return Err(FabricError::Denied(
                "initiator role restricted to smaller node_id (node_id_A < node_id_B)".into(),
            ));
        }

        let session = self.sessions.entry(proposal.peer_id).or_default();
        session.boot_nonce = proposal.boot_nonce;
        session.pending = Some((proposal.psk_epoch, now_boot));
        Ok(())
    }

    /// Acknowledge a pending `(boot_nonce, psk_epoch)` and advance active PSK slot.
    pub fn ack(
        &mut self,
        oob_iface: &str,
        peer_id: HostId,
        boot_nonce: [u8; 16],
        psk_epoch: u64,
    ) -> FabricResult<()> {
        Self::validate_oob_interface(oob_iface)?;
        let session = self.sessions.entry(peer_id).or_default();
        session.boot_nonce = boot_nonce;
        session.current_epoch = session.current_epoch.max(psk_epoch);
        session.pending = None;
        Ok(())
    }

    /// Takes in the `last_handshake` that WireGuard reports for `peer_id`, `None` when there never was one, read when the wall clock showed `now_wall`. A new handshake ends the stall and resets the backoff.
    pub fn observe_handshake(
        &mut self,
        peer_id: HostId,
        last_handshake: Option<SystemTime>,
        now_wall: SystemTime,
        now_boot: BootTime,
    ) {
        let session = self.sessions.entry(peer_id).or_default();
        if session.handshake.map(|known| known.completed) == last_handshake {
            return;
        }
        session.handshake = last_handshake.map(|completed| {
            // A handshake that lies in the future was stamped before the wall clock went back, so it only just happened.
            let age = now_wall.duration_since(completed).unwrap_or_default();
            let age_ms = u64::try_from(age.as_millis()).unwrap_or(u64::MAX);
            Handshake {
                completed,
                completed_boot: BootTime::from_millis(now_boot.as_millis().saturating_sub(age_ms)),
            }
        });
        if !session.is_stalled(now_boot) {
            session.stalled_demand = None;
            session.resync = None;
        }
    }

    /// Records that a packet or an in-tunnel probe was sent to `peer_id`. Demand persists while these come less than [`PSK_WATCHDOG_TIMEOUT_MS`] apart.
    pub fn record_demand(&mut self, peer_id: HostId, now_boot: BootTime) {
        let session = self.sessions.entry(peer_id).or_default();
        if !session.is_stalled(now_boot) {
            session.stalled_demand = None;
            return;
        }
        let since = session
            .stalled_demand
            .filter(|demand| now_boot.saturating_sub_ms(demand.latest) < PSK_WATCHDOG_TIMEOUT_MS)
            .map_or(now_boot, |demand| demand.since);
        session.stalled_demand = Some(StalledDemand {
            since,
            latest: now_boot,
        });
    }

    /// What is due at `now_boot`: a proposal again every [`PSK_RETRY_INTERVAL_MS`] until the peer acknowledges it, and a `PSK_RESYNC_REQ` once demand has met a stalled `last_handshake` for [`PSK_WATCHDOG_TIMEOUT_MS`], repeated with a growing pause until a handshake completes.
    pub fn poll_watchdog(&mut self, now_boot: BootTime) -> Vec<PskWatchdogAction> {
        let mut actions = Vec::new();
        for (peer_id, session) in &mut self.sessions {
            if let Some((psk_epoch, proposed)) = &mut session.pending {
                if now_boot.saturating_sub_ms(*proposed) >= PSK_RETRY_INTERVAL_MS {
                    *proposed = now_boot;
                    actions.push(PskWatchdogAction::RetryProposal {
                        peer_id: *peer_id,
                        psk_epoch: *psk_epoch,
                    });
                }
            }
            if session.needs_resync(now_boot) {
                let pause_ms = session.resync.map_or(PSK_WATCHDOG_TIMEOUT_MS, |last| {
                    (2 * last.pause_ms).min(MAX_RESYNC_BACKOFF_MS)
                });
                session.resync = Some(Backoff {
                    pause_ms,
                    until: BootTime::from_millis(now_boot.as_millis().saturating_add(pause_ms)),
                });
                let pending = session.pending.map_or(0, |(psk_epoch, _)| psk_epoch);
                actions.push(PskWatchdogAction::EmitPskResyncReq {
                    peer_id: *peer_id,
                    psk_epoch: session.current_epoch.max(pending),
                });
            }
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use std::ops::RangeInclusive;
    use std::time::Duration;

    use super::*;

    const LOCAL: HostId = HostId([1; 32]);
    const PEER: HostId = HostId([2; 32]);
    const SECOND: u64 = 1_000;
    /// Uptime at second 0, longer than any handshake age in these tests.
    const START: u64 = 1_000 * SECOND;

    fn at(second: u64) -> BootTime {
        BootTime::from_millis(START + second * SECOND)
    }

    fn wall(second: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000 + second)
    }

    /// Sends a packet to the peer in each of `seconds`, and returns those in which a resync was asked for.
    fn resyncs(watchdog: &mut PskCoordinator, seconds: RangeInclusive<u64>) -> Vec<u64> {
        seconds
            .filter(|second| {
                watchdog.record_demand(PEER, at(*second));
                watchdog
                    .poll_watchdog(at(*second))
                    .iter()
                    .any(|action| matches!(action, PskWatchdogAction::EmitPskResyncReq { .. }))
            })
            .collect()
    }

    #[test]
    fn demand_without_any_handshake_asks_for_a_resync_after_fifteen_seconds() {
        let mut watchdog = PskCoordinator::new(LOCAL);
        watchdog.observe_handshake(PEER, None, wall(0), at(0));
        assert_eq!(resyncs(&mut watchdog, 0..=20), [15]);
    }

    #[test]
    fn a_handshake_is_stalled_when_it_is_older_than_135_seconds() {
        for (completed, asked) in [(0, 151), (30, 181)] {
            let mut watchdog = PskCoordinator::new(LOCAL);
            watchdog.observe_handshake(PEER, Some(wall(completed)), wall(31), at(31));
            assert_eq!(resyncs(&mut watchdog, 31..=asked), [asked], "{completed}");
        }
    }

    #[test]
    fn a_stalled_handshake_without_persistent_demand_asks_for_nothing() {
        let mut watchdog = PskCoordinator::new(LOCAL);
        // One packet, and another when the first is already forgotten.
        for second in 0..60 {
            if second == 10 || second == 25 {
                watchdog.record_demand(PEER, at(second));
            }
            assert_eq!(watchdog.poll_watchdog(at(second)), [], "{second}");
        }
    }

    #[test]
    fn the_pause_between_resyncs_doubles_up_to_its_limit_and_starts_over_after_a_handshake() {
        let mut watchdog = PskCoordinator::new(LOCAL);
        assert_eq!(
            resyncs(&mut watchdog, 0..=1_000),
            [15, 30, 60, 120, 240, 480, 720, 960]
        );
        watchdog.observe_handshake(PEER, Some(wall(1_000)), wall(1_000), at(1_000));
        assert_eq!(resyncs(&mut watchdog, 1_001..=1_170), [1_151, 1_166]);
    }

    #[test]
    fn a_step_of_the_wall_clock_does_not_change_the_age_of_a_handshake() {
        for stepped in [0, 7_200] {
            let mut watchdog = PskCoordinator::new(LOCAL);
            let completed = Some(wall(3_600));
            watchdog.observe_handshake(PEER, completed, wall(3_600), at(0));
            watchdog.observe_handshake(PEER, completed, wall(stepped), at(100));
            assert_eq!(resyncs(&mut watchdog, 100..=151), [151], "{stepped}");
        }
    }

    #[test]
    fn a_proposal_is_repeated_until_the_peer_acknowledges_it() -> FabricResult<()> {
        let mut watchdog = PskCoordinator::new(LOCAL);
        let proposal = PskProposal {
            peer_id: PEER,
            boot_nonce: [5; 16],
            psk_epoch: 3,
            initiator_host_id: LOCAL,
        };
        watchdog.propose("eth0", proposal, at(0))?;
        // The tunnel itself is healthy, so a late acknowledgement is no reason for a resync.
        watchdog.observe_handshake(PEER, Some(wall(0)), wall(0), at(0));
        let mut actions = Vec::new();
        for second in 0..=20 {
            watchdog.record_demand(PEER, at(second));
            for action in watchdog.poll_watchdog(at(second)) {
                actions.push((second, action));
            }
        }
        let retry = PskWatchdogAction::RetryProposal {
            peer_id: PEER,
            psk_epoch: 3,
        };
        assert_eq!(
            actions,
            [5, 10, 15, 20].map(|second| (second, retry.clone()))
        );
        watchdog.ack("eth0", PEER, [5; 16], 3)?;
        assert_eq!(watchdog.poll_watchdog(at(60)), []);
        Ok(())
    }

    #[test]
    fn a_resync_names_the_highest_epoch_this_host_knows() -> FabricResult<()> {
        let mut watchdog = PskCoordinator::new(LOCAL);
        watchdog.ack("eth0", PEER, [5; 16], 7)?;
        watchdog.record_demand(PEER, at(0));
        watchdog.record_demand(PEER, at(14));
        assert_eq!(
            watchdog.poll_watchdog(at(15)),
            [PskWatchdogAction::EmitPskResyncReq {
                peer_id: PEER,
                psk_epoch: 7,
            }]
        );
        Ok(())
    }
}
