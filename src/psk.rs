//! Out-of-band `PSK_*` WireGuard post-quantum key rotation state machine
//! strictly bound to physical underlays / mailboxes outside `wg-*` interfaces.

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult, PskProposal};
use std::collections::BTreeMap;

/// Retry interval (`5 s`) and active-demand watchdog ceiling (`15 s`) on `CLOCK_BOOTTIME`.
pub const PSK_RETRY_INTERVAL_MS: u64 = 5_000;
pub const PSK_WATCHDOG_TIMEOUT_MS: u64 = 15_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PskSessionState {
    pub peer_id: HostId,
    pub boot_nonce: [u8; 16],
    pub current_epoch: u64,
    pub pending_epoch: Option<u64>,
    pub active_demand: bool,
    pub last_retry_boot: BootTime,
    pub waiting_since_boot: Option<BootTime>,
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
    sessions: BTreeMap<HostId, PskSessionState>,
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
        if iface.starts_with("wg-") {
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

        let entry = self
            .sessions
            .entry(proposal.peer_id)
            .or_insert(PskSessionState {
                peer_id: proposal.peer_id,
                boot_nonce: proposal.boot_nonce,
                current_epoch: 0,
                pending_epoch: None,
                active_demand: true,
                last_retry_boot: now_boot,
                waiting_since_boot: Some(now_boot),
            });
        entry.boot_nonce = proposal.boot_nonce;
        entry.pending_epoch = Some(proposal.psk_epoch);
        entry.active_demand = true;
        entry.last_retry_boot = now_boot;
        if entry.waiting_since_boot.is_none() {
            entry.waiting_since_boot = Some(now_boot);
        }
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
        let st = self.sessions.entry(peer_id).or_insert(PskSessionState {
            peer_id,
            boot_nonce,
            current_epoch: 0,
            pending_epoch: None,
            active_demand: false,
            last_retry_boot: BootTime::from_millis(0),
            waiting_since_boot: None,
        });
        if st.boot_nonce != boot_nonce {
            st.boot_nonce = boot_nonce;
        }
        if psk_epoch >= st.current_epoch {
            st.current_epoch = psk_epoch;
        }
        st.pending_epoch = None;
        st.active_demand = false;
        st.waiting_since_boot = None;
        Ok(())
    }

    /// Poll `CLOCK_BOOTTIME` watchdog: emits retry at `>= 5 s` and `PSK_RESYNC_REQ` past `>= 15 s`
    /// while active demand awaits an ack.
    pub fn poll_watchdog(&mut self, now_boot: BootTime) -> Vec<PskWatchdogAction> {
        let mut actions = Vec::new();
        for st in self.sessions.values_mut() {
            let Some(pending) = st.pending_epoch else {
                continue;
            };
            if !st.active_demand {
                continue;
            }
            if let Some(started) = st.waiting_since_boot {
                if now_boot.saturating_sub_ms(started) >= PSK_WATCHDOG_TIMEOUT_MS {
                    actions.push(PskWatchdogAction::EmitPskResyncReq {
                        peer_id: st.peer_id,
                        psk_epoch: pending,
                    });
                    st.last_retry_boot = now_boot;
                    continue;
                }
            }
            if now_boot.saturating_sub_ms(st.last_retry_boot) >= PSK_RETRY_INTERVAL_MS {
                actions.push(PskWatchdogAction::RetryProposal {
                    peer_id: st.peer_id,
                    psk_epoch: pending,
                });
                st.last_retry_boot = now_boot;
            }
        }
        actions
    }
}
