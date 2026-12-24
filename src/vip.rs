//! Which host owns the address of a virtual machine, and for how long the host it left may still forward to it.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use fabric_schema::clock::BootTime;
use fabric_schema::identity::{derive_nat64_cgnat_v4, derive_wg_vip, EntityId, FabricId, HostId};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

/// How long the host that a `wg_vip` left may forward packets for it. A peer that misses the `VIP-Moved` message learns the new owner from the next refresh of the directory, which is one such period later at most.
pub const VIP_MOVED_WINDOW_MS: u64 = 30_000;

/// Windows open at the same time. When there is no room, the oldest one makes way for a new move.
pub const MAX_VIP_MOVED_WINDOWS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Window {
    to: HostId,
    until: BootTime,
}

/// For every `wg_vip` that moved here lately, the hosts that may still forward packets for it.
#[derive(Debug, Default)]
pub struct VipMovedWindows {
    /// Keyed by the `wg_vip` and the host it left. After `A -> B -> C`, peers may still send to `A`, so a later move does not close an earlier window.
    open: BTreeMap<(Ipv6Addr, HostId), Window>,
}

impl VipMovedWindows {
    /// Lets `from` forward packets for `wg_vip` to `to`, its new owner, for [`VIP_MOVED_WINDOW_MS`]. The hosts it left before lead to `to` as well from now on, for as long as their own windows last.
    pub fn open(&mut self, wg_vip: Ipv6Addr, from: HostId, to: HostId, now: BootTime) {
        self.open.retain(|_, window| now < window.until);
        if self.open.len() >= MAX_VIP_MOVED_WINDOWS {
            let oldest = self.open.iter().min_by_key(|(_, window)| window.until);
            if let Some(oldest) = oldest.map(|(key, _)| *key) {
                self.open.remove(&oldest);
            }
        }
        let until = BootTime::from_millis(now.as_millis().saturating_add(VIP_MOVED_WINDOW_MS));
        let hosts = (wg_vip, HostId([u8::MIN; 32]))..=(wg_vip, HostId([u8::MAX; 32]));
        for (_, window) in self.open.range_mut(hosts) {
            window.to = to;
        }
        self.open.insert((wg_vip, from), Window { to, until });
    }

    /// `(wg_vip, from, until)` for every window that is open.
    pub(crate) fn open_windows(
        &self,
        now: BootTime,
    ) -> impl Iterator<Item = (Ipv6Addr, HostId, BootTime)> + '_ {
        self.open
            .iter()
            .filter(move |(_, window)| now < window.until)
            .map(|((wg_vip, from), window)| (*wg_vip, *from, window.until))
    }

    /// The new owner of `wg_vip` while `from` may still forward packets for it.
    pub fn new_owner(&self, wg_vip: Ipv6Addr, from: HostId, now: BootTime) -> Option<HostId> {
        self.open
            .get(&(wg_vip, from))
            .filter(|window| now < window.until)
            .map(|window| window.to)
    }
}

/// Host that owns the address of a virtual machine, as of `epoch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct VipMovedRecord {
    #[n(0)]
    pub vm_name: String,
    #[n(1)]
    pub wg_vip: String,
    #[n(2)]
    pub nat46_v4: String,
    #[n(3)]
    pub owner_host_id: HostId,
    #[n(4)]
    pub owner_node: String,
    #[n(5)]
    pub epoch: u64,
}

/// `wg_vip` and NAT46 address of a named virtual machine, which every host derives alike.
pub fn derive_vm_vip(fabric_id: FabricId, vm_name: &str) -> (Ipv6Addr, Ipv4Addr) {
    let digest = blake3::hash(format!("fabric/vm-vip/v1/{vm_name}").as_bytes());
    let vip = derive_wg_vip(fabric_id, &EntityId(*digest.as_bytes()));
    (vip, derive_nat64_cgnat_v4(vip))
}

/// Newest known owner of each virtual machine address.
#[derive(Debug, Default)]
pub struct VipOwners {
    records: BTreeMap<String, VipMovedRecord>,
}

impl VipOwners {
    /// Takes a record with a higher epoch than the one held, and returns whether anything changed.
    ///
    /// Under an equal epoch the owner may describe itself again, and between two hosts the lower `host_id` wins, so that hosts agree whatever order the records reach them in.
    pub fn apply_vip_moved(&mut self, record: VipMovedRecord) -> bool {
        if let Some(held) = self.records.get(&record.vm_name) {
            let newer = record.epoch > held.epoch
                || (record.epoch == held.epoch && record.owner_host_id <= held.owner_host_id);
            if !newer || record == *held {
                return false;
            }
        }
        self.records.insert(record.vm_name.clone(), record);
        true
    }

    pub fn get(&self, vm_name: &str) -> Option<&VipMovedRecord> {
        self.records.get(vm_name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &VipMovedRecord> {
        self.records.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: HostId = HostId([1; 32]);
    const B: HostId = HostId([2; 32]);
    const C: HostId = HostId([3; 32]);

    fn at(millis: u64) -> BootTime {
        BootTime::from_millis(millis)
    }

    fn vip(low: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, low)
    }

    #[test]
    fn a_window_ends_after_its_period() {
        let mut windows = VipMovedWindows::default();
        windows.open(vip(1), A, B, at(10));
        assert_eq!(windows.new_owner(vip(1), A, at(10)), Some(B));
        assert_eq!(
            windows.new_owner(vip(1), A, at(9 + VIP_MOVED_WINDOW_MS)),
            Some(B)
        );
        assert_eq!(
            windows.new_owner(vip(1), A, at(10 + VIP_MOVED_WINDOW_MS)),
            None
        );
        assert_eq!(windows.new_owner(vip(1), B, at(10)), None);
        assert_eq!(windows.new_owner(vip(2), A, at(10)), None);
    }

    #[test]
    fn a_second_move_leaves_the_window_of_the_first_open() {
        let mut windows = VipMovedWindows::default();
        windows.open(vip(1), A, B, at(0));
        windows.open(vip(1), B, C, at(5));
        windows.open(vip(2), A, B, at(5));
        assert_eq!(windows.new_owner(vip(1), A, at(5)), Some(C));
        assert_eq!(windows.new_owner(vip(1), B, at(5)), Some(C));
        assert_eq!(windows.new_owner(vip(2), A, at(5)), Some(B));
        // The later move does not make the earlier window longer.
        assert_eq!(windows.new_owner(vip(1), A, at(VIP_MOVED_WINDOW_MS)), None);
        assert_eq!(
            windows.new_owner(vip(1), B, at(VIP_MOVED_WINDOW_MS)),
            Some(C)
        );
    }

    #[test]
    fn the_oldest_window_makes_way_when_there_is_no_room() -> Result<(), std::num::TryFromIntError>
    {
        let mut windows = VipMovedWindows::default();
        let last = u16::try_from(MAX_VIP_MOVED_WINDOWS)?;
        for low in 0..=last {
            windows.open(vip(low), A, B, at(u64::from(low)));
        }
        assert_eq!(windows.open.len(), MAX_VIP_MOVED_WINDOWS);
        let now = at(u64::from(last));
        assert_eq!(windows.new_owner(vip(0), A, now), None);
        assert_eq!(windows.new_owner(vip(1), A, now), Some(B));
        assert_eq!(windows.new_owner(vip(last), A, now), Some(B));
        // Windows that ended take no room.
        windows.open(vip(0), A, B, at(u64::from(last) + VIP_MOVED_WINDOW_MS));
        assert_eq!(windows.open.len(), 1);
        Ok(())
    }

    fn record(epoch: u64, owner: HostId, node: &str) -> VipMovedRecord {
        VipMovedRecord {
            vm_name: "vm".into(),
            wg_vip: "fd00::1".into(),
            nat46_v4: "100.64.0.1".into(),
            owner_host_id: owner,
            owner_node: node.into(),
            epoch,
        }
    }

    #[test]
    fn hosts_agree_on_the_owner_whatever_order_the_records_arrive_in() {
        let records = [record(1, C, "c"), record(2, B, "b"), record(2, A, "a")];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut owners = VipOwners::default();
            for index in order {
                owners.apply_vip_moved(records[index].clone());
            }
            assert_eq!(owners.get("vm"), Some(&records[2]), "{order:?}");
        }
    }

    #[test]
    fn a_record_is_news_once() {
        let mut owners = VipOwners::default();
        assert!(owners.apply_vip_moved(record(2, A, "a")));
        assert!(!owners.apply_vip_moved(record(2, A, "a")));
        assert!(owners.apply_vip_moved(record(2, A, "renamed")));
        assert!(!owners.apply_vip_moved(record(1, A, "a")));
        assert_eq!(owners.iter().count(), 1);
    }

    #[test]
    fn a_record_keeps_its_wire_form() -> Result<(), minicbor::decode::Error> {
        let mut bytes = b"\xa6\x00\x62vm\x01\x67fd00::1\x02\x6a100.64.0.1\x03".to_vec();
        bytes.extend(minicbor::to_vec(A).unwrap_or_default());
        bytes.extend(b"\x04\x61a\x05\x02");
        assert_eq!(
            minicbor::to_vec(record(2, A, "a")).ok(),
            Some(bytes.clone())
        );
        assert_eq!(
            minicbor::decode::<VipMovedRecord>(&bytes)?,
            record(2, A, "a")
        );
        Ok(())
    }
}
