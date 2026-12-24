//! Linux loader for the `overwire-ebpf` programs, which decide in the kernel what [`crate::TunnelPolicyTable::evaluate_ingress`] decides on a description of a packet.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, NulError};
use std::io;

use aya::maps::{HashMap, MapError};
use aya::programs::tc::{SchedClassifier, TcAttach, TcAttachType};
use aya::programs::{LinkOrder, ProgramError};
use aya::{Ebpf, EbpfError};
use overwire_common::{AdmitKey, ADMIT_MAP};
use rustix::io::Errno;
use rustix::net::netdevice::name_to_index;
use rustix::net::{socket, AddressFamily, SocketType};
use thiserror::Error;

use crate::ipam::WG_INTERFACE_PREFIX;

/// Compiled `overwire-ebpf` ELF object, emitted from Rust via `aya-ebpf` by `build.rs`.
#[cfg(feature = "ebpf")]
pub static OVERWIRE_EBPF_BYTES: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/overwire-ebpf"));

const UNDERLAY_PROGRAM: &str = "ow_underlay";
const TUNNEL_PROGRAM: &str = "ow_tunnel";
/// Interfaces of the calling thread's network namespace, one per line after two lines of headings.
const INTERFACES: &str = "/proc/thread-self/net/dev";

/// Failure loading or attaching the programs, or writing their rules.
#[derive(Debug, Error)]
pub enum TunnelFilterError {
    #[error("loading the BPF object: {0}")]
    Load(#[from] EbpfError),
    #[error("object has no {kind} named {name}")]
    Missing {
        kind: &'static str,
        name: &'static str,
    },
    #[error("program {name}: {source}")]
    Program {
        name: &'static str,
        source: ProgramError,
    },
    #[error("map {ADMIT_MAP}: {0}")]
    Map(#[from] MapError),
    #[error("interface name: {0}")]
    Name(#[from] NulError),
    #[error("listing the interfaces: {0}")]
    Interfaces(#[from] io::Error),
}

/// The attached programs of one network namespace. Dropping it detaches them, after which nothing is filtered, so it has to live as long as the tunnel is up.
#[derive(Debug)]
pub struct TunnelFilter {
    ebpf: Ebpf,
    /// Index of every interface that has the underlay program. An interface that is created again has another index.
    guarded: BTreeSet<u32>,
    rules: BTreeMap<AdmitKey, u64>,
}

impl TunnelFilter {
    /// Filters what the `ip6tnl external` device `tunnel` unpacks by `rules`, and drops packets that carry an IPv6 packet on every interface that is not `wg-*`, all in the network namespace of the calling thread.
    ///
    /// `object` is the compiled `overwire-ebpf`, aligned to eight bytes, which a `Vec` filled by [`std::fs::read`] is. Requires `CAP_BPF` and `CAP_NET_ADMIN` (in practice root) and Linux 6.6 or later.
    ///
    /// # Errors
    ///
    /// The first step that fails; nothing stays attached.
    pub fn attach(
        object: &[u8],
        tunnel: &str,
        rules: BTreeMap<AdmitKey, u64>,
    ) -> Result<Self, TunnelFilterError> {
        let mut filter = Self {
            ebpf: Ebpf::load(object)?,
            guarded: BTreeSet::new(),
            rules: BTreeMap::new(),
        };
        filter.set_rules(rules)?;
        for name in [TUNNEL_PROGRAM, UNDERLAY_PROGRAM] {
            filter.program(name)?.load().map_err(program_err(name))?;
        }
        let tunnel = CString::new(tunnel)?;
        filter
            .program(TUNNEL_PROGRAM)?
            .attach(&tunnel, ingress())
            .map_err(program_err(TUNNEL_PROGRAM))?;
        filter.guard_new_interfaces()?;
        Ok(filter)
    }

    /// Drops packets that carry an IPv6 packet on the interfaces that appeared since the last call, too. Returns their names. To be called whenever an interface is added.
    ///
    /// # Errors
    ///
    /// The first interface that the program does not attach to, unless it is gone by then.
    pub fn guard_new_interfaces(&mut self) -> Result<Vec<String>, TunnelFilterError> {
        let socket =
            socket(AddressFamily::INET6, SocketType::DGRAM, None).map_err(io::Error::from)?;
        let mut added = Vec::new();
        for name in underlay_interfaces(&std::fs::read_to_string(INTERFACES)?) {
            let index = match name_to_index(&socket, name) {
                Ok(index) => index,
                Err(Errno::NODEV) => continue,
                Err(error) => return Err(io::Error::from(error).into()),
            };
            if self.guarded.contains(&index) {
                continue;
            }
            if let Err(error) = self.program(UNDERLAY_PROGRAM)?.attach(index, ingress()) {
                if name_to_index(&socket, name) == Ok(index) {
                    return Err(program_err(UNDERLAY_PROGRAM)(error));
                }
                continue;
            }
            self.guarded.insert(index);
            added.push(name.to_owned());
        }
        Ok(added)
    }

    /// Replaces the rules by those of [`crate::OverwireController::admission_rules`]. A rule that ends by itself needs no call.
    ///
    /// # Errors
    ///
    /// The first entry that the map does not take. The rules written before it hold, and the next call goes on from there.
    pub fn set_rules(&mut self, rules: BTreeMap<AdmitKey, u64>) -> Result<(), TunnelFilterError> {
        let map = self
            .ebpf
            .map_mut(ADMIT_MAP)
            .ok_or(TunnelFilterError::Missing {
                kind: "map",
                name: ADMIT_MAP,
            })?;
        let mut map = HashMap::<_, AdmitKey, u64>::try_from(map)?;
        let stale: Vec<_> = self
            .rules
            .keys()
            .filter(|key| !rules.contains_key(key))
            .copied()
            .collect();
        for key in stale {
            map.remove(&key)?;
            self.rules.remove(&key);
        }
        for (key, expiry) in rules {
            if self.rules.get(&key) != Some(&expiry) {
                map.insert(&key, &expiry, 0)?;
                self.rules.insert(key, expiry);
            }
        }
        Ok(())
    }

    fn program(&mut self, name: &'static str) -> Result<&mut SchedClassifier, TunnelFilterError> {
        self.ebpf
            .program_mut(name)
            .ok_or(TunnelFilterError::Missing {
                kind: "program",
                name,
            })?
            .try_into()
            .map_err(program_err(name))
    }
}

fn ingress() -> TcAttach {
    TcAttach::Tcx {
        attach_type: TcAttachType::Ingress,
        order: LinkOrder::default(),
    }
}

fn program_err(name: &'static str) -> impl FnOnce(ProgramError) -> TunnelFilterError {
    move |source| TunnelFilterError::Program { name, source }
}

/// Names in the text of [`INTERFACES`] of the interfaces whose packets WireGuard did not authenticate.
fn underlay_interfaces(listing: &str) -> impl Iterator<Item = &str> {
    listing
        .lines()
        .skip(2)
        .filter_map(|line| Some(line.rsplit_once(':')?.0.trim_start()))
        .filter(|name| !name.starts_with(WG_INTERFACE_PREFIX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_interface_but_those_of_wireguard_is_an_underlay() {
        let listing = "Inter-|   Receive  |  Transmit\n face |bytes    packets|bytes packets\n    lo:       0       0    0\nwg-lan0:     10       1    0\n  eth0: 1500      1    0\ntunnel-with-15c:0 0 0\n   wg0: 0 0 0\n";
        assert_eq!(
            underlay_interfaces(listing).collect::<Vec<_>>(),
            ["lo", "eth0", "tunnel-with-15c", "wg0"]
        );
    }
}
