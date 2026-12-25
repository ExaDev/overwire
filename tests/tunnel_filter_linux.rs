#![cfg(all(target_os = "linux", feature = "ebpf"))]
#![forbid(unsafe_code)]
//! The programs of `overwire-ebpf` on the running kernel, between two network namespaces.

use std::fs::File;
use std::net::Ipv6Addr;
use std::os::fd::AsFd;
use std::process::Command;
use std::time::{Duration, Instant};

use fabric_schema::clock::BootTime;
use fabric_schema::identity::{
    EndpointRecord, EndpointState, EntityId, FabricId, FaultDomainTuple, HostId, MemberId,
};
use fabric_traits::WgVipController;
use overwire::tunnel_filter::OVERWIRE_EBPF_BYTES;
use overwire::{OverwireController, TunnelFilter, VIP_MOVED_WINDOW_MS};
use rustix::thread::{move_into_link_name_space, LinkNameSpaceType};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const FABRIC: FabricId = FabricId([9; 5]);
const PEER: HostId = HostId([1; 32]);
const LOCAL: HostId = HostId([2; 32]);
const VM: EntityId = EntityId([7; 32]);
/// Namespace of the host that sends, and of the one that filters.
const PEER_NS: &str = "overwire-peer";
const LOCAL_NS: &str = "overwire-local";
/// Time left of the `VIP-Moved` window when the filter gets its rule.
const WINDOW_LEFT_MS: u64 = 5_000;

struct Namespaces;

impl Namespaces {
    fn delete() {
        for name in [PEER_NS, LOCAL_NS] {
            // They are only there when an earlier run was killed.
            let _ = Command::new("ip").args(["netns", "delete", name]).output();
        }
    }
}

impl Drop for Namespaces {
    fn drop(&mut self) {
        Self::delete();
    }
}

/// Runs `ip` with the words of `command`.
fn ip(command: &str) -> TestResult {
    let output = Command::new("ip")
        .args(command.split_whitespace())
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!("ip {command}: {}", String::from_utf8_lossy(&output.stderr)).into())
    }
}

struct Bench {
    controller: OverwireController,
    /// Address that the peer owns, and one that it sends from without owning it.
    owned: Ipv6Addr,
    stranger: Ipv6Addr,
    /// Address of the virtual machine on the filtering host.
    vm: Ipv6Addr,
    peer_ula: Ipv6Addr,
    local_ula: Ipv6Addr,
}

impl Bench {
    /// Two hosts with a link `wg-t0`, which stands for the WireGuard interface, a link `lan0` next to it, and the tunnel `tnl0`.
    async fn new() -> TestResult<Self> {
        let controller = OverwireController::new(FABRIC, LOCAL, "lan0");
        controller.bind_underlay_peer(PEER, "t0", "wg-t0", 1420, 1280)?;
        let bench = Self {
            owned: controller.allocate_vip(FABRIC, EntityId([1; 32])),
            stranger: controller.allocate_vip(FABRIC, EntityId([2; 32])),
            vm: controller.allocate_vip(FABRIC, VM),
            peer_ula: controller.derive_ula_ip(FABRIC, PEER, "t0"),
            local_ula: controller.derive_ula_ip(FABRIC, LOCAL, "t0"),
            controller,
        };
        bench
            .controller
            .associate_vip(bench.peer_ula, bench.owned)?;
        for (host, state) in [
            (PEER, EndpointState::Active),
            (LOCAL, EndpointState::Dormant),
        ] {
            let record = EndpointRecord {
                wg_vip: bench.vm.octets(),
                host_id: host,
                member_id: MemberId(host.0),
                weight: 1,
                state,
                epoch: 1,
                fault_domain: FaultDomainTuple {
                    site: "site".into(),
                    host: "example-host".into(),
                    rack_or_switch: None,
                    shared_domain_id: None,
                    asn: None,
                },
            };
            bench.controller.bind_vip(record).await?;
        }
        bench.create_links()?;
        Ok(bench)
    }

    fn create_links(&self) -> TestResult {
        let Self {
            owned,
            stranger,
            vm,
            peer_ula,
            local_ula,
            ..
        } = self;
        for namespace in [PEER_NS, LOCAL_NS] {
            ip(&format!("netns add {namespace}"))?;
            ip(&format!("-n {namespace} link set lo up"))?;
        }
        for link in ["wg-t0", "lan0"] {
            ip(&format!(
                "link add {link} netns {PEER_NS} type veth peer name {link} netns {LOCAL_NS}"
            ))?;
        }
        ip(&format!(
            "-n {LOCAL_NS} link set lan0 address 02:00:00:00:00:02"
        ))?;
        for (namespace, ula, other) in [
            (PEER_NS, peer_ula, local_ula),
            (LOCAL_NS, local_ula, peer_ula),
        ] {
            for command in [
                "link add tnl0 type ip6tnl external encaplimit none".to_owned(),
                "link set wg-t0 up".to_owned(),
                "link set lan0 up".to_owned(),
                "link set tnl0 mtu 1280 up".to_owned(),
                format!("addr add {ula}/128 dev wg-t0 nodad"),
                format!("route add {other}/128 dev wg-t0"),
            ] {
                ip(&format!("-n {namespace} {command}"))?;
            }
        }
        for address in [owned, stranger] {
            ip(&format!(
                "-n {PEER_NS} addr add {address}/128 dev tnl0 nodad"
            ))?;
            ip(&format!(
                "-n {LOCAL_NS} route add {address}/128 encap ip6 dst {peer_ula} src {local_ula} hoplimit 64 dev tnl0"
            ))?;
        }
        ip(&format!("-n {LOCAL_NS} addr add {vm}/128 dev tnl0 nodad"))?;
        ip(&format!(
            "-n {PEER_NS} route add {vm}/128 encap ip6 dst {local_ula} src {peer_ula} hoplimit 64 dev tnl0"
        ))
    }

    /// Whether the virtual machine answers a packet from `source`.
    fn reaches_vm(&self, source: Ipv6Addr) -> TestResult<bool> {
        Self::reaches(source, self.vm)
    }

    /// Whether the filtering host answers a packet that the peer sends from `source` to `destination`.
    fn reaches(source: Ipv6Addr, destination: Ipv6Addr) -> TestResult<bool> {
        let output = Command::new("ip")
            .args(["netns", "exec", PEER_NS])
            .args(["ping", "-6", "-n", "-c", "1", "-W", "1", "-I"])
            .args([source.to_string(), destination.to_string()])
            .output()?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(String::from_utf8_lossy(&output.stderr).into()),
        }
    }

    /// Makes the peer send the packets of the tunnel over `link`.
    fn send_over(&self, link: &str) -> TestResult {
        let local_ula = self.local_ula;
        ip(&format!(
            "-n {PEER_NS} route replace {local_ula}/128 dev {link}"
        ))?;
        if link == "lan0" {
            // The other end does not answer for an address that is on another of its links.
            ip(&format!(
                "-n {PEER_NS} neigh replace {local_ula} lladdr 02:00:00:00:00:02 dev lan0"
            ))?;
        }
        Ok(())
    }

    /// Connects the hosts by a tunnel inside IPv4 packets over `lan0`, and returns the address of each end.
    fn create_ipv4_tunnel() -> TestResult<(Ipv6Addr, Ipv6Addr)> {
        let [peer, local] = [1, 2].map(|end| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, end));
        for (namespace, v4, other_v4, v6) in [
            (PEER_NS, "192.0.2.1", "192.0.2.2", peer),
            (LOCAL_NS, "192.0.2.2", "192.0.2.1", local),
        ] {
            for command in [
                format!("addr add {v4}/24 dev lan0"),
                format!("link add six0 type sit local {v4} remote {other_v4}"),
                "link set six0 up".to_owned(),
                format!("addr add {v6}/64 dev six0 nodad"),
            ] {
                ip(&format!("-n {namespace} {command}"))?;
            }
        }
        Ok((peer, local))
    }

    /// Makes the peer put a destination options header between the outer header and the inner packet.
    fn use_extension_header(&self) -> TestResult {
        let Self {
            vm,
            peer_ula,
            local_ula,
            ..
        } = self;
        ip(&format!("-n {PEER_NS} link add tnl1 type ip6tnl mode ip6ip6 local {peer_ula} remote {local_ula} encaplimit 4"))?;
        ip(&format!("-n {PEER_NS} link set tnl1 up"))?;
        ip(&format!("-n {PEER_NS} route replace {vm}/128 dev tnl1"))
    }
}

/// Runs `work` in the network namespace of the filtering host.
fn in_local_namespace<T: Send>(work: impl FnOnce() -> Result<T, String> + Send) -> TestResult<T> {
    let namespace = File::open(format!("/run/netns/{LOCAL_NS}"))?;
    let result = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                move_into_link_name_space(namespace.as_fd(), Some(LinkNameSpaceType::Network))
                    .map_err(|error| error.to_string())?;
                work()
            })
            .join()
    });
    Ok(result.map_err(|_| "the thread in the namespace panicked")??)
}

#[tokio::test]
#[ignore = "requires root and FABRIC_LIVE_NETNS=1"]
async fn the_kernel_filters_what_a_tunnel_unpacks() -> TestResult {
    assert_eq!(
        std::env::var("FABRIC_LIVE_NETNS").as_deref(),
        Ok("1"),
        "set FABRIC_LIVE_NETNS=1 to change the network of this machine"
    );
    Namespaces::delete();
    let _namespaces = Namespaces;
    let bench = Bench::new().await?;

    // Without the filter everything arrives, so what does not arrive later was dropped by it.
    for link in ["wg-t0", "lan0"] {
        bench.send_over(link)?;
        for source in [bench.owned, bench.stranger] {
            assert!(bench.reaches_vm(source)?, "{link} {source}");
        }
    }

    let (six_peer, six_local) = Bench::create_ipv4_tunnel()?;
    assert!(Bench::reaches(six_peer, six_local)?);

    let rules = bench.controller.admission_rules(0)?;
    let mut filter = in_local_namespace(|| {
        TunnelFilter::attach(OVERWIRE_EBPF_BYTES, "tnl0", rules).map_err(|e| e.to_string())
    })?;
    assert!(
        !bench.reaches_vm(bench.owned)?,
        "over a link that is not wg-*"
    );
    assert!(!Bench::reaches(six_peer, six_local)?, "inside IPv4");
    bench.send_over("wg-t0")?;
    assert!(bench.reaches_vm(bench.owned)?);
    assert!(!bench.reaches_vm(bench.stranger)?);

    // The virtual machine moved here, so the host it left may forward any packet to it for a while.
    let moved_at = BootTime::now()
        .saturating_sub_ms(BootTime::from_millis(VIP_MOVED_WINDOW_MS - WINDOW_LEFT_MS));
    bench
        .controller
        .set_boot_time_for_test(Some(BootTime::from_millis(moved_at)));
    bench.controller.handoff_vip(VM, LOCAL, 2).await?;
    bench.controller.notify_vip_moved(VM, bench.vm).await?;
    bench.controller.set_boot_time_for_test(None);
    let opened = Instant::now();
    filter.set_rules(bench.controller.admission_rules(0)?)?;
    assert!(bench.reaches_vm(bench.stranger)?);
    // Nobody tells the filter that the window ended.
    while bench.reaches_vm(bench.stranger)? {
        assert!(
            opened.elapsed() < Duration::from_millis(2 * WINDOW_LEFT_MS),
            "the window did not end"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(bench.reaches_vm(bench.owned)?);

    // An interface that appears later is filtered once the filter is told to look.
    ip(&format!("-n {LOCAL_NS} link add late0 type dummy"))?;
    let (filter, added) = in_local_namespace(move || {
        let added = filter.guard_new_interfaces().map_err(|e| e.to_string())?;
        Ok((filter, added))
    })?;
    assert_eq!(added, ["late0"]);

    bench.use_extension_header()?;
    assert!(bench.reaches_vm(bench.owned)?);
    bench.send_over("lan0")?;
    assert!(
        !bench.reaches_vm(bench.owned)?,
        "behind an extension header over a link that is not wg-*"
    );

    drop(filter);
    assert!(bench.reaches_vm(bench.owned)?);
    assert!(Bench::reaches(six_peer, six_local)?);
    Ok(())
}
