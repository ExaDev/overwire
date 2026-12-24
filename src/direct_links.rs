//! Keeps the underlays of this host and the ranking of its peers' addresses up to date while cables come and go.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::resources::EdgeLinkMetrics;
use fabric_traits::{
    FabricError, FabricResult, LinkEvent, TopologyInference, UnderlayDiscovery, UnderlayPath,
};
use linkd_fabric::LinkdUnderlayDiscovery;
use tokio::sync::watch;
use tokio::time::{interval, MissedTickBehavior};

use crate::prober::{DirectLinkProber, PeerUnderlays, ProbeOutcome};
use crate::underlay::{reachable_underlays, UnderlayAddr};
use crate::OverwireController;

/// Time between two readings of the interfaces of this host.
pub const UNDERLAY_REFRESH_PERIOD: Duration = Duration::from_secs(30);

/// The underlays that `linkd-fabric` finds on the local host, read from the operating system each time they are asked for. For any other host it answers from the inventory that [`LinkdUnderlayDiscovery::update_inventory`] was given.
#[derive(Debug, Clone)]
pub struct LinkdUnderlays {
    linkd: Arc<LinkdUnderlayDiscovery>,
    local_host: HostId,
    machine_name: String,
}

impl LinkdUnderlays {
    /// `machine_name` is the name `linkd` knows this machine by, which marks the routes it owns on Linux.
    pub fn new(
        linkd: Arc<LinkdUnderlayDiscovery>,
        local_host: HostId,
        machine_name: impl Into<String>,
    ) -> Self {
        Self {
            linkd,
            local_host,
            machine_name: machine_name.into(),
        }
    }
}

#[async_trait]
impl UnderlayDiscovery for LinkdUnderlays {
    async fn discover_underlays(&self, host_id: HostId) -> FabricResult<Vec<UnderlayPath>> {
        if host_id != self.local_host {
            return self.linkd.discover_underlays(host_id).await;
        }
        let this = self.clone();
        let runtime = tokio::runtime::Handle::current();
        // The probe waits for the operating system's network tools without yielding.
        tokio::task::spawn_blocking(move || {
            runtime.block_on(
                this.linkd
                    .probe_local_underlays(host_id, &this.machine_name),
            )
        })
        .await
        .map_err(|error| FabricError::Transport(format!("underlay probe: {error}")))?
    }

    async fn measure_edge_metrics(
        &self,
        src: HostId,
        dst: HostId,
    ) -> FabricResult<EdgeLinkMetrics> {
        self.linkd.measure_edge_metrics(src, dst).await
    }

    async fn subscribe_link_events(&self) -> FabricResult<Vec<LinkEvent>> {
        self.linkd.subscribe_link_events().await
    }

    async fn infer_topology_domains(&self, host_id: HostId) -> FabricResult<TopologyInference> {
        self.linkd.infer_topology_domains(host_id).await
    }
}

/// Watches the cables of this host and measures the direct links to its peers.
pub struct DirectLinkMonitor {
    controller: OverwireController,
    local_host: HostId,
    discovery: Arc<dyn UnderlayDiscovery>,
    prober: DirectLinkProber,
    paths: watch::Sender<Vec<UnderlayPath>>,
}

impl DirectLinkMonitor {
    pub fn new(
        controller: OverwireController,
        local_host: HostId,
        discovery: Arc<dyn UnderlayDiscovery>,
        prober: DirectLinkProber,
    ) -> Self {
        Self {
            controller,
            local_host,
            discovery,
            prober,
            paths: watch::Sender::default(),
        }
    }

    /// The underlays of this host as of the last refresh, and every later change of them. The host advertises them with [`advertised_underlays`](crate::underlay::advertised_underlays) and checks its peers' addresses against them with [`reachable_underlays`].
    pub fn paths(&self) -> watch::Receiver<Vec<UnderlayPath>> {
        self.paths.subscribe()
    }

    /// Reads the underlays of this host again, and drains the MPTCP subflows of every underlay that is no longer there. That covers a cable that lost its carrier and an adapter that took its interface along.
    pub async fn refresh(&self) -> FabricResult<()> {
        let paths = self.discovery.discover_underlays(self.local_host).await?;
        let lost: Vec<String> = self
            .paths
            .borrow()
            .iter()
            .map(|path| path.underlay_id.clone())
            .filter(|known| !paths.iter().any(|path| path.underlay_id == *known))
            .collect();
        for underlay_id in &lost {
            self.controller.pull_underlay_0ms_drain(underlay_id)?;
        }
        self.paths.send_if_modified(|known| {
            let changed = *known != paths;
            *known = paths;
            changed
        });
        Ok(())
    }

    /// Refreshes the underlays and probes the direct links to `peers`, now, every [`UNDERLAY_REFRESH_PERIOD`] and whenever `peers` changes, until the sender of `peers` is dropped. `peers` holds the addresses as the peers advertised them. `report` receives the outcome of every probe.
    ///
    /// # Errors
    ///
    /// The first refresh that fails ends the loop, since ranking against underlays that can no longer be read would send traffic to links that may be gone. The caller decides when to start again.
    pub async fn run(
        &self,
        mut peers: watch::Receiver<Vec<PeerUnderlays>>,
        mut report: impl FnMut(ProbeOutcome) + Send,
    ) -> FabricResult<()> {
        let mut refresh = interval(UNDERLAY_REFRESH_PERIOD);
        refresh.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = refresh.tick() => {}
                changed = peers.changed() => if changed.is_err() {
                    return Ok(());
                },
            }
            self.refresh().await?;
            let reachable: Vec<_> = {
                let paths = self.paths.borrow();
                let peers = peers.borrow_and_update();
                peers.iter().map(|peer| from_here(&paths, peer)).collect()
            };
            for outcome in self.prober.run_once(&reachable, BootTime::now()).await? {
                report(outcome);
            }
        }
    }
}

fn from_here(paths: &[UnderlayPath], advertised: &PeerUnderlays) -> PeerUnderlays {
    let underlays: Vec<UnderlayAddr> = reachable_underlays(paths, &advertised.underlays);
    PeerUnderlays {
        peer: advertised.peer,
        underlays,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    use fabric_schema::identity::FabricId;
    use link_core::{Address, AddressSource, Interface, Inventory, Medium, RouteEntry};
    use tokio::time::Instant;

    use super::*;
    use crate::multipath::MultipathRouter;
    use crate::prober::{DirectLinkProbe, ProbeSession};
    use crate::underlay::UnderlayTier;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const LOCAL: HostId = HostId([1; 32]);
    const PEER: HostId = HostId([2; 32]);
    const NEIGHBOUR: Ipv4Addr = Ipv4Addr::new(169, 254, 12, 2);
    const BEHIND: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);

    fn interface(name: &str, medium: Medium, ip: [u8; 4]) -> Interface {
        let address = Address {
            ip: Ipv4Addr::from(ip),
            prefix: 16,
        };
        Interface {
            name: name.into(),
            medium: Some(medium),
            carrier: true,
            address: Some((address, AddressSource::Automatic)),
            default_route: false,
            speed_mbps: None,
            manager_owned: false,
        }
    }

    /// A Thunderbolt cable to a neighbour that forwards to one more machine, and a LAN.
    fn cabled() -> Inventory {
        Inventory {
            interfaces: vec![
                interface("tb0", Medium::Thunderbolt, [169, 254, 12, 1]),
                interface("eth0", Medium::Lan, [192, 0, 2, 1]),
            ],
            routes: vec![RouteEntry {
                destination: BEHIND,
                via: NEIGHBOUR,
                interface: "tb0".into(),
            }],
            ..Inventory::default()
        }
    }

    struct Answers;

    #[async_trait]
    impl DirectLinkProbe for Answers {
        async fn open(&self, _peer: HostId, _addr: &str) -> FabricResult<Box<dyn ProbeSession>> {
            Ok(Box::new(Answers))
        }
    }

    #[async_trait]
    impl ProbeSession for Answers {
        async fn round_trip(&mut self) -> FabricResult<()> {
            Ok(())
        }
    }

    struct Bench {
        linkd: Arc<LinkdUnderlayDiscovery>,
        controller: OverwireController,
        router: Arc<Mutex<MultipathRouter>>,
        monitor: DirectLinkMonitor,
    }

    fn bench() -> Bench {
        let linkd = Arc::new(LinkdUnderlayDiscovery::new());
        let controller = OverwireController::new(FabricId([1; 5]), LOCAL, "eth0");
        let router = Arc::new(Mutex::new(MultipathRouter::default()));
        let prober = DirectLinkProber::new(Arc::clone(&router), Arc::new(Answers));
        let discovery = Arc::clone(&linkd);
        let monitor = DirectLinkMonitor::new(controller.clone(), LOCAL, discovery, prober);
        Bench {
            linkd,
            controller,
            router,
            monitor,
        }
    }

    fn claim(addr: Ipv4Addr) -> UnderlayAddr {
        UnderlayAddr {
            tier: UnderlayTier::DirectThunderbolt,
            addr: format!("{addr}:19471"),
            iface: "tb0".into(),
            ula_v6: "fd00::1".into(),
        }
    }

    #[tokio::test]
    async fn a_linkd_inventory_becomes_classified_underlays() -> TestResult {
        let bench = bench();
        bench.linkd.update_inventory(LOCAL, cabled()).await;
        bench.monitor.refresh().await?;
        let paths = bench.monitor.paths().borrow().clone();
        let addrs = crate::advertised_underlays(&paths, FabricId([1; 5]), &LOCAL, 19471, "");
        let addrs: Vec<_> = addrs
            .iter()
            .map(|found| (found.tier, found.addr.as_str()))
            .collect();
        assert_eq!(
            addrs,
            [
                (UnderlayTier::DirectThunderbolt, "169.254.12.1:19471"),
                (UnderlayTier::DirectLan, "192.0.2.1:19471"),
            ]
        );
        // The peer behind the neighbour called its address a WAN one.
        let behind = UnderlayAddr {
            tier: UnderlayTier::Wan,
            ..claim(BEHIND)
        };
        assert_eq!(
            reachable_underlays(&paths, &[behind])[0].tier,
            UnderlayTier::DirectThunderbolt
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_lost_cable_drains_its_subflow_and_a_returned_one_serves_again() -> TestResult {
        let no_carrier = {
            let mut inventory = cabled();
            inventory.interfaces[0].carrier = false;
            inventory
        };
        let no_interface = {
            let mut inventory = cabled();
            inventory.interfaces.remove(0);
            inventory
        };
        for unplugged in [no_carrier, no_interface] {
            let bench = bench();
            bench.linkd.update_inventory(LOCAL, cabled()).await;
            bench.monitor.refresh().await?;
            let cable = bench
                .controller
                .add_mptcp_path("tb0", "fd00::1".parse()?, false)?;
            let lan = bench
                .controller
                .add_mptcp_path("eth0", "fd00::2".parse()?, true)?;

            bench.linkd.update_inventory(LOCAL, unplugged).await;
            bench.monitor.refresh().await?;
            assert_eq!(bench.controller.active_mptcp_paths()?, [lan]);

            bench.linkd.update_inventory(LOCAL, cabled()).await;
            bench.monitor.refresh().await?;
            assert_eq!(
                bench
                    .controller
                    .add_mptcp_path("tb0", "fd00::1".parse()?, false)?,
                cable
            );
            let mut active = bench.controller.active_mptcp_paths()?;
            active.sort_unstable();
            assert_eq!(active, [cable, lan]);
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn the_monitor_probes_new_peers_at_once_and_new_cables_at_the_next_refresh() -> TestResult
    {
        let Bench {
            linkd,
            router,
            monitor,
            ..
        } = bench();
        let lan_only = Inventory {
            interfaces: vec![interface("eth0", Medium::Lan, [192, 0, 2, 1])],
            ..Inventory::default()
        };
        linkd.update_inventory(LOCAL, lan_only).await;
        let (peers, known) = watch::channel(Vec::new());
        let (report, mut outcomes) = tokio::sync::mpsc::unbounded_channel();
        let started = Instant::now();
        let watching = tokio::spawn(async move {
            let send =
                move |outcome: ProbeOutcome| report.send((outcome.addr, started.elapsed())).is_ok();
            monitor.run(known, |outcome| assert!(send(outcome))).await
        });
        tokio::time::sleep(Duration::from_secs(5)).await;
        let lan = Ipv4Addr::new(192, 0, 2, 2);
        peers.send(vec![PeerUnderlays {
            peer: PEER,
            underlays: vec![claim(lan), claim(NEIGHBOUR)],
        }])?;
        // Without a cable the link-local address of the peer leads nowhere, so only the LAN is probed.
        assert_eq!(
            outcomes.recv().await,
            Some((claim(lan).addr, Duration::from_secs(5)))
        );
        linkd.update_inventory(LOCAL, cabled()).await;
        assert_eq!(
            outcomes.recv().await,
            Some((claim(NEIGHBOUR).addr, UNDERLAY_REFRESH_PERIOD))
        );
        drop(peers);
        watching.await??;
        let router = router.lock().map_err(|_| "poisoned")?;
        let stale = router.stale_higher_tier_candidates(PEER, &[claim(NEIGHBOUR)], BootTime::now());
        assert!(stale.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_host_whose_underlays_cannot_be_read_ends_the_monitor() {
        let bench = bench();
        let (_peers, known) = watch::channel(Vec::new());
        let ended = bench.monitor.run(known, |_| {}).await;
        assert!(matches!(ended, Err(FabricError::NotFound(_))), "{ended:?}");
    }

    #[tokio::test]
    async fn the_local_host_is_read_from_the_operating_system() -> TestResult {
        let linkd = Arc::new(LinkdUnderlayDiscovery::new());
        let underlays = LinkdUnderlays::new(Arc::clone(&linkd), LOCAL, "example-host");
        for path in underlays.discover_underlays(LOCAL).await? {
            assert!(!path.interface_name.is_empty());
        }
        // Only the inventory of the local host is ever read, so another one is unknown until it is given.
        assert!(matches!(
            underlays.discover_underlays(PEER).await,
            Err(FabricError::NotFound(_))
        ));
        linkd.update_inventory(PEER, cabled()).await;
        assert_eq!(underlays.discover_underlays(PEER).await?.len(), 2);
        Ok(())
    }
}
