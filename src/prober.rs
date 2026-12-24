//! Measures the direct addresses of peers before any traffic needs them, so that a link is known to be up and nearer than [`DIRECT_LINK_RTT`](crate::multipath::DIRECT_LINK_RTT) by the time it is chosen.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use tokio::task::JoinSet;
use tokio::time::{timeout, Instant};

use crate::multipath::MultipathRouter;
use crate::underlay::UnderlayAddr;

/// Time within which an address has to accept the connection and answer every round trip.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Round trips measured on one connection, of which the shortest counts, since every delay on the way only ever adds to the length of the link.
pub const PROBE_ROUND_TRIPS: u32 = 3;

/// Opens the connections that a [`DirectLinkProber`] measures.
#[async_trait]
pub trait DirectLinkProbe: Send + Sync {
    /// Connects to `peer` at `addr`, a `host:port`, and proves that the machine which answers holds the key of `peer`. Another machine can have the same address on another cable, so an answer without that proof must be an error.
    async fn open(&self, peer: HostId, addr: &str) -> FabricResult<Box<dyn ProbeSession>>;
}

/// An authenticated connection to one address of a peer.
#[async_trait]
pub trait ProbeSession: Send {
    /// Sends the smallest message the peer answers at once, and returns when the answer is there.
    async fn round_trip(&mut self) -> FabricResult<()>;
}

/// A peer with the addresses it can be reached at from this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerUnderlays {
    pub peer: HostId,
    pub underlays: Vec<UnderlayAddr>,
}

/// What a probe of one address found: its round trip, or why there was none.
#[derive(Debug)]
pub struct ProbeOutcome {
    pub peer: HostId,
    pub addr: String,
    pub rtt: FabricResult<Duration>,
}

/// Probes the direct addresses that the router wants measured and tells it the results.
#[derive(Clone)]
pub struct DirectLinkProber {
    router: Arc<Mutex<MultipathRouter>>,
    probe: Arc<dyn DirectLinkProbe>,
}

impl DirectLinkProber {
    pub fn new(router: Arc<Mutex<MultipathRouter>>, probe: Arc<dyn DirectLinkProbe>) -> Self {
        Self { router, probe }
    }

    /// Probes every address that [`MultipathRouter::stale_higher_tier_candidates`] names at `now`, all at the same time, and returns when the last one has answered or timed out after [`PROBE_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// Only when the router's lock is poisoned. An address that cannot be reached is an outcome, not an error.
    pub async fn run_once(
        &self,
        peers: &[PeerUnderlays],
        now: BootTime,
    ) -> FabricResult<Vec<ProbeOutcome>> {
        let mut probes = JoinSet::new();
        for PeerUnderlays { peer, underlays } in peers {
            let due = self
                .router
                .lock()
                .map_err(poisoned)?
                .stale_higher_tier_candidates(*peer, underlays, now);
            for addr in due {
                let (peer, probe) = (*peer, Arc::clone(&self.probe));
                probes.spawn(async move {
                    let rtt = timeout(PROBE_TIMEOUT, measure(&*probe, peer, &addr))
                        .await
                        .unwrap_or_else(|_| {
                            Err(FabricError::Transport(format!(
                                "no answer from {addr} within {PROBE_TIMEOUT:?}"
                            )))
                        });
                    ProbeOutcome { peer, addr, rtt }
                });
            }
        }
        let outcomes = probes.join_all().await;
        let mut router = self.router.lock().map_err(poisoned)?;
        for ProbeOutcome { peer, addr, rtt } in &outcomes {
            match rtt {
                Ok(rtt) => router.record_probe(*peer, addr, *rtt, now),
                Err(_) => router.record_failure(*peer, addr, now),
            }
        }
        Ok(outcomes)
    }
}

/// Shortest round trip on one connection. Opening it is not timed, since the cryptography of the handshake takes longer than a direct link does.
async fn measure(probe: &dyn DirectLinkProbe, peer: HostId, addr: &str) -> FabricResult<Duration> {
    let mut session = probe.open(peer, addr).await?;
    let mut shortest = Duration::MAX;
    for _ in 0..PROBE_ROUND_TRIPS {
        let sent = Instant::now();
        session.round_trip().await?;
        shortest = shortest.min(sent.elapsed());
    }
    Ok(shortest)
}

fn poisoned<T>(_: std::sync::PoisonError<T>) -> FabricError {
    FabricError::InvalidState("multipath router lock poisoned".into())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::sleep;

    use super::*;
    use crate::multipath::{BASE_COOLDOWN_MS, DIRECT_LINK_RTT};
    use crate::underlay::UnderlayTier;

    const PEER: HostId = HostId([1; 32]);
    const RELAY: &str = "198.51.100.1:19471";
    const HANDSHAKE: Duration = Duration::from_millis(500);

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Round trips by address. An address without any never opens.
    struct Script(BTreeMap<String, Vec<Duration>>);

    struct ScriptSession(std::vec::IntoIter<Duration>);

    #[async_trait]
    impl DirectLinkProbe for Script {
        async fn open(&self, _peer: HostId, addr: &str) -> FabricResult<Box<dyn ProbeSession>> {
            sleep(HANDSHAKE).await;
            match self.0.get(addr) {
                Some(delays) => Ok(Box::new(ScriptSession(delays.clone().into_iter()))),
                None => std::future::pending().await,
            }
        }
    }

    #[async_trait]
    impl ProbeSession for ScriptSession {
        async fn round_trip(&mut self) -> FabricResult<()> {
            let delay = self
                .0
                .next()
                .ok_or_else(|| FabricError::Transport("connection closed".into()))?;
            sleep(delay).await;
            Ok(())
        }
    }

    fn cables(addrs: &[&str]) -> PeerUnderlays {
        PeerUnderlays {
            peer: PEER,
            underlays: addrs
                .iter()
                .map(|addr| UnderlayAddr {
                    tier: UnderlayTier::DirectThunderbolt,
                    addr: (*addr).to_owned(),
                    iface: "tb0".into(),
                    ula_v6: "fd00::1".into(),
                })
                .collect(),
        }
    }

    fn prober(script: &[(&str, &[u64])]) -> (DirectLinkProber, Arc<Mutex<MultipathRouter>>) {
        let router = Arc::new(Mutex::new(MultipathRouter::default()));
        let script = script
            .iter()
            .map(|(addr, millis)| {
                let delays = millis.iter().copied().map(Duration::from_millis).collect();
                ((*addr).to_owned(), delays)
            })
            .collect();
        let probe = Arc::new(Script(script));
        (DirectLinkProber::new(Arc::clone(&router), probe), router)
    }

    fn first(
        router: &Mutex<MultipathRouter>,
        peer: &PeerUnderlays,
        now: BootTime,
    ) -> FabricResult<Option<(UnderlayTier, String)>> {
        let router = router.lock().map_err(poisoned)?;
        let ranked = router.rank_candidates(PEER, &peer.underlays, RELAY, now);
        Ok(ranked.into_iter().next())
    }

    #[tokio::test(start_paused = true)]
    async fn the_shortest_round_trip_counts_and_the_handshake_does_not() -> TestResult {
        let (prober, router) = prober(&[("a:1", &[9, 1, 5])]);
        let peer = cables(&["a:1"]);
        let now = BootTime::from_millis(0);
        let outcomes = prober.run_once(std::slice::from_ref(&peer), now).await?;
        assert!(
            matches!(outcomes[..], [ProbeOutcome { rtt: Ok(rtt), .. }] if rtt == Duration::from_millis(1))
        );
        assert_eq!(
            first(&router, &peer, now)?,
            Some((UnderlayTier::DirectThunderbolt, "a:1".into()))
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_two_milliseconds_away_is_no_direct_link() -> TestResult {
        let (prober, router) = prober(&[("a:1", &[2, 2, 2])]);
        let peer = cables(&["a:1"]);
        let now = BootTime::from_millis(0);
        prober.run_once(std::slice::from_ref(&peer), now).await?;
        assert_eq!(DIRECT_LINK_RTT, Duration::from_millis(2));
        assert_eq!(
            first(&router, &peer, now)?,
            Some((UnderlayTier::Wan, "a:1".into()))
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn every_address_is_probed_at_once_and_a_silent_one_times_out() -> TestResult {
        let (prober, router) = prober(&[("a:1", &[1, 1, 1]), ("b:1", &[1])]);
        let peer = cables(&["silent:1", "a:1", "silent:2", "b:1"]);
        let now = BootTime::from_millis(0);
        let started = Instant::now();
        let outcomes = prober.run_once(std::slice::from_ref(&peer), now).await?;
        assert_eq!(started.elapsed(), PROBE_TIMEOUT);
        let mut answered: Vec<_> = outcomes
            .iter()
            .map(|outcome| (outcome.addr.as_str(), outcome.rtt.is_ok()))
            .collect();
        answered.sort_unstable();
        // The connection of `b:1` closes after its first answer.
        assert_eq!(
            answered,
            [
                ("a:1", true),
                ("b:1", false),
                ("silent:1", false),
                ("silent:2", false)
            ]
        );
        assert_eq!(
            first(&router, &peer, now)?.map(|(_, addr)| addr),
            Some("a:1".into())
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_link_that_came_back_takes_the_traffic_from_the_relay() -> TestResult {
        let (dead, router) = prober(&[]);
        let peer = cables(&["a:1"]);
        let start = BootTime::from_millis(0);
        dead.run_once(std::slice::from_ref(&peer), start).await?;
        assert_eq!(
            first(&router, &peer, start)?,
            Some((UnderlayTier::Wan, RELAY.into()))
        );

        let probe = Arc::new(Script([("a:1".into(), vec![Duration::ZERO; 3])].into()));
        let alive = DirectLinkProber::new(Arc::clone(&router), probe);
        let resting = BootTime::from_millis(BASE_COOLDOWN_MS - 1);
        assert!(alive
            .run_once(std::slice::from_ref(&peer), resting)
            .await?
            .is_empty());
        let rested = BootTime::from_millis(BASE_COOLDOWN_MS);
        assert_eq!(
            alive
                .run_once(std::slice::from_ref(&peer), rested)
                .await?
                .len(),
            1
        );
        assert_eq!(
            first(&router, &peer, rested)?,
            Some((UnderlayTier::DirectThunderbolt, "a:1".into()))
        );
        // Nothing is left to measure on a link that is up and near.
        assert!(alive
            .run_once(std::slice::from_ref(&peer), rested)
            .await?
            .is_empty());
        Ok(())
    }

    /// Expects the peer to name itself before it echoes.
    struct Tcp;

    struct TcpSession(TcpStream);

    #[async_trait]
    impl DirectLinkProbe for Tcp {
        async fn open(&self, peer: HostId, addr: &str) -> FabricResult<Box<dyn ProbeSession>> {
            let io = |error: std::io::Error| FabricError::Transport(error.to_string());
            let mut stream = TcpStream::connect(addr).await.map_err(io)?;
            stream.set_nodelay(true).map_err(io)?;
            let mut name = [0; 32];
            stream.read_exact(&mut name).await.map_err(io)?;
            if name != peer.0 {
                return Err(FabricError::Denied(format!("{addr} is another host")));
            }
            Ok(Box::new(TcpSession(stream)))
        }
    }

    #[async_trait]
    impl ProbeSession for TcpSession {
        async fn round_trip(&mut self) -> FabricResult<()> {
            let io = |error: std::io::Error| FabricError::Transport(error.to_string());
            self.0.write_all(&[7]).await.map_err(io)?;
            self.0.read_exact(&mut [0]).await.map_err(io)?;
            Ok(())
        }
    }

    /// Answers one connection as `name`, after a handshake that takes [`HANDSHAKE`].
    async fn echo_server(name: HostId, delay: Duration) -> std::io::Result<String> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?.to_string();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            stream.set_nodelay(true)?;
            sleep(HANDSHAKE).await;
            stream.write_all(&name.0).await?;
            let mut byte = [0];
            while stream.read(&mut byte).await? == 1 {
                sleep(delay).await;
                stream.write_all(&byte).await?;
            }
            std::io::Result::Ok(())
        });
        Ok(addr)
    }

    #[tokio::test]
    async fn a_probe_over_a_socket_times_the_answer_and_checks_who_gives_it() -> TestResult {
        let router = Arc::new(Mutex::new(MultipathRouter::default()));
        let prober = DirectLinkProber::new(Arc::clone(&router), Arc::new(Tcp));
        let near = echo_server(PEER, Duration::ZERO).await?;
        let far = echo_server(PEER, DIRECT_LINK_RTT).await?;
        let stranger = echo_server(HostId([2; 32]), Duration::ZERO).await?;
        let peer = cables(&[&near, &far, &stranger]);
        let outcomes = prober
            .run_once(std::slice::from_ref(&peer), BootTime::from_millis(0))
            .await?;
        assert_eq!(outcomes.len(), 3);
        for ProbeOutcome { addr, rtt, .. } in outcomes {
            match rtt {
                Ok(rtt) if addr == near => assert!(rtt < HANDSHAKE, "{rtt:?}"),
                Ok(rtt) if addr == far => assert!(rtt >= DIRECT_LINK_RTT, "{rtt:?}"),
                Err(FabricError::Denied(_)) if addr == stranger => {}
                rtt => return Err(format!("{addr}: {rtt:?}").into()),
            }
        }
        Ok(())
    }
}
