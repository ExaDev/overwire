#![forbid(unsafe_code)]
//! What every `RouteTableSync` has to do, checked on the table of a host, on the one of the control plane behind it, and on broken ones that each check has to catch.

use std::collections::BTreeMap;
use std::slice::from_ref;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use fabric_control::ControlQuorum;
use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_schema::route::{
    ListenerContractVersion, ListenerRecord, ListenerReplica, ListenerUpdate,
};
use fabric_schema::SchemaError;
use fabric_traits::{
    EndpointTuple, FabricError, FabricResult, ListenerState, LoopbackScope, RouteTableSync,
};
use overwire::HostRouteTable;

type Table = Arc<dyn RouteTableSync>;

const SESSION: [u8; 16] = [7; 16];
const OTHER_SESSION: [u8; 16] = [8; 16];
const VOTERS: [u8; 3] = [1, 2, 3];

/// Host and entity ids sort in reverse of the member ids, so that a table that compares the wrong one shows.
fn host(member: u8) -> HostId {
    HostId([!member; 32])
}

fn entity(member: u8) -> EntityId {
    EntityId([!member; 32])
}

fn tcp(a: u8, port: u16) -> EndpointTuple {
    EndpointTuple::Ip {
        ip: [a, 0, 0, a / 127].into(),
        port,
        protocol: "tcp".into(),
        v6only: false,
    }
}

/// An address of the loopback device, and the wildcard that overlaps it.
fn loopback(port: u16) -> EndpointTuple {
    tcp(127, port)
}

fn wildcard(port: u16) -> EndpointTuple {
    tcp(0, port)
}

fn port_of(endpoint: &EndpointTuple) -> FabricResult<u16> {
    match endpoint {
        EndpointTuple::Ip { port, .. } => Ok(*port),
        EndpointTuple::Unix { .. } => Err(FabricError::NotFound(format!("port of {endpoint:?}"))),
    }
}

fn listener(member: u8, endpoint: &EndpointTuple) -> ListenerRecord {
    ListenerRecord {
        entity_id: entity(member),
        endpoint: endpoint.clone(),
        member_id: MemberId([member; 32]),
        host_id: host(member),
        seq: 1,
        so_reuseport: false,
        loopback_scope: LoopbackScope::MeshShared,
        listen_refcount: 1,
    }
}

fn update(session_id: [u8; 16], listeners: Vec<ListenerRecord>) -> ListenerUpdate {
    ListenerUpdate {
        version: ListenerContractVersion::V1,
        session_id,
        listeners,
    }
}

/// Sends `listeners` and returns the replica that the table answers with.
async fn send(
    table: &dyn RouteTableSync,
    session_id: [u8; 16],
    listeners: Vec<ListenerRecord>,
) -> FabricResult<ListenerReplica> {
    let held = table
        .replicate_listeners(update(session_id, listeners))
        .await?;
    let mut replica = ListenerReplica::default();
    replica.join(held.listeners)?;
    Ok(replica)
}

/// Members of a replica, and those of them that have a route.
fn members(replica: &ListenerReplica) -> (Vec<u8>, Vec<u8>) {
    let id = |record: &ListenerRecord| record.member_id.0[0];
    (
        replica.records().map(id).collect(),
        replica.routes().routed.into_iter().map(id).collect(),
    )
}

/// Endpoints that the table names for the entity of `member`.
async fn endpoints(table: &dyn RouteTableSync, member: u8) -> FabricResult<Vec<EndpointTuple>> {
    let states = table.query_endpoint(entity(member)).await?;
    Ok(states.into_iter().map(|state| state.endpoint).collect())
}

async fn overlapping_listeners_are_all_taken_and_returned(
    table: &dyn RouteTableSync,
) -> FabricResult<bool> {
    let first = send(table, SESSION, vec![listener(2, &wildcard(80))]).await?;
    let second = send(table, SESSION, vec![listener(1, &loopback(80))]).await?;
    let read = send(table, SESSION, vec![]).await?;
    Ok(members(&first) == (vec![2], vec![2])
        && members(&second) == (vec![1, 2], vec![1])
        && read == second)
}

async fn the_lowest_member_keeps_the_route_until_it_leaves(
    table: &dyn RouteTableSync,
) -> FabricResult<bool> {
    let address = loopback(80);
    for member in [2, 1, 3] {
        send(table, SESSION, vec![listener(member, &address)]).await?;
    }
    for lowest in [1, 2] {
        for member in lowest..=3 {
            let expected = Vec::from_iter((member == lowest).then(|| address.clone()));
            if endpoints(table, member).await? != expected {
                return Ok(false);
            }
        }
        send(table, SESSION, vec![listener(lowest, &address).withdrawn()]).await?;
    }
    Ok(endpoints(table, 3).await? == [address])
}

async fn listeners_with_so_reuseport_share_an_address(
    table: &dyn RouteTableSync,
) -> FabricResult<bool> {
    let address = loopback(80);
    let sharing = [2, 1].map(|member| ListenerRecord {
        so_reuseport: true,
        ..listener(member, &address)
    });
    send(table, SESSION, sharing.to_vec()).await?;
    for member in [1, 2] {
        if endpoints(table, member).await? != [address.clone()] {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn an_old_copy_does_not_bring_a_listener_back(
    table: &dyn RouteTableSync,
) -> FabricResult<bool> {
    let old = listener(1, &loopback(80));
    let withdrawn = old.clone().withdrawn();
    for record in [&old, &withdrawn] {
        send(table, SESSION, vec![record.clone()]).await?;
    }
    let held = send(table, SESSION, vec![old.clone()]).await?;
    if !held.records().eq([&withdrawn]) || !endpoints(table, 1).await?.is_empty() {
        return Ok(false);
    }
    let again = ListenerRecord { seq: 2, ..old };
    let held = send(table, SESSION, vec![again.clone()]).await?;
    Ok(held.records().eq([&again]) && endpoints(table, 1).await? == [again.endpoint])
}

async fn listeners_of_different_sessions_do_not_meet(
    table: &dyn RouteTableSync,
) -> FabricResult<bool> {
    let address = loopback(80);
    let mine = send(table, SESSION, vec![listener(1, &address)]).await?;
    let other = send(table, OTHER_SESSION, vec![listener(2, &address)]).await?;
    Ok(members(&mine) == (vec![1], vec![1])
        && members(&other) == (vec![2], vec![2])
        && endpoints(table, 2).await? == [address])
}

async fn an_update_with_port_zero_is_refused_whole(
    table: &dyn RouteTableSync,
) -> FabricResult<bool> {
    let sent = vec![listener(1, &loopback(80)), listener(1, &loopback(0))];
    let refused = send(table, SESSION, sent).await;
    Ok(
        refused == Err(FabricError::Schema(SchemaError::UnresolvedListenerPort))
            && send(table, SESSION, vec![]).await? == ListenerReplica::default(),
    )
}

async fn a_reservation_refuses_what_another_entity_has(
    table: &dyn RouteTableSync,
) -> FabricResult<bool> {
    let private = ListenerRecord {
        loopback_scope: LoopbackScope::Isolated,
        ..listener(1, &wildcard(90))
    };
    send(table, SESSION, vec![listener(1, &wildcard(80)), private]).await?;
    let listened_on = table.publish_bind(entity(2), loopback(80), false).await;
    let own = table.publish_bind(entity(1), loopback(80), false).await;
    let reserved = table.publish_bind(entity(2), wildcard(80), false).await;
    let isolated = table.publish_bind(entity(2), loopback(90), false).await;
    Ok(matches!(listened_on, Err(FabricError::AddrInUse(_)))
        && own == Ok(loopback(80))
        && matches!(reserved, Err(FabricError::AddrInUse(_)))
        && isolated == Ok(loopback(90))
        // What was refused is not kept as a reservation.
        && endpoints(table, 2).await? == [loopback(90)])
}

async fn a_reservation_of_port_zero_gets_a_free_port(
    table: &dyn RouteTableSync,
) -> FabricResult<bool> {
    let first = table.publish_bind(entity(1), loopback(0), true).await?;
    // Tables give ports in ascending order, so these are next.
    let taken = [1, 2].map(|step| port_of(&first).map(|port| loopback(port + step)));
    let mut listeners = Vec::new();
    for endpoint in taken {
        listeners.push(listener(2, &endpoint?));
    }
    send(table, SESSION, listeners.clone()).await?;
    let second = table.publish_bind(entity(1), loopback(0), true).await?;
    let is_free = port_of(&second)? != 0
        && !second.overlaps(&first)
        && !listeners.iter().any(|l| l.endpoint.overlaps(&second));
    // A port that was passed over is still there for the entity that listens on it.
    for listener in listeners {
        let endpoint = listener.endpoint;
        let own = table.publish_bind(entity(2), endpoint.clone(), false).await;
        if own != Ok(endpoint) {
            return Ok(false);
        }
    }
    Ok(is_free)
}

async fn a_reservation_and_a_listener_do_not_end_each_other(
    table: &dyn RouteTableSync,
) -> FabricResult<bool> {
    let address = wildcard(80);
    let state = |listen_refcount| ListenerState {
        entity_id: entity(1),
        endpoint: address.clone(),
        listen_refcount,
        is_registered_listener: listen_refcount > 0,
        loopback_scope: LoopbackScope::MeshShared,
    };
    send(table, SESSION, vec![listener(1, &address)]).await?;
    let mut kept = true;
    for end_by_state in [false, true] {
        table
            .publish_bind(entity(1), address.clone(), false)
            .await?;
        table.set_listen_refcount(state(2)).await?;
        kept &= endpoints(table, 1).await?.len() == 2;
        if end_by_state {
            table.set_listen_refcount(state(0)).await?;
        } else {
            table
                .invalidate_rejected(entity(1), address.clone())
                .await?;
        }
        kept &= endpoints(table, 1).await? == [address.clone()];
    }
    table
        .publish_bind(entity(1), address.clone(), false)
        .await?;
    send(table, SESSION, vec![listener(1, &address).withdrawn()]).await?;
    Ok(kept && endpoints(table, 1).await? == [address])
}

macro_rules! checks {
    ($($check:ident),* $(,)?) => {
        /// Names of the checks that a table fails, each run on a table of its own.
        async fn violations(new_table: impl Fn() -> Table) -> Vec<&'static str> {
            let mut violations = Vec::new();
            $(
                let result = $check(new_table().as_ref()).await;
                if result != Ok(true) {
                    println!("{}: {result:?}", stringify!($check));
                    violations.push(stringify!($check));
                }
            )*
            violations
        }
    };
}

checks!(
    overlapping_listeners_are_all_taken_and_returned,
    the_lowest_member_keeps_the_route_until_it_leaves,
    listeners_with_so_reuseport_share_an_address,
    an_old_copy_does_not_bring_a_listener_back,
    listeners_of_different_sessions_do_not_meet,
    an_update_with_port_zero_is_refused_whole,
    a_reservation_refuses_what_another_entity_has,
    a_reservation_of_port_zero_gets_a_free_port,
    a_reservation_and_a_listener_do_not_end_each_other,
);

fn control_plane() -> Arc<ControlQuorum> {
    Arc::new(ControlQuorum::new(
        host(1),
        VOTERS.map(host).to_vec(),
        BTreeMap::new(),
    ))
}

#[tokio::test]
async fn the_table_of_a_host_conforms() {
    let violations = violations(|| Arc::new(HostRouteTable::new(control_plane()))).await;
    assert_eq!(violations, [""; 0]);
}

#[tokio::test]
async fn the_table_of_the_control_plane_conforms() {
    assert_eq!(violations(|| control_plane()).await, [""; 0]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// Refuses a listener that overlaps another one.
    RefusesOverlaps,
    /// Answers with what it was sent.
    AnswersWithTheUpdate,
    /// Leaves withdrawn listeners out of its answers.
    HidesWithdrawals,
    /// Gives a contested address to the highest member.
    HighestMemberWins,
    /// Drops `SO_REUSEPORT`.
    IgnoresReusePort,
    /// Keeps the listeners of all sessions together.
    MixesSessions,
    /// Leaves out the listeners with port 0 and takes the others.
    SkipsPortZero,
    /// Reserves without looking at the listeners.
    ReservesBlindly,
    /// Withdraws the listener when a reservation ends.
    EndsListeners,
    /// Predates the replication of listeners.
    Older,
}

struct Broken {
    fault: Fault,
    listeners: Arc<ControlQuorum>,
    reservations: Arc<ControlQuorum>,
}

impl Broken {
    fn new(fault: Fault) -> Self {
        let listeners = control_plane();
        let reservations = if fault == Fault::ReservesBlindly {
            control_plane()
        } else {
            listeners.clone()
        };
        Self {
            fault,
            listeners,
            reservations,
        }
    }

    /// Changes a record on its way in, and back on its way out.
    fn change(&self, record: &mut ListenerRecord) {
        match self.fault {
            Fault::HighestMemberWins => record.member_id = MemberId(record.member_id.0.map(|b| !b)),
            Fault::IgnoresReusePort => record.so_reuseport = false,
            _ => {}
        }
    }
}

#[async_trait]
impl RouteTableSync for Broken {
    async fn publish_bind(
        &self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple> {
        self.reservations
            .publish_bind(entity_id, tuple, port_zero)
            .await
    }

    async fn set_listen_refcount(&self, state: ListenerState) -> FabricResult<()> {
        self.reservations.set_listen_refcount(state).await
    }

    async fn query_endpoint(&self, entity_id: EntityId) -> FabricResult<Vec<ListenerState>> {
        let mut states = self.listeners.query_endpoint(entity_id).await?;
        if self.fault == Fault::ReservesBlindly {
            states.extend(self.reservations.query_endpoint(entity_id).await?);
        }
        Ok(states)
    }

    async fn invalidate_rejected(
        &self,
        entity_id: EntityId,
        endpoint: EndpointTuple,
    ) -> FabricResult<()> {
        if self.fault == Fault::EndsListeners {
            let held = self.replicate_listeners(update(SESSION, vec![])).await?;
            let ended = held
                .listeners
                .into_iter()
                .filter(|record| record.endpoint == endpoint)
                .map(ListenerRecord::withdrawn)
                .collect();
            self.replicate_listeners(update(SESSION, ended)).await?;
        }
        self.reservations
            .invalidate_rejected(entity_id, endpoint)
            .await
    }

    async fn replicate_listeners(&self, mut sent: ListenerUpdate) -> FabricResult<ListenerUpdate> {
        let session_id = sent.session_id;
        let echo = sent.clone();
        sent.listeners.iter_mut().for_each(|r| self.change(r));
        match self.fault {
            Fault::Older => return Err(FabricError::Unsupported("listeners".into())),
            Fault::MixesSessions => sent.session_id = SESSION,
            Fault::SkipsPortZero => sent
                .listeners
                .retain(|record| port_of(&record.endpoint) != Ok(0)),
            Fault::RefusesOverlaps => {
                let held = self
                    .listeners
                    .replicate_listeners(update(session_id, vec![]))
                    .await?;
                let contested = held.listeners.iter().any(|held| {
                    let others = sent
                        .listeners
                        .iter()
                        .filter(|r| r.member_id != held.member_id);
                    held.is_live() && others.into_iter().any(|record| record.contests(held))
                });
                if contested {
                    return Err(FabricError::AddrInUse("a listener".into()));
                }
            }
            _ => {}
        }
        let mut held = self.listeners.replicate_listeners(sent).await?;
        held.session_id = session_id;
        held.listeners.iter_mut().for_each(|r| self.change(r));
        match self.fault {
            Fault::AnswersWithTheUpdate => return Ok(echo),
            Fault::HidesWithdrawals => held.listeners.retain(ListenerRecord::is_live),
            _ => {}
        }
        Ok(held)
    }
}

#[tokio::test]
async fn a_broken_table_does_not_conform() {
    for (fault, caught_by) in [
        (
            Fault::RefusesOverlaps,
            "overlapping_listeners_are_all_taken_and_returned",
        ),
        (
            Fault::AnswersWithTheUpdate,
            "overlapping_listeners_are_all_taken_and_returned",
        ),
        (
            Fault::HidesWithdrawals,
            "an_old_copy_does_not_bring_a_listener_back",
        ),
        (
            Fault::HighestMemberWins,
            "the_lowest_member_keeps_the_route_until_it_leaves",
        ),
        (
            Fault::IgnoresReusePort,
            "listeners_with_so_reuseport_share_an_address",
        ),
        (
            Fault::MixesSessions,
            "listeners_of_different_sessions_do_not_meet",
        ),
        (
            Fault::SkipsPortZero,
            "an_update_with_port_zero_is_refused_whole",
        ),
        (
            Fault::ReservesBlindly,
            "a_reservation_refuses_what_another_entity_has",
        ),
        (
            Fault::ReservesBlindly,
            "a_reservation_of_port_zero_gets_a_free_port",
        ),
        (
            Fault::EndsListeners,
            "a_reservation_and_a_listener_do_not_end_each_other",
        ),
        (
            Fault::Older,
            "overlapping_listeners_are_all_taken_and_returned",
        ),
    ] {
        let violations = violations(|| Arc::new(Broken::new(fault))).await;
        assert!(violations.contains(&caught_by), "{fault:?}: {violations:?}");
    }
}

#[tokio::test]
async fn hosts_without_a_quorum_route_and_agree_once_they_meet() -> FabricResult<()> {
    let address = loopback(80);
    let tables = [2, 1].map(|member| {
        let control = control_plane();
        for voter in VOTERS {
            control.set_voter_offline(host(voter), voter != member);
        }
        (member, HostRouteTable::new(control))
    });
    for (member, table) in &tables {
        let reserved = table.publish_bind(entity(3), loopback(90), false).await;
        assert!(
            matches!(&reserved, Err(FabricError::InvalidState(why)) if why.contains("quorum lost")),
            "{reserved:?}"
        );
        let alone = send(table, SESSION, vec![listener(*member, &address)]).await?;
        assert_eq!(members(&alone), (vec![*member], vec![*member]));
        assert_eq!(endpoints(table, *member).await?, from_ref(&address));
    }
    let [(_, a), (_, b)] = &tables;
    let from_a = a.replicate_listeners(update(SESSION, vec![])).await?;
    let joined = b.replicate_listeners(from_a).await?;
    a.replicate_listeners(joined).await?;
    for (_, table) in &tables {
        assert_eq!(endpoints(table, 1).await?, from_ref(&address));
        assert_eq!(endpoints(table, 2).await?, []);
    }
    Ok(())
}

#[tokio::test]
async fn a_session_that_ended_leaves_nothing() -> FabricResult<()> {
    let table = HostRouteTable::new(control_plane());
    for session in [SESSION, OTHER_SESSION] {
        send(&table, session, vec![listener(1, &loopback(80))]).await?;
    }
    table.end_session(SESSION)?;
    assert_eq!(
        send(&table, SESSION, vec![]).await?,
        ListenerReplica::default()
    );
    let other = send(&table, OTHER_SESSION, vec![]).await?;
    assert_eq!(members(&other), (vec![1], vec![1]));
    Ok(())
}

/// The control plane, which may lose its quorum just before it is asked to end a reservation.
struct LosesQuorum {
    control: Arc<ControlQuorum>,
    is_lost: AtomicBool,
}

#[async_trait]
impl RouteTableSync for LosesQuorum {
    async fn publish_bind(
        &self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple> {
        self.control.publish_bind(entity_id, tuple, port_zero).await
    }

    async fn set_listen_refcount(&self, state: ListenerState) -> FabricResult<()> {
        self.control.set_listen_refcount(state).await
    }

    async fn query_endpoint(&self, entity_id: EntityId) -> FabricResult<Vec<ListenerState>> {
        self.control.query_endpoint(entity_id).await
    }

    async fn invalidate_rejected(
        &self,
        entity_id: EntityId,
        endpoint: EndpointTuple,
    ) -> FabricResult<()> {
        if self.is_lost.load(Ordering::Relaxed) {
            return Err(FabricError::InvalidState("control quorum lost".into()));
        }
        self.control.invalidate_rejected(entity_id, endpoint).await
    }
}

#[tokio::test]
async fn a_reservation_stands_when_a_port_passed_over_cannot_be_given_back() -> FabricResult<()> {
    let control = Arc::new(LosesQuorum {
        control: control_plane(),
        is_lost: AtomicBool::new(false),
    });
    let table = HostRouteTable::new(control.clone());
    let first = table.publish_bind(entity(1), loopback(0), true).await?;
    let taken = loopback(port_of(&first)? + 1);
    send(&table, SESSION, vec![listener(2, &taken)]).await?;

    control.is_lost.store(true, Ordering::Relaxed);
    let second = table.publish_bind(entity(1), loopback(0), true).await?;
    assert_eq!(endpoints(&table, 1).await?, [first, taken.clone(), second]);

    // The next reservation, by whomever, gives the port back first.
    control.is_lost.store(false, Ordering::Relaxed);
    let own = table.publish_bind(entity(2), taken.clone(), false).await;
    assert_eq!(own, Ok(taken));
    Ok(())
}
