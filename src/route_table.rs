//! The route table that a host gives to Layer 5 (`sockbridge`): its own replica of the listeners of each session, in front of the reservations of the control plane.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use fabric_schema::identity::EntityId;
use fabric_schema::route::{ListenerContractVersion, ListenerReplica, ListenerUpdate};
use fabric_traits::{
    EndpointTuple, FabricError, FabricResult, ListenerState, LoopbackScope, RouteTableSync,
};

type Sessions = BTreeMap<[u8; 16], ListenerReplica>;

/// Route table of one host.
///
/// A listener goes into the replica of this host without asking anyone, so a host that is cut off from the control plane still routes. Peers exchange the replies of [`RouteTableSync::replicate_listeners`]. A reservation needs the control plane, and is refused here as well when it overlaps a listener that this host knows of.
#[derive(Clone)]
pub struct HostRouteTable {
    reservations: Arc<dyn RouteTableSync>,
    sessions: Arc<Mutex<Sessions>>,
    /// Reservations to give back, of ports that a listener here has.
    passed_over: Arc<Mutex<Vec<(EntityId, EndpointTuple)>>>,
}

impl fmt::Debug for HostRouteTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRouteTable")
            .field("sessions", &self.sessions)
            .finish_non_exhaustive()
    }
}

impl HostRouteTable {
    /// `reservations` is the table of the control plane, which gives each address to one entity by quorum. Nothing else may send it the listeners, since [`RouteTableSync::query_endpoint`] adds the ones of this host to its answer.
    pub fn new(reservations: Arc<dyn RouteTableSync>) -> Self {
        Self {
            reservations,
            sessions: Arc::default(),
            passed_over: Arc::default(),
        }
    }

    /// Forgets the listeners of a session that has ended on every host. Until then the withdrawn ones are kept too, so that an old copy does not bring them back.
    pub fn end_session(&self, session_id: [u8; 16]) -> FabricResult<()> {
        self.sessions()?.remove(&session_id);
        Ok(())
    }

    fn passed_over(&self) -> FabricResult<MutexGuard<'_, Vec<(EntityId, EndpointTuple)>>> {
        self.passed_over.lock().map_err(|_| poisoned())
    }

    /// Gives back the reservations that were passed over. One that the control plane does not take back now stays for the next call.
    async fn give_back(&self) -> FabricResult<()> {
        let passed_over = std::mem::take(&mut *self.passed_over()?);
        for (entity_id, endpoint) in passed_over {
            let returned = self
                .reservations
                .invalidate_rejected(entity_id, endpoint.clone())
                .await;
            if returned.is_err() {
                self.passed_over()?.push((entity_id, endpoint));
            }
        }
        Ok(())
    }

    fn sessions(&self) -> FabricResult<MutexGuard<'_, Sessions>> {
        self.sessions.lock().map_err(|_| poisoned())
    }

    /// Whether another entity shares a listener over the mesh that overlaps `endpoint`. The entity that reserves an address is the one expected to listen on it.
    fn is_listened_on(&self, entity_id: EntityId, endpoint: &EndpointTuple) -> FabricResult<bool> {
        Ok(self
            .sessions()?
            .values()
            .flat_map(ListenerReplica::records)
            .any(|listener| {
                listener.is_live()
                    && listener.loopback_scope == LoopbackScope::MeshShared
                    && listener.entity_id != entity_id
                    && listener.endpoint.overlaps(endpoint)
            }))
    }
}

fn poisoned() -> FabricError {
    FabricError::InvalidState("route table lock poisoned".into())
}

#[async_trait]
impl RouteTableSync for HostRouteTable {
    async fn publish_bind(
        &self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple> {
        self.give_back().await?;
        // A port that is passed over stays reserved until the end, so that the control plane gives another one each time.
        let reserved = loop {
            match self
                .reservations
                .publish_bind(entity_id, tuple.clone(), port_zero)
                .await
            {
                Ok(endpoint) if self.is_listened_on(entity_id, &endpoint)? => {
                    let was_chosen = endpoint != tuple;
                    self.passed_over()?.push((entity_id, endpoint));
                    if !was_chosen {
                        break Err(FabricError::AddrInUse(format!(
                            "another entity listens on {tuple:?}"
                        )));
                    }
                }
                other => break other,
            }
        };
        self.give_back().await?;
        reserved
    }

    async fn set_listen_refcount(&self, state: ListenerState) -> FabricResult<()> {
        self.reservations.set_listen_refcount(state).await
    }

    async fn query_endpoint(&self, entity_id: EntityId) -> FabricResult<Vec<ListenerState>> {
        let mut states = self.reservations.query_endpoint(entity_id).await?;
        states.extend(
            self.sessions()?
                .values()
                .flat_map(|session| session.routes().routed)
                .filter(|listener| listener.entity_id == entity_id)
                .map(|listener| ListenerState {
                    entity_id,
                    endpoint: listener.endpoint.clone(),
                    listen_refcount: listener.listen_refcount,
                    is_registered_listener: true,
                    loopback_scope: listener.loopback_scope,
                }),
        );
        Ok(states)
    }

    async fn invalidate_rejected(
        &self,
        entity_id: EntityId,
        endpoint: EndpointTuple,
    ) -> FabricResult<()> {
        self.reservations
            .invalidate_rejected(entity_id, endpoint)
            .await
    }

    async fn replicate_listeners(&self, update: ListenerUpdate) -> FabricResult<ListenerUpdate> {
        let ListenerUpdate {
            version: ListenerContractVersion::V1,
            session_id,
            listeners,
        } = update;
        let mut sessions = self.sessions()?;
        if !listeners.is_empty() {
            sessions.entry(session_id).or_default().join(listeners)?;
        }
        Ok(ListenerUpdate {
            version: ListenerContractVersion::V1,
            session_id,
            listeners: sessions
                .get(&session_id)
                .into_iter()
                .flat_map(ListenerReplica::records)
                .cloned()
                .collect(),
        })
    }
}
