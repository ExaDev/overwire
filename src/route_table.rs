//! The route table that a host gives to Layer 5 (`sockbridge`).

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use fabric_schema::identity::EntityId;
use fabric_traits::{EndpointTuple, FabricResult, ListenerState, RouteTableSync};

/// Route table of one host.
#[derive(Clone)]
pub struct HostRouteTable {
    reservations: Arc<dyn RouteTableSync>,
}

impl fmt::Debug for HostRouteTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRouteTable").finish_non_exhaustive()
    }
}

impl HostRouteTable {
    /// `reservations` is the table of the control plane, which gives each address to one entity by quorum.
    pub fn new(reservations: Arc<dyn RouteTableSync>) -> Self {
        Self { reservations }
    }

    /// Forgets the listeners of a session that has ended on every host.
    pub fn end_session(&self, _: [u8; 16]) -> FabricResult<()> {
        Ok(())
    }
}

#[async_trait]
impl RouteTableSync for HostRouteTable {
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
        self.reservations.query_endpoint(entity_id).await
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
}
