//! Tier A route table: addresses reserved by quorum, with dual-stack `::` `v6only`, `port = 0` allocation and `AF_UNIX` endpoints, and the replicated listeners of each session.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use fabric_schema::identity::EntityId;
use fabric_schema::route::{ListenerContractVersion, ListenerReplica, ListenerUpdate};
use fabric_traits::{EndpointTuple, FabricError, FabricResult, ListenerState, LoopbackScope};

/// Ports handed out for a reservation that asks for port 0.
const EPHEMERAL_PORTS: RangeInclusive<u16> = 32768..=60999;

/// Route table backing [`fabric_traits::RouteTableSync`].
#[derive(Debug, Default)]
pub struct QuorumRouteTable {
    /// Port that the last reservation of port 0 was given.
    last_ephemeral_port: Option<u16>,
    reservations: BTreeMap<EntityId, Vec<ListenerState>>,
    sessions: BTreeMap<[u8; 16], ListenerReplica>,
}

impl QuorumRouteTable {
    /// Whether a reservation, or a listener that another entity shares over the mesh, overlaps `endpoint`. The entity that reserves an address is the one expected to listen on it, so its own listeners do not count.
    fn is_taken(&self, entity_id: EntityId, endpoint: &EndpointTuple) -> bool {
        let reserved = self
            .reservations
            .values()
            .flatten()
            .any(|state| state.endpoint.overlaps(endpoint));
        reserved
            || self
                .sessions
                .values()
                .flat_map(ListenerReplica::records)
                .any(|listener| {
                    listener.is_live()
                        && listener.loopback_scope == LoopbackScope::MeshShared
                        && listener.entity_id != entity_id
                        && listener.endpoint.overlaps(endpoint)
                })
    }

    /// The endpoint `at_port` gives for the first port at which it is not taken, starting after the last port given.
    fn allocate_port(
        &mut self,
        entity_id: EntityId,
        at_port: impl Fn(u16) -> EndpointTuple,
    ) -> Option<EndpointTuple> {
        let (first, last) = (*EPHEMERAL_PORTS.start(), *EPHEMERAL_PORTS.end());
        let next = match self.last_ephemeral_port {
            Some(port) if port < last => port + 1,
            _ => first,
        };
        let port = (next..=last)
            .chain(first..next)
            .find(|port| !self.is_taken(entity_id, &at_port(*port)))?;
        self.last_ephemeral_port = Some(port);
        Some(at_port(port))
    }

    pub fn publish_bind(
        &mut self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple> {
        let free = match &tuple {
            EndpointTuple::Ip {
                ip,
                port: 0,
                protocol,
                v6only,
            } if port_zero => self.allocate_port(entity_id, |port| EndpointTuple::Ip {
                ip: *ip,
                port,
                protocol: protocol.clone(),
                v6only: *v6only,
            }),
            _ if self.is_taken(entity_id, &tuple) => None,
            _ => Some(tuple.clone()),
        };
        let resolved = free.ok_or_else(|| {
            FabricError::AddrInUse(format!(
                "quorum route-table conflict (-EADDRINUSE): {tuple:?}"
            ))
        })?;
        self.reservations
            .entry(entity_id)
            .or_default()
            .push(ListenerState {
                entity_id,
                endpoint: resolved.clone(),
                listen_refcount: 1,
                is_registered_listener: true,
                loopback_scope: LoopbackScope::MeshShared,
            });
        Ok(resolved)
    }

    pub fn set_listen_refcount(&mut self, state: ListenerState) {
        let list = self.reservations.entry(state.entity_id).or_default();
        if state.listen_refcount == 0 {
            list.retain(|l| l.endpoint != state.endpoint);
        } else if let Some(existing) = list.iter_mut().find(|l| l.endpoint == state.endpoint) {
            *existing = state;
        } else {
            list.push(state);
        }
    }

    pub fn query_endpoint(&self, entity_id: EntityId) -> Vec<ListenerState> {
        let reserved = self
            .reservations
            .get(&entity_id)
            .into_iter()
            .flatten()
            .cloned();
        let listening = self
            .sessions
            .values()
            .flat_map(|session| session.routes().routed)
            .filter(|listener| listener.entity_id == entity_id)
            .map(|listener| ListenerState {
                entity_id,
                endpoint: listener.endpoint.clone(),
                listen_refcount: listener.listen_refcount,
                is_registered_listener: true,
                loopback_scope: listener.loopback_scope,
            });
        reserved.chain(listening).collect()
    }

    pub fn invalidate_rejected(&mut self, entity_id: EntityId, endpoint: EndpointTuple) {
        if let Some(list) = self.reservations.get_mut(&entity_id) {
            list.retain(|l| l.endpoint != endpoint);
        }
    }

    /// See [`fabric_traits::RouteTableSync::replicate_listeners`].
    pub fn replicate_listeners(&mut self, update: ListenerUpdate) -> FabricResult<ListenerUpdate> {
        let ListenerUpdate {
            version: ListenerContractVersion::V1,
            session_id,
            listeners,
        } = update;
        for listener in &listeners {
            let taken = self.sessions.values().flat_map(ListenerReplica::records).any(|held| {
                held.member_id != listener.member_id && held.is_live() && held.endpoint.overlaps(&listener.endpoint)
            });
            if taken {
                return Err(FabricError::AddrInUse(format!("{:?}", listener.endpoint)));
            }
        }
        if !listeners.is_empty() {
            self.sessions
                .entry(session_id)
                .or_default()
                .join(listeners)?;
        }
        Ok(ListenerUpdate {
            version: ListenerContractVersion::V1,
            session_id,
            listeners: self
                .sessions
                .get(&session_id)
                .into_iter()
                .flat_map(ListenerReplica::records)
                .cloned()
                .collect(),
        })
    }
}
