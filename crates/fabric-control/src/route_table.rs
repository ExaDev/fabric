//! Tier A quorum-replicated route table enforcing dual-stack `::` `v6only`,
//! ephemeral `port = 0` allocation, `listen_refcount` tracking, and `AF_UNIX` endpoints.

use std::collections::BTreeMap;
use std::net::IpAddr;

use fabric_schema::identity::EntityId;
use fabric_traits::{EndpointTuple, FabricError, FabricResult, ListenerState};

/// Quorum-backed route table backing [`fabric_traits::RouteTableSync`].
#[derive(Debug, Default)]
pub struct QuorumRouteTable {
    next_port: u16,
    listeners: BTreeMap<EntityId, Vec<ListenerState>>,
}

impl QuorumRouteTable {
    fn endpoint_conflicts(a: &EndpointTuple, b: &EndpointTuple) -> bool {
        match (a, b) {
            (
                EndpointTuple::Unix {
                    sun_path: p1,
                    abstract_ns: a1,
                },
                EndpointTuple::Unix {
                    sun_path: p2,
                    abstract_ns: a2,
                },
            ) => p1 == p2 && a1 == a2,
            (
                EndpointTuple::Ip {
                    ip: ip1,
                    port: p1,
                    protocol: proto1,
                    v6only: v6_1,
                },
                EndpointTuple::Ip {
                    ip: ip2,
                    port: p2,
                    protocol: proto2,
                    v6only: v6_2,
                },
            ) => {
                if p1 != p2 || proto1 != proto2 {
                    return false;
                }
                if ip1 == ip2 {
                    return true;
                }
                match (*ip1, *ip2) {
                    (IpAddr::V6(v6), IpAddr::V4(_)) => v6.is_unspecified() && !v6_1,
                    (IpAddr::V4(_), IpAddr::V6(v6)) => v6.is_unspecified() && !v6_2,
                    (IpAddr::V6(a), IpAddr::V6(b)) => a.is_unspecified() || b.is_unspecified(),
                    (IpAddr::V4(a), IpAddr::V4(b)) => a.is_unspecified() || b.is_unspecified(),
                }
            }
            _ => false,
        }
    }

    pub fn publish_bind(
        &mut self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple> {
        let resolved = match tuple {
            EndpointTuple::Ip {
                ip,
                port,
                protocol,
                v6only,
            } => {
                let actual_port = if port_zero && port == 0 {
                    if self.next_port < 32768 {
                        self.next_port = 32768;
                    }
                    let assigned = self.next_port;
                    self.next_port = if self.next_port >= 60999 {
                        32768
                    } else {
                        self.next_port + 1
                    };
                    assigned
                } else {
                    port
                };
                EndpointTuple::Ip {
                    ip,
                    port: actual_port,
                    protocol,
                    v6only,
                }
            }
            unix @ EndpointTuple::Unix { .. } => unix,
        };

        for existing in self.listeners.values().flatten() {
            if Self::endpoint_conflicts(&existing.endpoint, &resolved) {
                return Err(FabricError::AddrInUse(format!(
                    "quorum route-table conflict (-EADDRINUSE): {resolved:?}"
                )));
            }
        }

        self.listeners
            .entry(entity_id)
            .or_default()
            .push(ListenerState {
                entity_id,
                endpoint: resolved.clone(),
                listen_refcount: 1,
                is_registered_listener: true,
                loopback_scope: fabric_traits::LoopbackScope::MeshShared,
            });
        Ok(resolved)
    }

    pub fn set_listen_refcount(&mut self, state: ListenerState) {
        let list = self.listeners.entry(state.entity_id).or_default();
        if state.listen_refcount == 0 {
            list.retain(|l| l.endpoint != state.endpoint);
        } else if let Some(existing) = list.iter_mut().find(|l| l.endpoint == state.endpoint) {
            *existing = state;
        } else {
            list.push(state);
        }
    }

    pub fn query_endpoint(&self, entity_id: EntityId) -> Vec<ListenerState> {
        self.listeners.get(&entity_id).cloned().unwrap_or_default()
    }

    pub fn invalidate_rejected(&mut self, entity_id: EntityId, endpoint: EndpointTuple) {
        if let Some(list) = self.listeners.get_mut(&entity_id) {
            list.retain(|l| l.endpoint != endpoint);
        }
    }
}
