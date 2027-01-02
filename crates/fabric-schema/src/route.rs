//! Layer 5 listeners of a session as each member describes its own, and the rule by which every replica gives a contested address to the same one.
//!
//! A `bind()` is decided on the host where it happens, against the listeners already replicated there, and never waits for a quorum. Two hosts can therefore both bind one address before their replicas meet. [`ListenerReplica::routes`] settles that afterwards: the listener with the lowest `member_id` keeps the route and the other is reported as a [`ListenerConflict`].

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::net::IpAddr;

use minicbor::decode::Error as DecodeError;
use minicbor::{Decode, Decoder, Encode};
use serde::{Deserialize, Serialize};

use crate::identity::{EntityId, HostId, MemberId};
use crate::SchemaError;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(index_only)]
pub enum LoopbackScope {
    #[n(0)]
    Isolated,
    #[n(1)]
    MeshShared,
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
pub enum EndpointTuple {
    #[n(0)]
    Ip {
        #[n(0)]
        ip: IpAddr,
        #[n(1)]
        port: u16,
        #[n(2)]
        protocol: String,
        #[n(3)]
        v6only: bool,
    },
    #[n(1)]
    Unix {
        #[n(0)]
        sun_path: String,
        #[n(1)]
        abstract_ns: bool,
    },
}

impl EndpointTuple {
    /// Whether one connection could match both: the same `AF_UNIX` name, or the same protocol and port on addresses that are equal, of which one is the wildcard of their common family, or of which one is a dual-stack `::` and the other IPv4. An IPv4-mapped IPv6 address counts as IPv4, because it takes the IPv4 port.
    pub fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Unix { sun_path: path_a, abstract_ns: abstract_a },
                Self::Unix { sun_path: path_b, abstract_ns: abstract_b },
            ) => path_a == path_b && abstract_a == abstract_b,
            (
                Self::Ip { ip: ip_a, port: port_a, protocol: protocol_a, v6only: v6only_a },
                Self::Ip { ip: ip_b, port: port_b, protocol: protocol_b, v6only: v6only_b },
            ) => {
                if port_a != port_b || protocol_a != protocol_b {
                    return false;
                }
                match (ip_a.to_canonical(), ip_b.to_canonical()) {
                    (IpAddr::V6(v6), IpAddr::V4(_)) => v6.is_unspecified() && !v6only_a,
                    (IpAddr::V4(_), IpAddr::V6(v6)) => v6.is_unspecified() && !v6only_b,
                    (a, b) => a == b || a.is_unspecified() || b.is_unspecified(),
                }
            }
            _ => false,
        }
    }
}

/// Version of the listener contract. Decoding fails on a version this build does not know. Whoever adds a field to [`ListenerUpdate`] or to anything inside it adds a version, and an update with an unknown field is refused even if they did not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum ListenerContractVersion {
    #[n(1)]
    V1,
}

/// One listener as the member that holds it last described it. Only that member raises `seq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
#[serde(deny_unknown_fields)]
pub struct ListenerRecord {
    #[n(1)]
    pub entity_id: EntityId,
    /// The address as bound. Its port is the one the kernel assigned, never 0.
    #[n(2)]
    pub endpoint: EndpointTuple,
    /// Member that holds the socket, and by which a contested address is decided.
    #[n(3)]
    pub member_id: MemberId,
    /// Host the member runs on.
    #[n(4)]
    pub host_id: HostId,
    /// Orders the descriptions of one listener. A member that starts again takes a number above the one a replica still holds for it.
    #[n(5)]
    pub seq: u64,
    /// The socket was bound with `SO_REUSEPORT`.
    #[n(6)]
    pub so_reuseport: bool,
    #[n(7)]
    pub loopback_scope: LoopbackScope,
    /// Sockets that listen on the endpoint. 0 withdraws the listener.
    #[n(8)]
    pub listen_refcount: u32,
}

impl ListenerRecord {
    pub const fn is_live(&self) -> bool {
        self.listen_refcount > 0
    }

    /// The record with the listener withdrawn at the same `seq`, for a peer whose first packet to it was rejected. The holder overrules this by describing the listener again with a higher `seq`.
    #[must_use]
    pub fn withdrawn(self) -> Self {
        Self { listen_refcount: 0, ..self }
    }

    /// Whether the two cannot both have the route: they overlap, neither is private to its entity, and they do not both set `SO_REUSEPORT`, which means nothing on an `AF_UNIX` socket.
    pub fn contests(&self, other: &Self) -> bool {
        let shared = self.so_reuseport
            && other.so_reuseport
            && matches!(self.endpoint, EndpointTuple::Ip { .. });
        self.loopback_scope == LoopbackScope::MeshShared
            && other.loopback_scope == LoopbackScope::MeshShared
            && !shared
            && self.endpoint.overlaps(&other.endpoint)
    }

    /// Order in which descriptions of one listener supersede each other. It is total, so that replicas agree even on two that carry the same `seq`; a withdrawal then wins.
    fn supersedes(&self, other: &Self) -> bool {
        let rank = |record: &Self| {
            (
                record.seq,
                !record.is_live(),
                record.host_id,
                record.so_reuseport,
                record.loopback_scope,
                record.listen_refcount,
            )
        };
        rank(self).cmp(&rank(other)) == Ordering::Greater
    }
}

/// Listeners of one session, sent to a replica and returned by it.
///
/// Its CBOR form is the one that [`Encode`] writes, and decoding fails on any other. A field that this build does not know therefore never gets lost, wherever in the update it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode)]
#[cbor(map)]
#[serde(deny_unknown_fields)]
pub struct ListenerUpdate {
    #[n(1)]
    pub version: ListenerContractVersion,
    /// Session whose loopback the listeners share. Listeners of different sessions never meet.
    #[cbor(n(2), with = "minicbor::bytes")]
    pub session_id: [u8; 16],
    /// Any part of the sender's replica, withdrawn listeners included.
    #[n(3)]
    pub listeners: Vec<ListenerRecord>,
}

/// What the derived decoder reads of a [`ListenerUpdate`]. It skips the fields it does not know.
#[derive(Decode)]
#[cbor(map)]
struct KnownFields {
    #[n(1)]
    version: ListenerContractVersion,
    #[cbor(n(2), with = "minicbor::bytes")]
    session_id: [u8; 16],
    #[n(3)]
    listeners: Vec<ListenerRecord>,
}

impl<'b, C> Decode<'b, C> for ListenerUpdate {
    fn decode(d: &mut Decoder<'b>, ctx: &mut C) -> Result<Self, DecodeError> {
        let start = d.position();
        let KnownFields { version, session_id, listeners } = d.decode_with(ctx)?;
        let update = Self { version, session_id, listeners };
        let known = minicbor::to_vec(&update).map_err(DecodeError::custom)?;
        if d.input().get(start..d.position()) != Some(known.as_slice()) {
            return Err(DecodeError::message("a listener update has a field that its version does not").at(start));
        }
        Ok(update)
    }
}

/// A listener that lost its address to one it overlaps. It stays bound, and no connection is routed to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenerConflict<'a> {
    pub winner: &'a ListenerRecord,
    pub loser: &'a ListenerRecord,
}

/// Every live listener of a replica, by whether it has the route to its address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenerRoutes<'a> {
    /// In ascending order of `member_id`.
    pub routed: Vec<&'a ListenerRecord>,
    /// In ascending order of the `member_id` of the loser.
    pub conflicts: Vec<ListenerConflict<'a>>,
}

/// Replica of the listeners of one session. Replicas that have joined the same updates, in any order and any number of times, are equal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenerReplica {
    /// Members that bind one address keep a record each.
    records: BTreeMap<(MemberId, EntityId, EndpointTuple), ListenerRecord>,
}

impl ListenerReplica {
    /// Takes every record that supersedes the one held for the same listener. An overlap is no reason to refuse one.
    ///
    /// # Errors
    ///
    /// [`SchemaError::UnresolvedListenerPort`] for a record with port 0, and then no record is taken.
    pub fn join(&mut self, records: Vec<ListenerRecord>) -> Result<(), SchemaError> {
        if records.iter().any(|record| matches!(record.endpoint, EndpointTuple::Ip { port: 0, .. })) {
            return Err(SchemaError::UnresolvedListenerPort);
        }
        for record in records {
            let key = (record.member_id, record.entity_id, record.endpoint.clone());
            if self.records.get(&key).is_none_or(|held| record.supersedes(held)) {
                self.records.insert(key, record);
            }
        }
        Ok(())
    }

    /// Every record held, withdrawn listeners included, which another replica needs so as not to bring them back.
    pub fn records(&self) -> impl Iterator<Item = &ListenerRecord> {
        self.records.values()
    }

    /// Gives each contested address to its listener with the lowest `member_id`.
    ///
    /// A listener loses only to one that itself has the route: when `127.0.0.1` beats `0.0.0.0`, a third listener on `127.0.0.2` is routed, although `0.0.0.0` has a lower `member_id` than it.
    pub fn routes(&self) -> ListenerRoutes<'_> {
        let mut routes = ListenerRoutes::default();
        // The key starts with the member, so this visits the listeners by ascending `member_id`, in the same order in every replica.
        for record in self.records.values().filter(|record| record.is_live()) {
            match routes.routed.iter().find(|routed| routed.contests(record)) {
                Some(winner) => routes.conflicts.push(ListenerConflict { winner, loser: record }),
                None => routes.routed.push(record),
            }
        }
        routes
    }
}
