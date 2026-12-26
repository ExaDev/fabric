//! Routes of the proxy of this fabric, from microVMs to other servers and from the public to microVMs, and where the secrets for them are kept.
//!
//! A secret is sealed with the key of a vault of its own ([`fabric_control::vault`]). Every holder has one share of the key, and a host that uses the route asks enough of them, so its disk has neither the secret nor the key. The frames between hosts are signed but not encrypted, so what carries a share is encrypted to a key that its receiver made for that one message.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use fabric_control::vault::{create_vault, SealedSecret, VaultId, VaultShare, VaultSharing};
#[cfg(unix)]
use fabric_control::vault::VaultKey;
use fabric_proxy::egress::EgressRoute;
use fabric_proxy::ingress::IngressRoute;
use fabric_proxy::is_route_name;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
use rustls::crypto::ActiveKeyExchange;
use tokio::sync::Mutex as AsyncMutex;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::daemon::{hex_encode, write_state_file, FabricDaemon, PeerEntry, PeerFrameOp};

/// Which way the connections of a route go. Routes of one direction have names of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Encode, Decode)]
#[cbor(index_only)]
pub enum Direction {
    /// From microVMs to other servers.
    #[n(0)]
    Egress,
    /// From the public to a microVM.
    #[n(1)]
    Ingress,
}

/// What names a route in the fabric.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Encode, Decode)]
#[cbor(map)]
pub struct RouteKey {
    #[n(0)]
    pub direction: Direction,
    #[n(1)]
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum Route {
    #[n(0)]
    Egress(#[n(0)] EgressRoute),
    #[n(1)]
    Ingress(#[n(0)] IngressRoute),
}

impl Route {
    pub fn key(&self) -> RouteKey {
        let (direction, name) = match self {
            Self::Egress(route) => (Direction::Egress, &route.name),
            Self::Ingress(route) => (Direction::Ingress, &route.name),
        };
        RouteKey { direction, name: name.clone() }
    }

    /// The hosts that serve the route, and so may open its secret.
    fn servers(&self) -> BTreeSet<HostId> {
        match self {
            Self::Egress(route) => route.gateways.clone(),
            Self::Ingress(route) => route.listeners.keys().copied().collect(),
        }
    }

    fn validate(&self) -> FabricResult<()> {
        match self {
            Self::Egress(route) => route.validate(),
            Self::Ingress(route) => route.validate(),
        }
    }

    /// Refuse a secret that the route could not be served with.
    fn check_secret(&self, secret: Option<&[u8]>) -> FabricResult<()> {
        match (self, secret) {
            (Self::Egress(route), Some(credential)) => route.injection.field(credential).map(drop),
            (Self::Ingress(IngressRoute { tls: Some(tls), .. }), Some(key)) => tls.server_config(key).map(drop),
            (Self::Ingress(IngressRoute { tls: None, .. }), None) => Ok(()),
            (Self::Ingress(IngressRoute { tls: None, .. }), Some(_)) => {
                Err(FabricError::InvalidState("a route without TLS has no key".into()))
            }
            (_, None) => Err(FabricError::InvalidState("the route needs a secret".into())),
        }
    }

    /// Whether `self` and `other` cannot both be served by `host`.
    fn conflicts_with(&self, other: &Self, host: HostId) -> bool {
        match (self, other) {
            (Self::Ingress(route), Self::Ingress(other)) => route.conflicts_with(other, host),
            _ => false,
        }
    }
}

/// A credential or private key on its way into the vault. Its `Debug` form does not have it.
#[derive(Clone, PartialEq, Eq, Encode, Decode, Zeroize, ZeroizeOnDrop)]
#[cbor(transparent)]
pub struct Secret(#[cbor(with = "minicbor::bytes")] pub Vec<u8>);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}

/// What a route needs a secret for, and who keeps it: the credential of an egress route, or the private key of an ingress route in DER.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RouteSecret {
    #[n(0)]
    pub value: Secret,
    /// How many of `holders` have to be reachable to open it.
    #[n(1)]
    pub threshold: u16,
    #[n(2)]
    pub holders: BTreeSet<HostId>,
}

/// A route with its sealed secret, the same on every host that has it.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RouteRecord {
    #[n(0)]
    route: Route,
    #[n(1)]
    secret: Option<StoredSecret>,
}

/// The sealed secret of a route.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct StoredSecret {
    #[n(0)]
    sealed: SealedSecret,
    /// The vault whose key it is sealed with.
    #[n(1)]
    sharing: VaultSharing,
    #[n(2)]
    holders: BTreeSet<HostId>,
}

impl RouteRecord {
    fn digest(&self) -> FabricResult<Digest32> {
        Ok(Digest32(*blake3::hash(&encode(self)?).as_bytes()))
    }

    /// The hosts that have this record.
    fn hosts(&self) -> BTreeSet<HostId> {
        let mut hosts = self.route.servers();
        hosts.extend(self.secret.iter().flat_map(|secret| &secret.holders));
        hosts
    }
}

/// What one host has of a route.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct StoredRoute {
    #[n(0)]
    record: RouteRecord,
    /// `None` on a host that is not a holder.
    #[n(1)]
    share: Option<VaultShare>,
}

/// What `VaultStore` carries, encrypted.
#[derive(Debug, Encode, Decode)]
enum VaultChange {
    #[n(0)]
    Store(#[n(0)] Box<StoredRoute>),
    #[n(1)]
    Remove(#[n(0)] RouteKey),
}

/// Asks a holder for its share of the secret of a route.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct ShareRequest {
    #[n(0)]
    key: RouteKey,
    /// The record that the share has to belong to, since a holder may have another version.
    #[n(1)]
    record: Digest32,
    /// Key that the answer is encrypted to.
    #[cbor(n(2), with = "minicbor::bytes")]
    public_key: Vec<u8>,
}

/// Bytes encrypted to a public key of X25519MLKEM768.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
pub(crate) struct EncryptedMessage {
    #[cbor(n(0), with = "minicbor::bytes")]
    key_share: Vec<u8>,
    #[cbor(n(1), with = "minicbor::bytes")]
    ciphertext: Vec<u8>,
}

/// The two hosts of a message, which it is bound to.
#[derive(Clone, Copy)]
pub(crate) struct Between {
    pub(crate) from: HostId,
    pub(crate) to: HostId,
}

impl EncryptedMessage {
    pub(crate) fn new(public_key: &[u8], between: Between, message: &[u8]) -> FabricResult<Self> {
        let exchange = X25519MLKEM768.start_and_complete(public_key).map_err(key_exchange)?;
        let key = message_key(exchange.secret.secret_bytes(), public_key, &exchange.pub_key, between);
        let ciphertext = cipher(&key)
            .encrypt(&Nonce::default(), Payload::from(message))
            .map_err(|_| FabricError::InvalidState("a message is too large to encrypt".into()))?;
        Ok(Self { key_share: exchange.pub_key, ciphertext })
    }

    pub(crate) fn open(
        &self,
        exchange: Box<dyn ActiveKeyExchange>,
        between: Between,
    ) -> FabricResult<Zeroizing<Vec<u8>>> {
        let public_key = exchange.pub_key().to_vec();
        let secret = exchange.complete(&self.key_share).map_err(key_exchange)?;
        let key = message_key(secret.secret_bytes(), &public_key, &self.key_share, between);
        cipher(&key)
            .decrypt(&Nonce::default(), Payload::from(&*self.ciphertext))
            .map(Zeroizing::new)
            .map_err(|_| FabricError::Denied("a message was not encrypted for this host".into()))
    }
}

pub(crate) fn key_exchange(e: rustls::Error) -> FabricError {
    FabricError::Denied(format!("key exchange: {e}"))
}

/// Key for one message, whose nonce can therefore be constant.
fn message_key(secret: &[u8], public_key: &[u8], key_share: &[u8], between: Between) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key("fabric-node route vault message v1");
    // Each part has a length fixed by the key exchange or its type.
    for part in [secret, public_key, key_share, &between.from.0, &between.to.0] {
        hasher.update(part);
    }
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn cipher(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key))
}

fn encode(value: &impl Encode<()>) -> FabricResult<Vec<u8>> {
    minicbor::to_vec(value).map_err(|e| FabricError::InvalidState(format!("encode a route: {e}")))
}

fn decode<T: for<'b> Decode<'b, ()>>(bytes: &[u8]) -> FabricResult<T> {
    minicbor::decode(bytes).map_err(|e| FabricError::InvalidState(format!("decode a route: {e}")))
}

/// What this host has of the routes, in one file for each.
pub(crate) struct RouteStore {
    dir: PathBuf,
    /// The key that each peer was last given to encrypt a change with.
    offered: Mutex<BTreeMap<HostId, Box<dyn ActiveKeyExchange>>>,
    /// Held while this host makes a change, since a peer has one offered key for it.
    pub(crate) changing: AsyncMutex<()>,
}

impl fmt::Debug for RouteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteStore").field("dir", &self.dir).finish_non_exhaustive()
    }
}

impl RouteStore {
    pub(crate) fn new(state_dir: &Path) -> Self {
        Self {
            dir: state_dir.join("routes"),
            offered: Mutex::default(),
            changing: AsyncMutex::default(),
        }
    }

    fn dir_of(&self, direction: Direction) -> PathBuf {
        self.dir.join(match direction {
            Direction::Egress => "egress",
            Direction::Ingress => "ingress",
        })
    }

    fn load(&self, key: &RouteKey) -> FabricResult<Option<StoredRoute>> {
        if !is_route_name(&key.name) {
            return Ok(None);
        }
        match fs::read(self.dir_of(key.direction).join(&key.name)) {
            Ok(bytes) => decode(&Zeroizing::new(bytes)).map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(FabricError::Transport(format!("read route '{}': {e}", key.name))),
        }
    }

    /// Make `change` to what `host`, which is this one, has.
    fn apply(&self, change: &VaultChange, host: HostId) -> FabricResult<()> {
        match change {
            VaultChange::Store(stored) => {
                let route = &stored.record.route;
                route.validate()?;
                let key = route.key();
                let others = self.routes()?;
                if let Some(other) = others.iter().find(|other| other.key() != key && route.conflicts_with(other, host)) {
                    return Err(FabricError::InvalidState(format!(
                        "route '{}' would take connections of route '{}'",
                        key.name,
                        other.key().name
                    )));
                }
                write_state_file(&self.dir_of(key.direction), &key.name, &Zeroizing::new(encode(stored)?))
            }
            VaultChange::Remove(RouteKey { direction, name }) if is_route_name(name) => {
                match fs::remove_file(self.dir_of(*direction).join(name)) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        Err(FabricError::Transport(format!("remove route '{name}': {e}")))
                    }
                    _ => Ok(()),
                }
            }
            VaultChange::Remove(RouteKey { name, .. }) => {
                Err(FabricError::InvalidState(format!("'{name}' is not a route name")))
            }
        }
    }

    /// The route `key`, if this host has it.
    #[cfg(unix)]
    pub(crate) fn route(&self, key: &RouteKey) -> FabricResult<Option<Route>> {
        Ok(self.load(key)?.map(|stored| stored.record.route))
    }

    /// The routes that this host has.
    pub(crate) fn routes(&self) -> FabricResult<Vec<Route>> {
        let mut routes = Vec::new();
        for direction in [Direction::Egress, Direction::Ingress] {
            let entries = match fs::read_dir(self.dir_of(direction)) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(FabricError::Transport(format!("list routes: {e}"))),
            };
            for entry in entries {
                let name = entry
                    .map_err(|e| FabricError::Transport(format!("list routes: {e}")))?
                    .file_name();
                // A temporary file has a dot in its name, which a route has not.
                let Some(name) = name.to_str().map(ToOwned::to_owned) else { continue };
                if let Some(stored) = self.load(&RouteKey { direction, name })? {
                    routes.push(stored.record.route);
                }
            }
        }
        routes.sort_by_key(Route::key);
        Ok(routes)
    }
}

impl FabricDaemon {
    /// Give every server of `route` the route, and every holder of `secret` a share of its key. The route replaces an earlier one of the same key on all of them.
    ///
    /// Returns the names of peers that were not reached and may still have the earlier one. If the call fails, some hosts may have the new route and others the earlier one, and it has to be repeated.
    pub(crate) async fn put_route(&self, route: Route, secret: Option<RouteSecret>) -> FabricResult<Vec<String>> {
        route.validate()?;
        // Refused here and not at the first connection.
        route.check_secret(secret.as_ref().map(|secret| secret.value.0.as_slice()))?;
        let mut shares = BTreeMap::new();
        let mut record = RouteRecord { route, secret: None };
        if let Some(RouteSecret { value, threshold, holders }) = secret {
            let (key, sharing, dealt) = create_vault(VaultId::random()?, threshold, &holders)?;
            let sealed = key.seal(&value.0, &encode(&record.route)?)?;
            shares.extend(dealt.into_iter().map(|share| (share.holder(), share)));
            record.secret = Some(StoredSecret { sealed, sharing, holders });
        }

        let hosts = record.hosts();
        let peers = self.peers.lock().await.clone();
        let unknown = hosts.iter().find(|&host| *host != self.identity.host_id && !peers.contains_key(host));
        if let Some(host) = unknown {
            return Err(FabricError::NotFound(format!("host {} is not joined", hex_encode(&host.0))));
        }
        let change_for = |host: &HostId| {
            if hosts.contains(host) {
                VaultChange::Store(Box::new(StoredRoute { record: record.clone(), share: shares.remove(host) }))
            } else {
                VaultChange::Remove(record.route.key())
            }
        };
        self.change_route(&peers, &hosts, change_for).await
    }

    /// Remove the route `key` with its secret from every host. Returns the names of peers that were not reached and may still have it.
    pub(crate) async fn remove_route(&self, key: &RouteKey) -> FabricResult<Vec<String>> {
        let peers = self.peers.lock().await.clone();
        let change_for = |_: &HostId| VaultChange::Remove(key.clone());
        self.change_route(&peers, &BTreeSet::new(), change_for).await
    }

    /// Make the change that `change_for` gives for each host, which it is asked for once, on this one and all of `peers`. Fails if one of `needed` cannot, and otherwise returns the names of the others that could not.
    async fn change_route(
        &self,
        peers: &BTreeMap<HostId, PeerEntry>,
        needed: &BTreeSet<HostId>,
        mut change_for: impl FnMut(&HostId) -> VaultChange,
    ) -> FabricResult<Vec<String>> {
        let _changing = self.routes.changing.lock().await;
        self.apply_route_change(&change_for(&self.identity.host_id)).await?;
        let mut unreached = Vec::new();
        for (host, peer) in peers {
            if !needed.contains(host) && peer.check_understands(PeerFrameOp::VaultStore).is_err() {
                // It has never had a route.
                continue;
            }
            match self.change_route_of(peer, &change_for(host)).await {
                Ok(()) => {}
                Err(e) if needed.contains(host) => {
                    return Err(FabricError::Transport(format!(
                        "peer {} did not take the route: {e}",
                        peer.meta.node_name
                    )));
                }
                Err(_) => unreached.push(peer.meta.node_name.clone()),
            }
        }
        Ok(unreached)
    }

    async fn change_route_of(&self, peer: &PeerEntry, change: &VaultChange) -> FabricResult<()> {
        let key = self.ask_for_key(peer).await?;
        let between = Between { from: self.identity.host_id, to: peer.meta.host_id };
        let message = EncryptedMessage::new(&key, between, &Zeroizing::new(encode(change)?))?;
        self.call_peer_entry(peer, PeerFrameOp::VaultStore, encode(&message)?).await?;
        Ok(())
    }

    /// A public key of `peer` for the next message that this host encrypts for it. The caller holds `changing` until that is sent, since a peer has one offered key for each host.
    pub(crate) async fn ask_for_key(&self, peer: &PeerEntry) -> FabricResult<Vec<u8>> {
        Ok(self.call_peer_entry(peer, PeerFrameOp::VaultKey, Vec::new()).await?.payload)
    }

    /// Answer `VaultKey` of the peer `from` with a public key for its next encrypted message.
    pub(crate) fn offer_vault_key(&self, from: HostId) -> FabricResult<Vec<u8>> {
        let exchange = X25519MLKEM768.start().map_err(key_exchange)?;
        let public_key = exchange.pub_key().to_vec();
        self.routes
            .offered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(from, exchange);
        Ok(public_key)
    }

    /// Make the change that `VaultStore` of the peer `from` asks for. A frame that is sent again is refused, because its key was used.
    pub(crate) async fn take_vault_change(&self, from: HostId, payload: &[u8]) -> FabricResult<()> {
        let change = self.open_offered(from, &decode(payload)?)?;
        self.apply_route_change(&decode(&change)?).await
    }

    /// Decrypt what the peer `from` encrypted with the key that it was last offered, which this uses up.
    pub(crate) fn open_offered(&self, from: HostId, message: &EncryptedMessage) -> FabricResult<Zeroizing<Vec<u8>>> {
        let exchange = self
            .routes
            .offered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&from)
            .ok_or_else(|| FabricError::Denied("no key was offered for this message".into()))?;
        message.open(exchange, Between { from, to: self.identity.host_id })
    }

    async fn apply_route_change(&self, change: &VaultChange) -> FabricResult<()> {
        self.routes.apply(change, self.identity.host_id)?;
        #[cfg(unix)]
        {
            let failed = self.sync_ingress().await?;
            if let VaultChange::Store(stored) = change {
                if let Route::Ingress(route) = &stored.record.route {
                    let address = route.listeners.get(&self.identity.host_id);
                    if let Some((address, why)) = address.and_then(|address| failed.get_key_value(address)) {
                        return Err(FabricError::Transport(format!("listen on {address}: {why}")));
                    }
                }
            }
        }
        Ok(())
    }

    /// Answer `VaultShare` of the peer `from`, which has to serve the route in the version that this host has.
    pub(crate) fn give_share(&self, from: HostId, payload: &[u8]) -> FabricResult<Vec<u8>> {
        let request: ShareRequest = decode(payload)?;
        let share = match self.routes.load(&request.key)? {
            Some(StoredRoute { record, share: Some(share) })
                if record.route.servers().contains(&from) && record.digest()? == request.record =>
            {
                share
            }
            _ => {
                return Err(FabricError::Denied(format!(
                    "no share of route '{}' for this host",
                    request.key.name
                )))
            }
        };
        let between = Between { from: self.identity.host_id, to: from };
        encode(&EncryptedMessage::new(&request.public_key, between, &share.to_cbor()?)?)
    }
}

#[cfg(unix)]
impl FabricDaemon {
    /// Open the secret of `route` with the shares of enough holders.
    pub(crate) async fn open_route_secret(&self, route: &Route) -> FabricResult<Zeroizing<Vec<u8>>> {
        let key = route.key();
        let stored = self
            .routes
            .load(&key)?
            .filter(|stored| stored.record.route == *route)
            .ok_or_else(|| FabricError::NotFound(format!("route '{}' was replaced", key.name)))?;
        let record = stored.record;
        let digest = record.digest()?;
        let secret = record
            .secret
            .ok_or_else(|| FabricError::NotFound(format!("route '{}' has no secret", key.name)))?;
        let threshold = secret.sharing.threshold();
        let mut shares: Vec<VaultShare> = stored.share.into_iter().collect();
        let mut failures = Vec::new();
        for holder in &secret.holders {
            if shares.len() >= threshold {
                break;
            }
            if *holder == self.identity.host_id {
                continue;
            }
            match self.ask_for_share(*holder, &key, digest, &secret.sharing).await {
                Ok(share) => shares.push(share),
                Err(e) => failures.push(e.to_string()),
            }
        }
        let purpose = encode(route)?;
        VaultKey::recover(&secret.sharing, &shares)
            .and_then(|vault_key| vault_key.open(&secret.sealed, &purpose))
            .map_err(|e| FabricError::Denied(format!("secret of route '{}': {e}; {failures:?}", key.name)))
    }

    /// The share of `sharing` that `holder` has for the route `key` in the version `record`.
    async fn ask_for_share(
        &self,
        holder: HostId,
        key: &RouteKey,
        record: Digest32,
        sharing: &VaultSharing,
    ) -> FabricResult<VaultShare> {
        let peer = self
            .peers
            .lock()
            .await
            .get(&holder)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("holder {} is not joined", hex_encode(&holder.0))))?;
        let exchange = X25519MLKEM768.start().map_err(key_exchange)?;
        let request = ShareRequest {
            key: key.clone(),
            record,
            public_key: exchange.pub_key().to_vec(),
        };
        let answer = self.call_peer_entry(&peer, PeerFrameOp::VaultShare, encode(&request)?).await?;
        let between = Between { from: holder, to: self.identity.host_id };
        let share = VaultShare::from_cbor(&decode::<EncryptedMessage>(&answer.payload)?.open(exchange, between)?)?;
        sharing.check(&share)?;
        if share.holder() != holder {
            return Err(FabricError::Denied(format!("holder {} gave the share of another", hex_encode(&holder.0))));
        }
        Ok(share)
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests;
