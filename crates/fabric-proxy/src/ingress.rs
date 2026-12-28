//! Public ingress: connections from outside the fabric, passed on to the port of a microVM wherever it runs.
//!
//! A host that serves a route keeps nothing about its connections that another one needs, so any of them can take any connection and the loss of one ends only those that it held.
//!
//! The microVMs of a route are replicas of each other. A replica that is lost gets no new connection, and a route that knows its requests gives those that are idempotent to another one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::bytes::ByteVec;
use minicbor::{Decode, Encode};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, DnsName, PrivateKeyDer};
use rustls::server::Acceptor;
use rustls::ServerConfig;
use tokio::io::{copy_bidirectional, AsyncRead, AsyncWrite};
use tokio::sync::{watch, OnceCell};
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;
use zeroize::Zeroizing;

use crate::is_route_name;

mod replicas;
mod requests;

pub use replicas::{Ejections, EJECTED_FOR};
use replicas::Replicas;

/// How long a client may take for a TLS handshake. One that sends nothing would hold its connection forever.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// A port of a microVM that is reached from outside the fabric.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct IngressRoute {
    #[n(0)]
    pub name: String,
    /// The hosts that serve the route, each with the address it listens on. With two or more in different places, the route outlasts the loss of one.
    #[cbor(n(1), with = "listeners")]
    pub listeners: BTreeMap<HostId, SocketAddr>,
    /// `None` to pass the bytes of a connection on as they are, whatever they are.
    #[n(2)]
    pub tls: Option<IngressTls>,
    /// Names of the microVMs, each of which can answer any client. The connections of one follow it to another host. A connection goes to another microVM only before the first byte of the client was passed on, except as [`Self::http`] says.
    #[cbor(n(3), with = "names")]
    pub vms: BTreeSet<String>,
    /// TCP port in the microVMs.
    #[n(4)]
    pub port: u16,
    /// Whether the clients speak HTTP. Each request then goes to a replica of its own, and one that is lost before it answers a `GET`, `HEAD`, `OPTIONS` or a request with an `Idempotency-Key` is replaced by another. Any other request that it was given is answered with status 502.
    #[cbor(n(5), default)]
    pub http: bool,
}

/// How the TLS of a route is terminated. The microVM gets the bytes without it.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct IngressTls {
    /// The names that clients ask for in their first message. Routes with different names can share an address.
    #[n(0)]
    pub server_names: BTreeSet<String>,
    /// The certificate of the server in DER, followed by those between it and its authority.
    #[n(1)]
    pub certificates: Vec<ByteVec>,
    /// Protocols that the server in the microVM speaks, the preferred one first, such as `h2` and `http/1.1`. Empty for one that clients do not have to agree on.
    #[n(2)]
    pub protocols: Vec<String>,
}

/// One name as its text, and any other number of them as an array.
mod names {
    use super::BTreeSet;
    use minicbor::data::Type;
    use minicbor::decode::{Decoder, Error as DecodeError};
    use minicbor::encode::{Encoder, Error as EncodeError, Write};
    use minicbor::{Decode, Encode};

    pub(super) fn encode<C, W: Write>(
        names: &BTreeSet<String>,
        e: &mut Encoder<W>,
        ctx: &mut C,
    ) -> Result<(), EncodeError<W::Error>> {
        match names.first() {
            Some(name) if names.len() == 1 => name.encode(e, ctx),
            _ => names.encode(e, ctx),
        }
    }

    pub(super) fn decode<C>(d: &mut Decoder<'_>, ctx: &mut C) -> Result<BTreeSet<String>, DecodeError> {
        match d.datatype()? {
            Type::String => Ok(BTreeSet::from([String::decode(d, ctx)?])),
            _ => BTreeSet::decode(d, ctx),
        }
    }
}

/// A [`SocketAddr`] as the text of it.
mod listeners {
    use super::{BTreeMap, HostId, SocketAddr};
    use minicbor::decode::{Decoder, Error as DecodeError};
    use minicbor::encode::{Encoder, Error as EncodeError, Write};
    use minicbor::{Decode, Encode};

    pub(super) fn encode<C, W: Write>(
        map: &BTreeMap<HostId, SocketAddr>,
        e: &mut Encoder<W>,
        ctx: &mut C,
    ) -> Result<(), EncodeError<W::Error>> {
        let text: BTreeMap<HostId, String> = map.iter().map(|(host, address)| (*host, address.to_string())).collect();
        text.encode(e, ctx)
    }

    pub(super) fn decode<C>(d: &mut Decoder<'_>, ctx: &mut C) -> Result<BTreeMap<HostId, SocketAddr>, DecodeError> {
        let text = BTreeMap::<HostId, String>::decode(d, ctx)?;
        let parse = |(host, address): (HostId, String)| address.parse().map(|address| (host, address));
        text.into_iter().map(parse).collect::<Result<_, _>>().map_err(DecodeError::custom)
    }
}

impl IngressRoute {
    /// Refuse a route that no host could serve as it reads.
    pub fn validate(&self) -> FabricResult<()> {
        let invalid = |what: String| Err(FabricError::InvalidState(what));
        if !is_route_name(&self.name) {
            return invalid(format!("route name '{}' is not of a-z, 0-9 and '-'", self.name));
        }
        if self.listeners.is_empty() {
            return invalid(format!("route '{}' has no host to listen", self.name));
        }
        if self.vms.is_empty() || self.vms.contains("") {
            return invalid(format!("route '{}' needs a name for each of its microVMs", self.name));
        }
        if self.port == 0 || self.listeners.values().any(|address| address.port() == 0) {
            return invalid(format!("route '{}' has port 0", self.name));
        }
        let Some(tls) = &self.tls else { return Ok(()) };
        if tls.server_names.is_empty() {
            return invalid(format!("route '{}' has no server name", self.name));
        }
        let is_name = |name: &String| DnsName::try_from(name.as_str()).is_ok() && *name == name.to_ascii_lowercase();
        if let Some(name) = tls.server_names.iter().find(|name| !is_name(name)) {
            return invalid(format!("'{name}' is not a DNS name in lower case"));
        }
        Ok(())
    }

    /// Whether `host` could not tell the connections of `self` and `other` apart.
    pub fn conflicts_with(&self, other: &Self, host: HostId) -> bool {
        let same_address = matches!(
            (self.listeners.get(&host), other.listeners.get(&host)),
            (Some(address), Some(taken)) if address == taken
        );
        let same_name = match (&self.tls, &other.tls) {
            (Some(tls), Some(other)) => !tls.server_names.is_disjoint(&other.server_names),
            _ => true,
        };
        same_address && same_name
    }
}

/// The certificates of the PEM text `pem`, as [`IngressTls::certificates`] has them.
pub fn certificates_from_pem(pem: &[u8]) -> FabricResult<Vec<ByteVec>> {
    CertificateDer::pem_slice_iter(pem)
        .map(|der| der.map(|der| der.to_vec().into()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| FabricError::InvalidState(format!("certificates: {e}")))
}

/// The first private key of the PEM text `pem`, in DER.
pub fn private_key_from_pem(pem: &[u8]) -> FabricResult<Zeroizing<Vec<u8>>> {
    PrivateKeyDer::from_pem_slice(pem)
        .map(|key| Zeroizing::new(key.secret_der().to_vec()))
        .map_err(|e| FabricError::InvalidState(format!("private key: {e}")))
}

impl IngressTls {
    /// Serve these certificates with `key`, a private key in DER.
    ///
    /// # Errors
    ///
    /// [`FabricError::InvalidState`] when `key` is not one, or not that of the first certificate.
    pub fn server_config(&self, key: &[u8]) -> FabricResult<ServerConfig> {
        let key = PrivateKeyDer::try_from(key)
            .map_err(|e| FabricError::InvalidState(format!("private key: {e}")))?;
        let certificates = self.certificates.iter().map(|der| CertificateDer::from(der.to_vec())).collect();
        let mut config = crate::tls::server_config(certificates, key.clone_key())?;
        config.alpn_protocols = self.protocols.iter().map(|name| name.clone().into_bytes()).collect();
        Ok(config)
    }
}

/// The connection of a client after its TLS, or a stream to a replica.
pub trait ClientStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> ClientStream for T {}

/// Opens the stream to a replica that runs.
pub type Opening<'a> = Pin<Box<dyn Future<Output = Result<ReplicaStream, NotOpened>> + Send + 'a>>;

/// What an [`IngressListener`] needs of its host.
#[async_trait]
pub trait IngressBackend: Send + Sync {
    /// The private key of `route` in DER.
    async fn private_key(&self, route: &IngressRoute) -> FabricResult<Zeroizing<Vec<u8>>>;

    /// How many clients the microVM `vm` is to get compared with others, by how near it is. With 0 it gets those that no other takes.
    async fn weight(&self, vm: &str) -> u32;

    /// Have `vm` run, which is one of the microVMs of `route`, and return what opens a stream to its port without trying again. This takes as long as the start of a microVM that sleeps, and a client for which it fails does not try it again. What it returns is given up after a few seconds.
    async fn enter<'a>(&'a self, route: &'a IngressRoute, vm: &'a str) -> Result<Opening<'a>, NotOpened>;

    /// Wait while the host of `vm` is silent, until it is heard again or another host has started `vm`. Returns whether to try `vm` once more, which is no use if its host was not silent or if nobody started it in time.
    async fn await_respawn(&self, vm: &str) -> bool;
}

/// A stream to a program in a replica.
pub struct ReplicaStream {
    /// It fails with an error when the replica is lost, and ends only when the program ended it.
    pub stream: Box<dyn ClientStream>,
    /// Whether the connection below the stream is lost. The stream goes on if the replica is found again, such as on another host.
    pub interrupted: watch::Receiver<bool>,
}

/// Why a replica took no stream.
#[derive(Debug)]
pub enum NotOpened {
    /// It is to stop, and only finishes what it has.
    Drained,
    Failed(FabricError),
}

struct Served {
    route: Arc<IngressRoute>,
    /// Made for the first client, since the hosts with the shares of the key may start later than this one. Kept in memory from then on, for as long as the route stays as it is.
    tls: OnceCell<Arc<ServerConfig>>,
}

/// The routes that share one address of this host.
pub struct IngressListener {
    replicas: Replicas,
    served: Vec<Served>,
}

impl fmt::Debug for IngressListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<_> = self.served.iter().map(|served| &served.route.name).collect();
        f.debug_struct("IngressListener").field("routes", &names).finish_non_exhaustive()
    }
}

impl IngressListener {
    /// `routes` do not conflict on this host, whose listeners all share `ejections`.
    pub fn new(routes: Vec<IngressRoute>, backend: Arc<dyn IngressBackend>, ejections: Arc<Ejections>) -> Self {
        let served = routes.into_iter().map(|route| Served { route: Arc::new(route), tls: OnceCell::new() }).collect();
        Self { replicas: Replicas { backend, ejections }, served }
    }

    pub fn routes(&self) -> impl Iterator<Item = &IngressRoute> {
        self.served.iter().map(|served| &*served.route)
    }

    /// Serve one connection of the client at `from` until it ends.
    pub async fn serve_connection<S: ClientStream + 'static>(&self, client: S, from: SocketAddr) -> FabricResult<()> {
        if let Some(plain) = self.served.iter().find(|served| served.route.tls.is_none()) {
            return self.pass_on(&plain.route, Box::new(client), from).await;
        }
        let handshake = |e: io::Error| FabricError::Transport(format!("TLS handshake: {e}"));
        let (route, client) = timeout(HANDSHAKE_TIMEOUT, async {
            let started = LazyConfigAcceptor::new(Acceptor::default(), client).await.map_err(handshake)?;
            let name = started.client_hello().server_name().map(str::to_owned).unwrap_or_default();
            let (served, tls) = self
                .served
                .iter()
                .find_map(|served| {
                    let tls = served.route.tls.as_ref()?;
                    tls.server_names.contains(&name).then_some((served, tls))
                })
                .ok_or_else(|| FabricError::NotFound(format!("no route for server name '{name}'")))?;
            let config = served.tls.get_or_try_init(|| self.open(&served.route, tls)).await?;
            let client = started.into_stream(Arc::clone(config)).await.map_err(handshake)?;
            Ok::<_, FabricError>((&served.route, client))
        })
        .await
        .map_err(|_| FabricError::Transport("TLS handshake: the client took too long".into()))??;
        self.pass_on(route, Box::new(client), from).await
    }

    async fn pass_on(&self, route: &Arc<IngressRoute>, mut client: Box<dyn ClientStream>, from: SocketAddr) -> FabricResult<()> {
        if route.http {
            requests::serve(self.replicas.clone(), Arc::clone(route), client, from).await;
            return Ok(());
        }
        let (vm, mut replica) = self
            .replicas
            .open(route, from, &BTreeSet::new())
            .await
            .ok_or_else(|| FabricError::Transport(format!("no microVM of route '{}' takes a connection", route.name)))?;
        // A client whose replica is lost gets the end of its connection without that of its TLS, so it can tell an answer that broke off from a whole one.
        copy_bidirectional(&mut client, &mut replica.stream)
            .await
            .map_err(|e| FabricError::Transport(format!("connection to '{vm}': {e}")))?;
        Ok(())
    }

    async fn open(&self, route: &IngressRoute, tls: &IngressTls) -> FabricResult<Arc<ServerConfig>> {
        let key = self.replicas.backend.private_key(route).await?;
        tls.server_config(&key).map(Arc::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: HostId = HostId([1; 32]);

    fn route(names: &[&str]) -> IngressRoute {
        IngressRoute {
            name: "web".into(),
            listeners: BTreeMap::from([(HOST, "192.0.2.1:443".parse().unwrap())]),
            tls: Some(IngressTls {
                server_names: names.iter().map(|&name| name.to_owned()).collect(),
                certificates: Vec::new(),
                protocols: Vec::new(),
            }),
            vms: BTreeSet::from(["web".to_owned()]),
            port: 80,
            http: false,
        }
    }

    #[test]
    fn a_route_that_cannot_be_served_is_refused() {
        assert!(route(&["a.example"]).validate().is_ok());
        assert!(IngressRoute { tls: None, ..route(&[]) }.validate().is_ok());
        for names in [&[][..], &["A.example"], &["*.example"], &["a example"], &[""]] {
            assert!(route(names).validate().is_err(), "{names:?}");
        }
        let port_zero = BTreeMap::from([(HOST, "192.0.2.1:0".parse().unwrap())]);
        for refused in [
            IngressRoute { name: "../a".into(), ..route(&["a.example"]) },
            IngressRoute { listeners: BTreeMap::new(), ..route(&["a.example"]) },
            IngressRoute { listeners: port_zero, ..route(&["a.example"]) },
            IngressRoute { port: 0, ..route(&["a.example"]) },
            IngressRoute { vms: BTreeSet::new(), ..route(&["a.example"]) },
            IngressRoute { vms: BTreeSet::from([String::new()]), ..route(&["a.example"]) },
        ] {
            assert!(refused.validate().is_err(), "{refused:?}");
        }
    }

    #[test]
    fn routes_share_an_address_if_tls_tells_them_apart() {
        let one = route(&["a.example", "b.example"]);
        assert!(!one.conflicts_with(&route(&["c.example"]), HOST));
        assert!(one.conflicts_with(&route(&["b.example"]), HOST));
        let plain = IngressRoute { tls: None, ..route(&[]) };
        assert!(one.conflicts_with(&plain, HOST) && plain.conflicts_with(&one, HOST));
        assert!(!one.conflicts_with(&plain, HostId([2; 32])), "it serves neither");
        let elsewhere = BTreeMap::from([(HOST, "192.0.2.1:8443".parse().unwrap())]);
        assert!(!one.conflicts_with(&IngressRoute { listeners: elsewhere, ..plain }, HOST));
    }

    #[test]
    fn a_route_is_the_same_after_encoding() {
        let one = route(&["a.example"]);
        let two = IngressRoute { vms: ["a", "b"].map(str::to_owned).into(), http: true, ..one.clone() };
        for sent in [one, two] {
            let bytes = minicbor::to_vec(&sent).unwrap();
            assert_eq!(minicbor::decode::<IngressRoute>(&bytes).unwrap(), sent);
        }
    }
}
