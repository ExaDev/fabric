//! Public ingress: connections from outside the fabric, passed on to the port of a microVM wherever it runs.
//!
//! A host that serves a route keeps nothing about its connections that another one needs, so any of them can take any connection and the loss of one ends only those that it held.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::SocketAddr;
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
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::OnceCell;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;
use zeroize::Zeroizing;

use crate::is_route_name;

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
    /// Name of the microVM. Its connections follow it to another host.
    #[n(3)]
    pub vm: String,
    /// TCP port in the microVM.
    #[n(4)]
    pub port: u16,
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

/// The connection of a client, after its TLS.
pub trait ClientStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> ClientStream for T {}

/// What an [`IngressListener`] needs of its host.
#[async_trait]
pub trait IngressBackend: Send + Sync {
    /// The private key of `route` in DER.
    async fn private_key(&self, route: &IngressRoute) -> FabricResult<Zeroizing<Vec<u8>>>;

    /// Pass everything between `client` and the port of the microVM that `route` names, until both sides are done.
    async fn forward(&self, route: &IngressRoute, client: Box<dyn ClientStream>);
}

struct Served {
    route: IngressRoute,
    /// Made for the first client, since the hosts with the shares of the key may start later than this one. Kept in memory from then on, for as long as the route stays as it is.
    tls: OnceCell<Arc<ServerConfig>>,
}

/// The routes that share one address of this host.
pub struct IngressListener {
    backend: Arc<dyn IngressBackend>,
    served: Vec<Served>,
}

impl fmt::Debug for IngressListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<_> = self.served.iter().map(|served| &served.route.name).collect();
        f.debug_struct("IngressListener").field("routes", &names).finish_non_exhaustive()
    }
}

impl IngressListener {
    /// `routes` do not conflict on this host.
    pub fn new(routes: Vec<IngressRoute>, backend: Arc<dyn IngressBackend>) -> Self {
        let served = routes.into_iter().map(|route| Served { route, tls: OnceCell::new() }).collect();
        Self { backend, served }
    }

    pub fn routes(&self) -> impl Iterator<Item = &IngressRoute> {
        self.served.iter().map(|served| &served.route)
    }

    /// Serve one connection of a client until it ends.
    pub async fn serve_connection<S: ClientStream + 'static>(&self, client: S) -> FabricResult<()> {
        if let Some(plain) = self.routes().find(|route| route.tls.is_none()) {
            self.backend.forward(plain, Box::new(client)).await;
            return Ok(());
        }
        let handshake = |e: io::Error| FabricError::Transport(format!("TLS handshake: {e}"));
        let (route, client) = timeout(HANDSHAKE_TIMEOUT, async {
            let started = LazyConfigAcceptor::new(Acceptor::default(), client).await.map_err(handshake)?;
            let name = started.client_hello().server_name().map(str::to_ascii_lowercase).unwrap_or_default();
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
        self.backend.forward(route, Box::new(client)).await;
        Ok(())
    }

    async fn open(&self, route: &IngressRoute, tls: &IngressTls) -> FabricResult<Arc<ServerConfig>> {
        let key = self.backend.private_key(route).await?;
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
            vm: "web".into(),
            port: 80,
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
        let sent = route(&["a.example"]);
        let bytes = minicbor::to_vec(&sent).unwrap();
        assert_eq!(minicbor::decode::<IngressRoute>(&bytes).unwrap(), sent);
    }
}
