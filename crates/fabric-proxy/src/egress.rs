//! Egress gateway that adds the credentials to requests of microVMs, so that no microVM holds one.
//!
//! A client in a microVM sends `/<route>/<path>` to the gateway over plain HTTP. The gateway checks that the VM may use the route, adds its credential and sends the request over TLS to the one server that the route names. Any HTTP client that takes a base URL works: Git, package managers, cloud APIs and OTLP exporters.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use base64::prelude::{BASE64_STANDARD, Engine};
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult, QosClass};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::uri::{Authority, PathAndQuery, Scheme, Uri};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use minicbor::{Decode, Encode};
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tower_service::Service;
use zeroize::Zeroizing;

use crate::is_route_name;

/// How long the gateway waits for a server to accept a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a server has to answer a request of the host itself.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// The Lower-Effort class of RFC 8622, code point 000001, as the byte of the IP header that holds it.
#[cfg(unix)]
const LOWER_EFFORT: u8 = 0b0000_0100;

/// Largest answer that the host reads to a request of its own.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// Header fields that describe one connection and not the message (RFC 9110 section 7.6.1), `Connection` aside.
const PER_CONNECTION: [HeaderName; 6] = [
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

/// Header fields that identify a client. Those of the microVM would override the credential, or tell the server who it is.
const CLIENT_CREDENTIALS: [HeaderName; 3] =
    [header::AUTHORIZATION, header::PROXY_AUTHORIZATION, header::COOKIE];

/// Where the credential of a route goes in a request.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum Injection {
    /// `Authorization: Bearer <credential>`.
    #[n(0)]
    Bearer,
    /// `Authorization: Basic`, with the credential as the password of `user`.
    #[n(1)]
    Basic {
        #[n(0)]
        user: String,
    },
    /// The credential as the whole value of the field `name`.
    #[n(2)]
    Header {
        #[n(0)]
        name: String,
    },
}

impl Injection {
    /// The header field that carries `credential`.
    ///
    /// # Errors
    ///
    /// [`FabricError::InvalidState`] when either has characters that a header field cannot.
    pub fn field(&self, credential: &[u8]) -> FabricResult<(HeaderName, HeaderValue)> {
        let (name, value) = match self {
            Self::Bearer => (
                header::AUTHORIZATION,
                Zeroizing::new([b"Bearer ", credential].concat()),
            ),
            Self::Basic { user } => {
                let pair = Zeroizing::new([user.as_bytes(), b":", credential].concat());
                let encoded = Zeroizing::new(BASE64_STANDARD.encode(&*pair));
                (
                    header::AUTHORIZATION,
                    Zeroizing::new([b"Basic ", encoded.as_bytes()].concat()),
                )
            }
            Self::Header { name } => {
                let name = HeaderName::try_from(name).map_err(|e| {
                    FabricError::InvalidState(format!("header field '{name}': {e}"))
                })?;
                (name, Zeroizing::new(credential.to_vec()))
            }
        };
        let mut value = HeaderValue::from_bytes(&value).map_err(|_| {
            FabricError::InvalidState("a credential has characters that a header cannot".into())
        })?;
        value.set_sensitive(true);
        Ok((name, value))
    }
}

/// One server that microVMs reach through the gateway, with a credential they do not see.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct EgressRoute {
    /// First segment of the paths that a client asks the gateway for.
    #[n(0)]
    pub name: String,
    /// Host of the server, with its port if that is not 443. Always reached over TLS.
    #[n(1)]
    pub server: String,
    /// Path on the server that every request stays below, such as `/ExaDev`, or empty for all of it.
    #[n(2)]
    pub base_path: String,
    #[n(3)]
    pub injection: Injection,
    /// Names of the microVMs that may use the route. A fork has another name, so it may not until it is added.
    #[n(4)]
    pub vms: BTreeSet<String>,
    /// Hosts that may open the credential, and so be the gateway.
    #[n(5)]
    pub gateways: BTreeSet<HostId>,
    /// Name of the agent that has the credential, which the one gateway adopted. Without it, the credential is in the vault.
    #[n(6)]
    pub agent: Option<String>,
}

impl EgressRoute {
    /// Refuse a route that the gateway could not serve as it reads.
    pub fn validate(&self) -> FabricResult<()> {
        let invalid = |what: String| Err(FabricError::InvalidState(what));
        if !is_route_name(&self.name) {
            return invalid(format!("route name '{}' is not of a-z, 0-9 and '-'", self.name));
        }
        if self.server.contains('@') || self.server.parse::<Authority>().is_err() {
            return invalid(format!("'{}' is not a server", self.server));
        }
        if !self.base_path.is_empty()
            && (!self.base_path.starts_with('/')
                || self.base_path.ends_with('/')
                || !stays_below(&self.base_path)
                || self.base_path.parse::<PathAndQuery>().is_err()
                || self.base_path.contains(['?', '#']))
        {
            return invalid(format!("'{}' is not a base path", self.base_path));
        }
        if self.gateways.is_empty() {
            return invalid(format!("route '{}' has no gateway", self.name));
        }
        if let Some(agent) = &self.agent {
            if !is_route_name(agent) {
                return invalid(format!("agent name '{agent}' is not of a-z, 0-9 and '-'"));
            }
            if self.gateways.len() > 1 {
                return invalid(format!("agent '{agent}' is on one gateway, and route '{}' has more", self.name));
            }
        }
        Ok(())
    }

    /// Where the server has what a client asks the gateway for at `/<name><path>`.
    fn uri(&self, path: &str, query: Option<&str>) -> Result<Uri, http::Error> {
        let query = query.map(|query| format!("?{query}")).unwrap_or_default();
        Uri::builder()
            .scheme(Scheme::HTTPS)
            .authority(self.server.as_str())
            .path_and_query(format!("{}{path}{query}", self.base_path))
            .build()
    }

    /// A `Location` as the client can follow it: through the gateway when it is below this route, and unchanged when it leads elsewhere.
    fn location(&self, location: &str) -> Option<String> {
        let uri: Uri = location.parse().ok()?;
        let on_server = match uri.authority() {
            Some(authority) => uri.scheme() == Some(&Scheme::HTTPS) && *authority == self.server.as_str(),
            // A reference relative to the path keeps its meaning.
            None => location.starts_with('/'),
        };
        if !on_server {
            return None;
        }
        let path = uri.path_and_query().map_or("/", PathAndQuery::as_str);
        match path.strip_prefix(&self.base_path) {
            Some(rest) if rest.starts_with('/') => Some(format!("/{}{rest}", self.name)),
            _ => Some(format!("https://{}{path}", self.server)),
        }
    }
}

/// Whether no server can read `path` as leading above where it starts: it has no `.` or `..` segment, with the separators and dots also counted when they are percent-encoded.
fn stays_below(path: &str) -> bool {
    let decoded = path
        .to_ascii_lowercase()
        .replace("%2e", ".")
        .replace("%2f", "/")
        .replace("%5c", "/")
        .replace('\\', "/");
    // `%25` hides another round of encoding from this check, but not from a server that decodes twice.
    let is_nested = ["%252e", "%252f", "%255c"].iter().any(|hidden| decoded.contains(hidden));
    !is_nested && decoded.split('/').all(|segment| !matches!(segment, "." | ".."))
}

/// Where a gateway gets its routes and credentials from.
#[async_trait]
pub trait EgressVault: Send + Sync {
    /// The route `name`, if this host is one of its gateways.
    fn route(&self, name: &str) -> Option<EgressRoute>;

    /// The credential of `route`, for one request.
    async fn credential(&self, route: &EgressRoute) -> FabricResult<Zeroizing<Vec<u8>>>;
}

pub(crate) type Body = BoxBody<Bytes, hyper::Error>;

/// What the server of a route answered to [`EgressGateway::post`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    /// The wait that the server asks for before the next request, if it gives one in seconds.
    pub retry_after: Option<Duration>,
    pub body: Vec<u8>,
}

/// Why a request was not answered by the server.
struct Failure {
    /// Status and text for the client, which learns nothing about the vault or the server.
    status: StatusCode,
    shown: String,
    /// The reason, for this host.
    cause: String,
}

/// Serves the egress requests of the microVMs of one host.
#[derive(Clone)]
pub struct EgressGateway {
    vault: Arc<dyn EgressVault>,
    client: Client<HttpsConnector<Marked>, Body>,
}

/// Connects to servers, and marks the connections of [`QosClass::P5BackgroundScrub`] as Lower Effort.
#[derive(Clone)]
struct Marked {
    tcp: HttpConnector,
    class: QosClass,
}

impl Service<Uri> for Marked {
    type Response = TokioIo<TcpStream>;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.tcp.poll_ready(context).map_err(Into::into)
    }

    fn call(&mut self, server: Uri) -> Self::Future {
        let connection = self.tcp.call(server);
        let class = self.class;
        Box::pin(async move {
            let connection = connection.await?;
            if class == QosClass::P5BackgroundScrub {
                mark_as_lower_effort(connection.inner())?;
            }
            Ok(connection)
        })
    }
}

/// Have the network send what goes over `connection` only on capacity that nothing else uses, as far as it knows the class.
#[cfg(unix)]
fn mark_as_lower_effort(connection: &TcpStream) -> io::Result<()> {
    if connection.peer_addr()?.is_ipv4() {
        rustix::net::sockopt::set_ip_tos(connection, LOWER_EFFORT)?;
    } else {
        rustix::net::sockopt::set_ipv6_tclass(connection, LOWER_EFFORT.into())?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn mark_as_lower_effort(_: &TcpStream) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "this system does not mark a connection"))
}

impl fmt::Debug for EgressGateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressGateway").finish_non_exhaustive()
    }
}

impl EgressGateway {
    /// `roots` are the authorities whose certificates a server may have. The network treats connections of the class [`QosClass::P5BackgroundScrub`] as Lower Effort (RFC 8622), and those of every other class as it does all traffic without a mark.
    pub fn new(vault: Arc<dyn EgressVault>, roots: RootCertStore, class: QosClass) -> FabricResult<Self> {
        let tls = crate::tls::client_config(roots)?;
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_nodelay(true);
        tcp.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_all_versions()
            .wrap_connector(Marked { tcp, class });
        Ok(Self {
            vault,
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    /// Answer the requests on `stream` until its client closes it. `vm` is the name of the microVM at the other end, which the caller knows from the connection and not from anything that was sent on it.
    pub async fn serve_connection<S>(&self, vm: &str, stream: S) -> FabricResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let vm: Arc<str> = Arc::from(vm);
        let service = service_fn(move |request| {
            let (gateway, vm) = (self.clone(), Arc::clone(&vm));
            async move { Ok::<_, Infallible>(gateway.answer(&vm, request).await) }
        });
        auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await
            .map_err(|e| FabricError::Transport(format!("egress connection: {e}")))
    }

    async fn answer(&self, vm: &str, request: Request<Incoming>) -> Response<Body> {
        self.forward(vm, request)
            .await
            .unwrap_or_else(|(code, reason)| refusal(code, reason))
    }

    async fn forward(
        &self,
        vm: &str,
        request: Request<Incoming>,
    ) -> Result<Response<Body>, (StatusCode, String)> {
        let (parts, body) = request.into_parts();
        let path = parts.uri.path().to_owned();
        let (name, rest) = match path.strip_prefix('/').and_then(|path| path.split_once('/')) {
            Some((name, _)) => (name, &path[name.len() + 1..]),
            None => (path.trim_start_matches('/'), ""),
        };
        // The same answer for a route that is not there and one that is not for this VM, which need not learn that it exists.
        let route = self
            .vault
            .route(name)
            .filter(|route| route.vms.contains(vm))
            .ok_or_else(|| (StatusCode::FORBIDDEN, format!("no route '{name}' for this microVM")))?;
        let mut response =
            self.send(&route, rest, parts, body.boxed()).await.map_err(|failure| {
                if failure.cause != failure.shown {
                    eprintln!("egress route '{name}': {}", failure.cause);
                }
                (failure.status, failure.shown)
            })?;
        let headers = response.headers_mut();
        remove_per_connection(headers);
        // A session cookie is a credential too.
        headers.remove(header::SET_COOKIE);
        let location = headers
            .get(header::LOCATION)
            .and_then(|location| location.to_str().ok())
            .and_then(|location| route.location(location))
            .and_then(|location| HeaderValue::try_from(location).ok());
        if let Some(location) = location {
            headers.insert(header::LOCATION, location);
        }
        Ok(response.map(BodyExt::boxed))
    }

    /// Send `body` with the header fields `headers` to `path` of `route` for the host itself, and read the answer.
    ///
    /// The microVMs of the route have no part in this, so a route without any serves the host alone.
    pub async fn post(
        &self,
        route: &EgressRoute,
        path: &str,
        headers: &[(&'static str, &'static str)],
        body: Vec<u8>,
    ) -> FabricResult<Answer> {
        let failed = |why: String| FabricError::Transport(format!("route '{}': {why}", route.name));
        let request = Request::post(path).body(()).map_err(|e| failed(e.to_string()))?;
        let (mut parts, ()) = request.into_parts();
        for (name, value) in headers {
            parts.headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        }
        let body = Full::new(Bytes::from(body)).map_err(|never| match never {}).boxed();
        let answer = async {
            let response =
                self.send(route, path, parts, body).await.map_err(|failure| failed(failure.cause))?;
            let status = response.status().as_u16();
            let retry_after = response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|wait| wait.to_str().ok()?.parse().ok())
                .map(Duration::from_secs);
            let body = Limited::new(response.into_body(), MAX_ANSWER_BYTES)
                .collect()
                .await
                .map_err(|e| failed(e.to_string()))?;
            Ok::<_, FabricError>(Answer { status, retry_after, body: body.to_bytes().into() })
        };
        tokio::time::timeout(ANSWER_TIMEOUT, answer)
            .await
            .map_err(|_| failed(format!("no answer in {} s", ANSWER_TIMEOUT.as_secs())))?
    }

    /// Send a request to `path` below `route`, with the credential of the route in place of those of the client.
    async fn send(
        &self,
        route: &EgressRoute,
        path: &str,
        mut parts: http::request::Parts,
        body: Body,
    ) -> Result<Response<Incoming>, Failure> {
        let name = &route.name;
        let refused =
            |status, why: String| Failure { status, shown: why.clone(), cause: why };
        // A server answers TRACE with the request it got, credential included, and CONNECT would pass bytes unseen.
        if matches!(parts.method, Method::TRACE | Method::CONNECT) {
            return Err(refused(StatusCode::METHOD_NOT_ALLOWED, format!("no {}", parts.method)));
        }
        if !stays_below(path) {
            return Err(refused(StatusCode::BAD_REQUEST, "the path has a relative segment".into()));
        }
        let uri = route
            .uri(path, parts.uri.query())
            .map_err(|e| refused(StatusCode::BAD_REQUEST, e.to_string()))?;

        let unavailable = |e: FabricError| Failure {
            status: StatusCode::BAD_GATEWAY,
            shown: format!("the credential of route '{name}' is not available"),
            cause: e.to_string(),
        };
        let credential = self.vault.credential(route).await.map_err(unavailable)?;
        let (field, value) = route.injection.field(&credential).map_err(unavailable)?;

        let takes_trailers = parts.headers.get(header::TE).is_some_and(|te| te == "trailers");
        remove_per_connection(&mut parts.headers);
        for name in CLIENT_CREDENTIALS {
            parts.headers.remove(name);
        }
        // The client sets it from the URI.
        parts.headers.remove(header::HOST);
        if takes_trailers {
            // gRPC servers want it, also through a proxy that passes trailers on, as this one does.
            parts.headers.insert(header::TE, HeaderValue::from_static("trailers"));
        }
        parts.headers.insert(field, value);
        parts.uri = uri;
        // What the connection to the server speaks is agreed on by TLS, not by what the microVM spoke.
        parts.version = Version::HTTP_11;
        parts.extensions.clear();

        self.client.request(Request::from_parts(parts, body)).await.map_err(|e| Failure {
            status: StatusCode::BAD_GATEWAY,
            shown: format!("no answer from the server of route '{name}'"),
            cause: format!("{e:?}"),
        })
    }
}

pub(crate) fn refusal(code: StatusCode, reason: String) -> Response<Body> {
    let body = Full::new(Bytes::from(reason + "\n")).map_err(|never| match never {});
    let mut response = Response::new(body.boxed());
    *response.status_mut() = code;
    response
}

/// Remove the fields that are for the next hop only, those that `Connection` names included.
pub(crate) fn remove_per_connection(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in named.into_iter().chain(PER_CONNECTION).chain([header::CONNECTION]) {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(base_path: &str) -> EgressRoute {
        EgressRoute {
            name: "forge".into(),
            server: "forge.example".into(),
            base_path: base_path.into(),
            injection: Injection::Bearer,
            vms: BTreeSet::from(["builder".to_owned()]),
            gateways: BTreeSet::from([HostId([1; 32])]),
            agent: None,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_the_connections_of_the_background_class_are_marked() {
        use rustix::net::sockopt::{ip_tos, ipv6_tclass};
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = tokio::net::TcpListener::bind(address).await.unwrap();
            let server = listener.local_addr().unwrap();
            let uri: Uri = format!("http://{server}/").parse().unwrap();
            let mark_of = async |class| {
                let connection = Marked { tcp: HttpConnector::new(), class }.call(uri.clone()).await.unwrap();
                let connection = connection.inner();
                if server.is_ipv4() {
                    u32::from(ip_tos(connection).unwrap())
                } else {
                    ipv6_tclass(connection).unwrap()
                }
            };
            assert_eq!(mark_of(QosClass::P4TelemetryBatch).await, 0);
            assert_eq!(mark_of(QosClass::P5BackgroundScrub).await, u32::from(LOWER_EFFORT));
        }
    }

    #[test]
    fn a_route_with_an_agent_has_the_one_gateway_that_it_is_on() {
        let with_agent = |agent: &str| EgressRoute { agent: Some(agent.into()), ..route("") };
        with_agent("work-git").validate().unwrap();
        assert!(with_agent("../work").validate().is_err());
        let mut on_two = with_agent("work-git");
        on_two.gateways.insert(HostId([2; 32]));
        assert!(on_two.validate().is_err());
        on_two.agent = None;
        on_two.validate().unwrap();
    }

    #[test]
    fn a_path_that_could_leave_the_base_path_is_found_however_it_is_encoded() {
        for path in ["/..", "/a/../b", "/%2E%2e/b", "/a%2f..%2fb", "/a\\..\\b", "/%5c..", "/.", "/%252e%252e/b"] {
            assert!(!stays_below(path), "{path}");
        }
        for path in ["", "/", "/a.b/..c", "/@scope%2fpackage", "/a%20b"] {
            assert!(stays_below(path), "{path}");
        }
    }

    #[test]
    fn a_redirect_below_the_route_leads_through_the_gateway() {
        let route = route("/team");
        let cases = [
            ("https://forge.example/team/repo?a=b", Some("/forge/repo?a=b")),
            ("/team/repo", Some("/forge/repo")),
            ("/other/repo", Some("https://forge.example/other/repo")),
            ("/teammate/repo", Some("https://forge.example/teammate/repo")),
            ("https://elsewhere.example/team/repo", None),
            ("http://forge.example/team/repo", None),
            ("repo", None),
        ];
        for (location, expected) in cases {
            assert_eq!(route.location(location).as_deref(), expected, "{location}");
        }
    }

    #[test]
    fn a_route_that_reads_as_something_else_is_refused() {
        assert!(route("").validate().is_ok());
        assert!(route("/team").validate().is_ok());
        for base_path in ["team", "/team/", "/", "/a/../b", "/team?x"] {
            assert!(route(base_path).validate().is_err(), "{base_path}");
        }
        for name in ["", "../a", "A", "a/b"] {
            let route = EgressRoute { name: name.into(), ..route("") };
            assert!(route.validate().is_err(), "{name}");
        }
        for server in ["", "user@forge.example", "forge.example/path", "https://forge.example"] {
            let route = EgressRoute { server: server.into(), ..route("") };
            assert!(route.validate().is_err(), "{server}");
        }
        assert!(EgressRoute { gateways: BTreeSet::new(), ..route("") }.validate().is_err());
    }

    #[test]
    fn a_credential_that_could_add_a_header_is_refused() {
        for injection in [Injection::Bearer, Injection::Header { name: "x-key".into() }] {
            assert!(injection.field(b"key\r\nx-other: 1").is_err());
            let (_, value) = injection.field(b"key").unwrap();
            assert!(!format!("{value:?}").contains("key"));
        }
    }
}
