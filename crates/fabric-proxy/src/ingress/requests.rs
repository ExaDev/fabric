//! Ingress that knows the requests in a connection, and can give each to another replica.
//!
//! Each request has a stream of its own to its replica, so a client that keeps its connection open holds up no replica that is to be drained.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{request, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as _, Bytes, Incoming};
use hyper::client::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::io::copy_bidirectional;
use tokio::sync::watch;

use super::replicas::{Given, Replicas};
use super::{ClientStream, IngressRoute};
use crate::egress::{refusal, remove_per_connection, Body};

/// Largest body that is kept to send a request again.
const KEPT_MAX_BYTES: u64 = 1 << 20;

/// With it a client says that the server does the same request only once.
const IDEMPOTENCY_KEY: HeaderName = HeaderName::from_static("idempotency-key");

/// Answer the requests of `client` until it closes its connection.
pub(super) async fn serve(replicas: Replicas, route: Arc<IngressRoute>, client: Box<dyn ClientStream>, from: SocketAddr) {
    let service = service_fn(move |request| {
        let (replicas, route) = (replicas.clone(), Arc::clone(&route));
        async move { Ok::<_, Infallible>(answer(&replicas, &route, from, request).await) }
    });
    // An error is that of the client, or of a body that broke off, for which it gets the end of the connection.
    let _ = auto::Builder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(TokioIo::new(client), service)
        .await;
}

/// The body of a request.
enum Sending {
    /// It can be sent as often as needed.
    Kept(Bytes, Option<HeaderMap>),
    /// It is passed on as it arrives.
    Once(Option<Incoming>),
}

impl Sending {
    /// The body for the next replica, or `None` if one had it before and it was not kept.
    fn next(&mut self) -> Option<Body> {
        match self {
            Self::Kept(bytes, trailers) => {
                let trailers = trailers.clone();
                let body = Full::new(bytes.clone()).with_trailers(async move { trailers.map(Ok) });
                Some(body.map_err(|never: Infallible| match never {}).boxed())
            }
            Self::Once(body) => body.take().map(BodyExt::boxed),
        }
    }
}

/// Pass `request` on and return the answer. A request that is idempotent goes to another replica when the one that has it is lost before it answers. Any other is refused then, since the replica may have done what it asks.
async fn answer(
    replicas: &Replicas,
    route: &IngressRoute,
    from: SocketAddr,
    request: Request<Incoming>,
) -> Response<Body> {
    let (mut parts, body) = request.into_parts();
    let client = parts.extensions.remove::<OnUpgrade>();
    keep_what_is_for_the_server(&mut parts.headers);
    let is_idempotent = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS)
        || parts.headers.contains_key(IDEMPOTENCY_KEY);
    let mut body = if is_idempotent && body.size_hint().upper().is_some_and(|most| most <= KEPT_MAX_BYTES) {
        match body.collect().await {
            Ok(all) => {
                let trailers = all.trailers().cloned();
                Sending::Kept(all.to_bytes(), trailers)
            }
            Err(e) => return refusal(StatusCode::BAD_REQUEST, format!("the body broke off: {e}")),
        }
    } else {
        Sending::Once(Some(body))
    };

    let mut failed = BTreeSet::new();
    let mut last = String::new();
    for tries in 1.. {
        let Some(Given { vm, stream: replica, of }) = replicas.open(route, from, &failed).await else {
            return refusal(StatusCode::SERVICE_UNAVAILABLE, format!("no replica of '{}' takes a request", route.name));
        };
        let Some(sent) = body.next() else { break };
        let may_leave = of > 1 && matches!(body, Sending::Kept(..));
        let answered = tokio::select! {
            answered = send(replica.stream, with_body(&parts, sent)) => answered.map_err(|e| e.to_string()),
            () = is_interrupted(replica.interrupted), if may_leave => Err("its connection was lost".to_owned()),
        };
        match answered {
            Ok(response) => return pass_back(response, client),
            Err(why) => last = why,
        }
        failed.insert(vm);
        // Every replica gets it once, and the only one of a route a second time.
        if matches!(body, Sending::Once(_)) || tries >= of.max(2) {
            break;
        }
    }
    refusal(StatusCode::BAD_GATEWAY, format!("the replica of '{}' did not answer: {last}", route.name))
}

/// Remove what describes the connection to the client, except what the server has to know: that it takes trailers, and the protocol that it asks to change to.
fn keep_what_is_for_the_server(headers: &mut HeaderMap) {
    let takes_trailers = headers.get(header::TE).is_some_and(|te| te == "trailers");
    let upgrade = headers.get(header::UPGRADE).cloned();
    remove_per_connection(headers);
    if takes_trailers {
        headers.insert(header::TE, HeaderValue::from_static("trailers"));
    }
    if let Some(protocol) = upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, protocol);
    }
}

fn with_body(parts: &request::Parts, body: Body) -> Request<Body> {
    Request::from_parts(parts.clone(), body)
}

/// Send `request` over `stream` in the version of HTTP that the client chose, which is one that the server speaks.
async fn send(stream: Box<dyn ClientStream>, request: Request<Body>) -> hyper::Result<Response<Incoming>> {
    let stream = TokioIo::new(stream);
    // The connection ends once its answer is read, or nobody wants it any more. What is wrong with it is seen in the answer.
    if request.version() == Version::HTTP_2 {
        let (mut sender, connection) = http2::handshake(TokioExecutor::new(), stream).await?;
        tokio::spawn(connection);
        return sender.send_request(request).await;
    }
    let (mut sender, connection) = http1::handshake(stream).await?;
    tokio::spawn(connection.with_upgrades());
    sender.send_request(request).await
}

/// Wait until the connection to a replica is lost, whether or not it comes back.
async fn is_interrupted(mut interrupted: watch::Receiver<bool>) {
    if interrupted.wait_for(|is| *is).await.is_err() {
        // The stream has ended, and the answer says how.
        std::future::pending::<()>().await;
    }
}

/// The answer of a replica for the `client`. When both change to another protocol, their connections are joined.
fn pass_back(mut response: Response<Incoming>, client: Option<OnUpgrade>) -> Response<Body> {
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        remove_per_connection(response.headers_mut());
        return response.map(BodyExt::boxed);
    }
    let Some(client) = client else {
        return refusal(StatusCode::BAD_GATEWAY, "the server changed to a protocol that nobody asked for".into());
    };
    let server = hyper::upgrade::on(&mut response);
    tokio::spawn(async move {
        if let (Ok(client), Ok(server)) = tokio::join!(client, server) {
            // Either side may end it as it likes.
            let _ = copy_bidirectional(&mut TokioIo::new(client), &mut TokioIo::new(server)).await;
        }
    });
    response.map(BodyExt::boxed)
}
