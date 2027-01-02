//! OTLP receiver for one connection of any kind: OTLP/gRPC over HTTP/2 with prior knowledge, and OTLP/HTTP with binary Protobuf or JSON, told apart by what the client sends. A client can therefore use either protocol on either port.

use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use fabric_schema::otel::OtelSignalKind;
use fabric_traits::{FabricError, FabricResult};
use flate2::read::GzDecoder;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use opentelemetry_proto::tonic::collector::logs::v1 as logs;
use opentelemetry_proto::tonic::collector::metrics::v1 as metrics;
use opentelemetry_proto::tonic::collector::profiles::v1development as profiles;
use opentelemetry_proto::tonic::collector::trace::v1 as trace;
use prost::Message;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::Read;
use tokio::io::{AsyncRead, AsyncWrite};
use tonic::codec::CompressionEncoding;
use tonic::service::Routes;

use crate::OtelRingStore;
use crate::decode::{OtlpRequest, SenderStamp, http_path};

/// Largest export request that is accepted, before and after decompression. The gRPC libraries default to the same limit.
pub const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

const PROTOBUF: &str = "application/x-protobuf";
const JSON: &str = "application/json";

/// Stores the export requests of one sender.
#[derive(Debug, Clone)]
pub struct OtlpReceiver {
    sink: Arc<Sink>,
}

#[derive(Debug)]
struct Sink {
    store: OtelRingStore,
    stamp: SenderStamp,
}

impl Sink {
    async fn accept(&self, request: OtlpRequest) -> FabricResult<()> {
        self.store.append_entries(request.into_entries(&self.stamp)).await
    }
}

impl OtlpReceiver {
    pub fn new(store: OtelRingStore, stamp: SenderStamp) -> Self {
        Self { sink: Arc::new(Sink { store, stamp }) }
    }

    /// Answer the requests on `stream` until the client closes it.
    pub async fn serve_connection<S>(&self, stream: S) -> FabricResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), TowerToHyperService::new(self.router()))
            .await
            .map_err(|e| FabricError::Transport(format!("OTLP connection: {e}")))
    }

    fn router(&self) -> Router {
        // A macro, because each generated service is a type of its own without a common trait for its limits.
        macro_rules! grpc {
            ($service:path) => {
                <$service>::new(Service(Arc::clone(&self.sink)))
                    .accept_compressed(CompressionEncoding::Gzip)
                    .max_decoding_message_size(MAX_REQUEST_BYTES)
            };
        }
        let http = Router::new()
            .route(http_path(OtelSignalKind::Traces), post(http_traces))
            .route(http_path(OtelSignalKind::Metrics), post(http_metrics))
            .route(http_path(OtelSignalKind::Logs), post(http_logs))
            .route(http_path(OtelSignalKind::Profiles), post(http_profiles))
            .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
            .with_state(Arc::clone(&self.sink));
        Routes::new(grpc!(trace::trace_service_server::TraceServiceServer<Service>))
            .add_service(grpc!(metrics::metrics_service_server::MetricsServiceServer<Service>))
            .add_service(grpc!(logs::logs_service_server::LogsServiceServer<Service>))
            .add_service(grpc!(profiles::profiles_service_server::ProfilesServiceServer<Service>))
            .prepare()
            .into_axum_router()
            .merge(http)
            // tonic answers an unknown path with 200 and a gRPC status, which an HTTP client reads as success. A gRPC client reads 404 as unimplemented.
            .fallback(|| async { StatusCode::NOT_FOUND })
    }
}

struct Service(Arc<Sink>);

impl Service {
    async fn accept<T: Default>(&self, request: OtlpRequest) -> Result<tonic::Response<T>, tonic::Status> {
        self.0.accept(request).await.map_err(|e| tonic::Status::unavailable(e.to_string()))?;
        Ok(tonic::Response::new(T::default()))
    }
}

#[async_trait]
impl trace::trace_service_server::TraceService for Service {
    async fn export(
        &self,
        request: tonic::Request<trace::ExportTraceServiceRequest>,
    ) -> Result<tonic::Response<trace::ExportTraceServiceResponse>, tonic::Status> {
        self.accept(OtlpRequest::Traces(request.into_inner())).await
    }
}

#[async_trait]
impl metrics::metrics_service_server::MetricsService for Service {
    async fn export(
        &self,
        request: tonic::Request<metrics::ExportMetricsServiceRequest>,
    ) -> Result<tonic::Response<metrics::ExportMetricsServiceResponse>, tonic::Status> {
        self.accept(OtlpRequest::Metrics(request.into_inner())).await
    }
}

#[async_trait]
impl logs::logs_service_server::LogsService for Service {
    async fn export(
        &self,
        request: tonic::Request<logs::ExportLogsServiceRequest>,
    ) -> Result<tonic::Response<logs::ExportLogsServiceResponse>, tonic::Status> {
        self.accept(OtlpRequest::Logs(request.into_inner())).await
    }
}

#[async_trait]
impl profiles::profiles_service_server::ProfilesService for Service {
    async fn export(
        &self,
        request: tonic::Request<profiles::ExportProfilesServiceRequest>,
    ) -> Result<tonic::Response<profiles::ExportProfilesServiceResponse>, tonic::Status> {
        self.accept(OtlpRequest::Profiles(request.into_inner())).await
    }
}

async fn http_traces(State(sink): State<Arc<Sink>>, headers: HeaderMap, body: Bytes) -> Response {
    http_export::<_, trace::ExportTraceServiceResponse>(&sink, &headers, &body, OtlpRequest::Traces).await
}

async fn http_metrics(State(sink): State<Arc<Sink>>, headers: HeaderMap, body: Bytes) -> Response {
    http_export::<_, metrics::ExportMetricsServiceResponse>(&sink, &headers, &body, OtlpRequest::Metrics)
        .await
}

async fn http_logs(State(sink): State<Arc<Sink>>, headers: HeaderMap, body: Bytes) -> Response {
    http_export::<_, logs::ExportLogsServiceResponse>(&sink, &headers, &body, OtlpRequest::Logs).await
}

async fn http_profiles(State(sink): State<Arc<Sink>>, headers: HeaderMap, body: Bytes) -> Response {
    http_export::<_, profiles::ExportProfilesServiceResponse>(&sink, &headers, &body, OtlpRequest::Profiles)
        .await
}

async fn http_export<Q, A>(
    sink: &Sink,
    headers: &HeaderMap,
    body: &[u8],
    signal: fn(Q) -> OtlpRequest,
) -> Response
where
    Q: Message + Default + DeserializeOwned,
    A: Message + Default + Serialize,
{
    let is_json = match media_type(headers) {
        Some(PROTOBUF) => false,
        Some(JSON) => true,
        _ => return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response(),
    };
    let request = match decompressed(headers, body) {
        Ok(body) if is_json => serde_json::from_slice::<Q>(&body).map_err(|e| e.to_string()),
        Ok(body) => Q::decode(body.as_slice()).map_err(|e| e.to_string()),
        Err(refusal) => return refusal.into_response(),
    };
    let request = match request {
        Ok(request) => request,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    // The exporters send a request again after this status, and not after another 5xx one.
    if let Err(e) = sink.accept(signal(request)).await {
        return (StatusCode::SERVICE_UNAVAILABLE, e.to_string()).into_response();
    }
    let answer = A::default();
    if is_json {
        axum::Json(answer).into_response()
    } else {
        let content_type = [(CONTENT_TYPE, HeaderValue::from_static(PROTOBUF))];
        (content_type, answer.encode_to_vec()).into_response()
    }
}

fn media_type(headers: &HeaderMap) -> Option<&str> {
    headers.get(CONTENT_TYPE)?.to_str().ok()?.split(';').next().map(str::trim)
}

fn decompressed(headers: &HeaderMap, body: &[u8]) -> Result<Vec<u8>, (StatusCode, String)> {
    match headers.get(CONTENT_ENCODING).map(HeaderValue::as_bytes) {
        None | Some(b"identity") => Ok(body.to_vec()),
        Some(b"gzip") => {
            let mut out = Vec::new();
            // One byte over the limit tells a body of exactly that size from a larger one.
            let mut reader = GzDecoder::new(body).take(MAX_REQUEST_BYTES as u64 + 1);
            reader.read_to_end(&mut out).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            if out.len() > MAX_REQUEST_BYTES {
                let why = format!("request is larger than {MAX_REQUEST_BYTES} bytes");
                return Err((StatusCode::PAYLOAD_TOO_LARGE, why));
            }
            Ok(out)
        }
        Some(_) => Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "unknown content encoding".into())),
    }
}
