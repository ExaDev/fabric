//! Two nodes of a mesh with a stream between them.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use fabric_schema::identity::HostId;
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{FabricResult, MeshTransport, QosClass, StreamHandle, TransportEvent};
use wire_mesh_tokio::TokioMeshTransport;
use wire_mesh_tokio::adapters::TlsIdentity;
use wire_mesh_tokio::stream_token::sign_stream_token;

pub const LEASE_FS: &str = "fabric/lease-fs";
pub const SCHED: &str = "fabric/sched";

const REGION: &str = "region";
const ISSUER: HostId = HostId([0x77; 32]);
/// A node that says nothing for this long has failed.
const SILENCE: Duration = Duration::from_secs(30);
const BETWEEN_LOOKS: Duration = Duration::from_millis(1);

fn issuer_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

pub fn trace(id: u8) -> W3cTraceContext {
    W3cTraceContext {
        trace_id: [id; 16],
        span_id: [id; 8],
        trace_flags: 1,
        tracestate: None,
        baggage: Vec::new(),
    }
}

/// Two nodes, of which `client` knows the address of `server`, and `server` trusts the issuer of the tokens.
pub struct Ends {
    pub client: TokioMeshTransport,
    pub server: TokioMeshTransport,
}

impl Ends {
    pub async fn new() -> Self {
        let [client, server] =
            [(), ()].map(|()| TokioMeshTransport::new(TlsIdentity::generate_p256(), REGION, [REGION.into()]).unwrap());
        server.trust_issuer(ISSUER, issuer_key().verifying_key()).unwrap();
        let addr = server.bind_and_serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
        client.register_peer_addr(server.local_host_id(), addr).await;
        Self { client, server }
    }

    pub async fn open(&self, qos: QosClass, domain: &str, trace: W3cTraceContext) -> FabricResult<StreamHandle> {
        self.open_with(qos, domain, domain, trace).await
    }

    /// Open a stream in `domain` with a token for the domain `allowed`.
    pub async fn open_with(
        &self,
        qos: QosClass,
        domain: &str,
        allowed: &str,
        trace: W3cTraceContext,
    ) -> FabricResult<StreamHandle> {
        let token = sign_stream_token(ISSUER, &issuer_key(), self.client.local_host_id(), allowed, u64::MAX).unwrap();
        self.client.open_stream(self.server.local_host_id(), domain, qos, &token, trace).await
    }
}

/// The events of `node` up to the first one that `wanted` accepts.
pub async fn events_until(node: &TokioMeshTransport, wanted: impl Fn(&TransportEvent) -> bool) -> Vec<TransportEvent> {
    let mut seen = Vec::new();
    let wait = async {
        while !seen.iter().any(&wanted) {
            tokio::time::sleep(BETWEEN_LOOKS).await;
            seen.extend(node.poll_events().await.unwrap());
        }
    };
    let in_time = tokio::time::timeout(SILENCE, wait).await;
    assert!(in_time.is_ok(), "the event did not come, only {seen:?}");
    seen
}
