//! Telemetry of this node: OTLP from its guests, and spans of its own control requests.

use std::collections::BTreeMap;
use std::fmt::{self, Write};

use fabric_otel::decode::SenderStamp;
use fabric_otel::receiver::OtlpReceiver;
use fabric_schema::guest_rpc::GuestFleetResp;
use fabric_traits::{FabricError, FabricResult};
use opentelemetry::global::BoxedSpan;
use opentelemetry::trace::{Span, SpanKind, Status, Tracer};
use opentelemetry::KeyValue;
use tokio::net::UnixStream;

use crate::daemon::{hex_encode, write_framed_bytes, DaemonControlReq, DaemonControlResp, FabricDaemon};

impl FabricDaemon {
    /// Answer a guest's `OtlpStream` and serve OTLP on the connection until the guest closes it.
    pub(crate) async fn serve_guest_otlp(
        &self,
        vm_id_hex: Option<&str>,
        mut stream: UnixStream,
    ) -> FabricResult<()> {
        let encode = |answer: &GuestFleetResp| {
            minicbor::to_vec(answer)
                .map_err(|e| FabricError::InvalidState(format!("encode OTLP answer: {e}")))
        };
        let Some(vm_id_hex) = vm_id_hex else {
            let refusal = GuestFleetResp::Error {
                message: "telemetry needs the VM it comes from".into(),
            };
            return write_framed_bytes(&mut stream, &encode(&refusal)?).await;
        };
        let stamp = self.stamp_of(vm_id_hex).await;
        write_framed_bytes(&mut stream, &encode(&GuestFleetResp::StreamReady)?).await?;
        OtlpReceiver::new(self.telemetry.clone(), stamp)
            .serve_connection(stream)
            .await
    }

    /// Where telemetry of the VM `vm_id_hex` comes from, whatever the VM says.
    async fn stamp_of(&self, vm_id_hex: &str) -> SenderStamp {
        let mut attributes = BTreeMap::from([
            ("host.id".to_owned(), hex_encode(&self.identity.host_id.0)),
            ("host.name".to_owned(), self.config.node_name.clone()),
            ("fabric.session.id".to_owned(), vm_id_hex.to_owned()),
        ]);
        if let Some(vm) = self.vms.lock().await.get(vm_id_hex) {
            attributes.insert("fabric.runtime.id".to_owned(), vm.info.runtime_id.clone());
            if let Some(name) = &vm.info.vm_name {
                attributes.insert("fabric.vm.name".to_owned(), name.clone());
            }
        }
        SenderStamp {
            session_id: Some(vm_id_hex.to_owned()),
            attributes,
        }
    }
}

/// Start the span of `request`, or `None` for one that clients poll, which would push everything else out of the ring.
pub(crate) fn control_span(request: &DaemonControlReq) -> Option<BoxedSpan> {
    if matches!(request, DaemonControlReq::Status | DaemonControlReq::Peers) {
        return None;
    }
    let tracer = opentelemetry::global::tracer("fabricd");
    let span = tracer
        .span_builder("fabricd.control")
        .with_kind(SpanKind::Server)
        .with_attributes([KeyValue::new("rpc.method", variant_name(request))]);
    Some(span.start(&tracer))
}

/// End `span` with the outcome that `answer` gives.
pub(crate) fn end_control_span(mut span: BoxedSpan, answer: &DaemonControlResp) {
    if let DaemonControlResp::Error { message } = answer {
        span.set_status(Status::error(message.clone()));
    }
    span.end();
}

/// Name of the variant of `value`, whose fields may be secret or large and are not formatted.
fn variant_name(value: &impl fmt::Debug) -> String {
    /// Takes the first identifier and then fails, which ends the formatting.
    struct FirstWord(String);
    impl Write for FirstWord {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            for character in text.chars() {
                if !character.is_alphanumeric() {
                    return Err(fmt::Error);
                }
                self.0.push(character);
            }
            Ok(())
        }
    }
    let mut name = FirstWord(String::new());
    // The error only says that the name was followed by something.
    let _ = write!(name, "{value:?}");
    name.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_of_a_request_has_none_of_its_contents() {
        let request = DaemonControlReq::JoinPeer {
            addr: "secret".into(),
        };
        assert_eq!(variant_name(&request), "JoinPeer");
        assert_eq!(variant_name(&DaemonControlReq::Shutdown), "Shutdown");
    }
}
