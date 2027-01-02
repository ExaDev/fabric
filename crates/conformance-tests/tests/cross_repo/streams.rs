//! Streams of `wire-mesh` that carry the chunks of `cascade` and the traces that `fabric explain` follows.

use std::collections::BTreeMap;

use cascade_leasefs::LocalCasLeaseStore;
use fabric_otel::{OtelRingStore, TelemetryEntry};
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::otel::OtelSignalKind;
use fabric_traits::{CasLeaseStore, ExplainQuerySource, FabricError, MeshTransport, QosClass, TransportEvent};
use wire_mesh_tokio::TrafficLane;

use crate::support::{Ends, LEASE_FS, SCHED, events_until, trace};

const FRAMES: usize = 4;
const FRAME_BYTES: usize = 1024;

/// A reader that lost its connection in the middle of a chunk gets the rest of it, and nothing that it had already, and its store accepts the whole only.
#[tokio::test]
async fn a_chunk_arrives_whole_over_a_stream_that_was_cut() {
    let dir = tempfile::tempdir().unwrap();
    let [source, copy] = ["source", "copy"]
        .map(|name| LocalCasLeaseStore::open(dir.path().join(name), LeaseTimingPolicy::default()).unwrap());
    let chunk: Vec<u8> = (0..FRAMES * FRAME_BYTES).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let digest = source.put_chunk(&chunk).await.unwrap();

    let ends = Ends::new().await;
    let stream = ends.open(QosClass::P3Replication, LEASE_FS, trace(7)).await.unwrap();
    events_until(&ends.server, |event| matches!(event, TransportEvent::StreamOpened { .. })).await;
    for (seq, frame) in (1..).zip(source.get_chunk(digest).await.unwrap().chunks(FRAME_BYTES)) {
        ends.server.queue_kernel_outbound(stream.stream_id, seq, frame.to_vec()).unwrap();
    }

    let resumed_after = async |ack: u64| {
        ends.client.simulate_nat_drop_lane(stream.peer_id, TrafficLane::Lane2Bulk).await;
        let mac = ends.client.resume_mac_for(stream.stream_id, ack).unwrap();
        ends.client.resume_stream(stream.stream_id, &mac, ack).await.unwrap();
        let mut frames = BTreeMap::new();
        for event in ends.client.poll_events().await.unwrap() {
            if let TransportEvent::StreamData { stream_id, seq, payload } = event {
                assert_eq!(stream_id, stream.stream_id);
                assert_eq!(frames.insert(seq, payload), None);
            }
        }
        frames
    };
    let mut received = resumed_after(0).await;
    assert_eq!(received.keys().copied().collect::<Vec<_>>(), [1, 2, 3, 4]);
    received.retain(|seq, _| *seq < 3);
    let rest = resumed_after(2).await;
    assert_eq!(rest.keys().copied().collect::<Vec<_>>(), [3, 4], "only the frames without an acknowledgement");

    let partial: Vec<u8> = received.values().flatten().copied().collect();
    assert!(matches!(copy.put_chunk_verified(digest, &partial), Err(FabricError::Denied(_))));
    received.extend(rest);
    let whole: Vec<u8> = received.into_values().flatten().collect();
    assert_eq!(copy.put_chunk_verified(digest, &whole).unwrap(), digest);
    assert_eq!(copy.get_chunk(digest).await.unwrap(), chunk);
}

#[tokio::test]
async fn a_code_for_one_position_resumes_no_other() {
    let ends = Ends::new().await;
    let stream = ends.open(QosClass::P3Replication, LEASE_FS, trace(7)).await.unwrap();
    events_until(&ends.server, |event| matches!(event, TransportEvent::StreamOpened { .. })).await;
    ends.server.queue_kernel_outbound(stream.stream_id, 1, b"frame".to_vec()).unwrap();
    let mac = ends.client.resume_mac_for(stream.stream_id, 1).unwrap();
    let refused = ends.client.resume_stream(stream.stream_id, &mac, 0).await;
    assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");
}

#[tokio::test]
async fn a_token_for_one_domain_opens_no_stream_in_another() {
    let ends = Ends::new().await;
    // The opener learns of the refusal at the latest when it uses the stream.
    if let Ok(stream) = ends.open_with(QosClass::P1InteractiveRpc, LEASE_FS, SCHED, trace(1)).await {
        let mac = ends.client.resume_mac_for(stream.stream_id, 0).unwrap();
        assert!(ends.client.resume_stream(stream.stream_id, &mac, 0).await.is_err());
    }
    // The other class of service is another connection, which the refusal has not closed.
    ends.open(QosClass::P3Replication, LEASE_FS, trace(2)).await.unwrap();
    let opened = |event: &TransportEvent| match event {
        TransportEvent::StreamOpened { trace, .. } => Some(trace.trace_id),
        _ => None,
    };
    let events = events_until(&ends.server, |event| opened(event).is_some()).await;
    assert_eq!(events.iter().filter_map(opened).collect::<Vec<_>>(), [[2; 16]]);
}

/// Each node writes its part of an operation to its own ring under the trace that came with the stream, and `explain` finds the parts of that trace alone.
#[tokio::test]
async fn an_operation_over_two_nodes_is_explained_by_its_trace() {
    let dir = tempfile::tempdir().unwrap();
    let [here, there] = ["here", "there"].map(|name| OtelRingStore::open(dir.path().join(name), 16).unwrap());
    let entry = |component: &str, trace_id| TelemetryEntry {
        signal: OtelSignalKind::Traces,
        timestamp_boot: BootTime::now(),
        trace_id: Some(trace_id),
        session_id: None,
        component: component.into(),
        event: "read chunk".into(),
        is_error: false,
        attributes: BTreeMap::new(),
    };
    let ends = Ends::new().await;
    for id in [3, 4] {
        here.append_entries(vec![entry("client", trace(id).trace_id)]).await.unwrap();
        let stream = ends.open(QosClass::P3Replication, LEASE_FS, trace(id)).await.unwrap();
        let is_it = |event: &&TransportEvent| matches!(event, TransportEvent::StreamOpened { stream: opened, .. } if opened.stream_id == stream.stream_id);
        let events = events_until(&ends.server, |event| is_it(&event)).await;
        let Some(TransportEvent::StreamOpened { trace, .. }) = events.iter().find(is_it) else { unreachable!() };
        there.append_entries(vec![entry("server", trace.trace_id)]).await.unwrap();
    }
    for record in there.query_trace_fanout([3; 16]).await.unwrap() {
        here.append_ring_record(record).await.unwrap();
    }
    let explained = here.query_trace_fanout([3; 16]).await.unwrap();
    let components: Vec<String> = explained
        .iter()
        .map(|record| minicbor::decode::<TelemetryEntry>(&record.payload_cbor).unwrap().component)
        .collect();
    assert_eq!(components, ["client", "server"]);
}
