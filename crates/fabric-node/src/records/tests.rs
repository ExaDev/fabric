use ed25519_dalek::SigningKey;
use fabric_schema::clock::BootTime;
use fabric_schema::otel::OtelSignalKind;

use super::*;
use crate::daemon::tests::enrolled_pair;

const ALL_TELEMETRY: RecordQuery = RecordQuery::Telemetry { session_id: None, trace_id: None };
const HOUR_MS: u64 = 3_600_000;

fn grant(permissions: &[&str], further_hops: u16) -> ReadGrant {
    ReadGrant {
        permissions: permissions.iter().map(|p| (*p).to_owned()).collect(),
        valid_ms: HOUR_MS,
        further_hops,
    }
}

/// Telemetry of a microVM of `b`, one of `a` and one that nobody is known for, and a span of `a` itself, all on `a`. The event is the owner.
async fn record_telemetry(a: &FabricDaemon, b: HostId) {
    let state_dir = &a.config.state_dir;
    a.session_tenants.note(state_dir, "vm-of-b", b).unwrap();
    a.session_tenants.note(state_dir, "vm-of-a", a.identity.host_id).unwrap();
    let records = [("vm-of-b", "b"), ("vm-of-a", "a"), ("vm-of-nobody", "nobody")];
    for (session, event) in records.map(|(s, e)| (Some(s), e)).into_iter().chain([(None, "a")]) {
        a.telemetry
            .record_structured(OtelSignalKind::Logs, Some([7; 16]), session, "guest", event, false, BTreeMap::new())
            .await
            .unwrap();
    }
}

fn events(records: &Records) -> BTreeSet<&str> {
    records.telemetry.iter().map(|entry| entry.event.as_str()).collect()
}

#[tokio::test]
async fn a_tenant_reads_the_telemetry_of_its_own_workloads_only() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = &enrolled_pair(dir.path()).await;
    record_telemetry(a, b.identity.host_id).await;

    let read = b.read_records("a", Vec::new(), ALL_TELEMETRY).await.unwrap();
    assert_eq!(events(&read), BTreeSet::from(["b"]));
    let own = a.read_records("a", Vec::new(), ALL_TELEMETRY).await.unwrap();
    assert!(events(&own).contains("a"));
    assert!(!events(&own).contains("b") && !events(&own).contains("nobody"));

    for query in [
        RecordQuery::Telemetry { session_id: Some("vm-of-a".into()), trace_id: None },
        RecordQuery::Telemetry { session_id: None, trace_id: Some([8; 16]) },
    ] {
        assert_eq!(b.read_records("a", Vec::new(), query).await.unwrap(), Records::default());
    }
    let traced = RecordQuery::Telemetry { session_id: Some("vm-of-b".into()), trace_id: Some([7; 16]) };
    assert_eq!(events(&b.read_records("a", Vec::new(), traced).await.unwrap()), BTreeSet::from(["b"]));

    // A daemon that starts again still knows them.
    let known = SessionTenants::open(&a.config.state_dir).unwrap();
    assert_eq!(known.of(b.identity.host_id), BTreeSet::from(["vm-of-b".to_owned()]));
}

#[tokio::test]
async fn a_tenant_reads_the_audit_records_about_itself_only() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = &enrolled_pair(dir.path()).await;
    let (of_a, of_b, other) = (a.identity.host_id, b.identity.host_id, HostId([9; 32]));
    for consumer in [of_b, other] {
        a.ledger().record_preempted_requeue_waiver(of_a, consumer, [1; 16], BootTime::now()).unwrap();
    }
    let read = b.read_records("a", Vec::new(), RecordQuery::Audit).await.unwrap();
    assert_eq!(read.audit.iter().map(|entry| entry.actor_b).collect::<Vec<_>>(), [of_b]);
    let own = a.read_records("a", Vec::new(), RecordQuery::Audit).await.unwrap();
    assert_eq!(own.audit.len(), 2);
}

#[tokio::test]
async fn a_token_allows_its_reader_what_it_states_and_no_more() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = &enrolled_pair(dir.path()).await;
    let of_b = b.identity.host_id;
    record_telemetry(a, of_b).await;
    let ask = |reader: HostId, chain: &[CoseSign1Envelope], query: RecordQuery| {
        let req = ReadRecordsReq { chain: chain.to_vec(), query };
        async move { a.records_for(reader, req).await }
    };
    let denied = |outcome: FabricResult<Records>| matches!(outcome, Err(FabricError::Denied(_)));

    // A tenant names a reader, who sees the records of that tenant.
    let reader = SigningKey::from_bytes(&[5; 32]);
    let of_reader = HostId(reader.verifying_key().to_bytes());
    let name = hex_encode(&of_reader.0);
    let telemetry = b.grant_read(&name, grant(&[OTEL_READ], 1), Vec::new()).await.unwrap();
    assert_eq!(events(&ask(of_reader, &telemetry, ALL_TELEMETRY).await.unwrap()), BTreeSet::from(["b"]));
    assert!(denied(ask(of_reader, &telemetry, RecordQuery::Audit).await), "another permission");
    assert!(denied(ask(of_b, &telemetry, ALL_TELEMETRY).await), "another reader");
    assert!(denied(ask(of_reader, &[], ALL_TELEMETRY).await), "no token");

    let audit = b.grant_read(&name, grant(&[AUDIT_READ], 0), Vec::new()).await.unwrap();
    assert!(ask(of_reader, &audit, RecordQuery::Audit).await.is_ok());
    assert!(denied(ask(of_reader, &audit, ALL_TELEMETRY).await), "another permission");

    // A host that is not enrolled is no tenant.
    let mut foreign = token_in(&telemetry[0]).unwrap();
    foreign.issuer_id = of_reader;
    let foreign = fabric_control::sign_capability(&reader, &foreign).unwrap();
    assert!(denied(ask(of_reader, &[foreign], ALL_TELEMETRY).await), "a stranger as the tenant");
}

#[tokio::test]
async fn a_reader_passes_on_no_more_than_it_holds() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = &enrolled_pair(dir.path()).await;
    let (of_a, of_b) = (a.identity.host_id, b.identity.host_id);
    record_telemetry(a, of_b).await;
    let third = hex_encode(&[6; 32]);

    let held = b.grant_read("a", grant(&[OTEL_READ], 1), Vec::new()).await.unwrap();
    let passed_on = a.grant_read(&third, grant(&[OTEL_READ], 0), held.clone()).await.unwrap();
    let req = ReadRecordsReq { chain: passed_on, query: ALL_TELEMETRY };
    let read = a.records_for(HostId([6; 32]), req).await.unwrap();
    assert_eq!(events(&read), BTreeSet::from(["b"]), "the records stay those of the tenant");

    let more = a.grant_read(&third, grant(&[OTEL_READ, AUDIT_READ], 0), held).await;
    assert!(matches!(more, Err(FabricError::Denied(_))), "{more:?}");
    let last = b.grant_read("a", grant(&[OTEL_READ], 0), Vec::new()).await.unwrap();
    let further = a.grant_read(&third, grant(&[OTEL_READ], 0), last).await;
    assert!(matches!(further, Err(FabricError::Denied(_))), "{further:?}");
    let not_for_b = b.grant_read(&hex_encode(&of_a.0), grant(&[OTEL_READ], 1), Vec::new()).await.unwrap();
    assert!(b.grant_read(&third, grant(&[OTEL_READ], 0), not_for_b).await.is_err());
    let other = b.grant_read("a", grant(&["ledger.read"], 0), Vec::new()).await;
    assert!(matches!(other, Err(FabricError::InvalidState(_))), "{other:?}");
}

#[test]
fn an_answer_keeps_the_newest_records_that_fit() {
    let size = |record: &str| minicbor::to_vec(record).unwrap().len();
    let records = vec!["old", "newer", "new"];
    let mut room = size("newer") + size("new");
    assert_eq!(newest(records.clone(), &mut room).unwrap(), (vec!["newer", "new"], 1));
    assert_eq!(room, 0);
    // What comes before a record that did not fit is left out too, so the answer has no gap.
    let mut room = size("new") + size("old");
    assert_eq!(newest(records, &mut room).unwrap(), (vec!["new"], 2));
}
