use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use fabric_schema::identity::HostId;
use fabric_schema::otel::OtelSignalKind;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use super::*;

const SECRET_EVENT: &str = "only-for-the-collector";

fn attestor() -> SigningKey {
    SigningKey::from_bytes(&[0x31; 32])
}

fn attest(fingerprint: [u8; 32], signer: &SigningKey) -> CoseSign1Envelope {
    let id = HostId(signer.verifying_key().to_bytes());
    CoseSign1Envelope::sign_ed25519(signer, id, None, fingerprint.to_vec(), AttestedOtlpExporter::AAD).unwrap()
}

async fn store(dir: &std::path::Path) -> OtelRingStore {
    let store = OtelRingStore::open(dir, 16).unwrap();
    store
        .record_structured(OtelSignalKind::Traces, None, None, "guest", SECRET_EVENT, false, BTreeMap::new())
        .await
        .unwrap();
    store
}

fn client(collector: [u8; 32]) -> AttestedOtlpMtlsClient {
    AttestedOtlpMtlsClient {
        exporter: AttestedOtlpExporter {
            collector_vk: attestor().verifying_key(),
            expected_tee_fingerprint: collector,
            strict_cvm_mode: true,
        },
        identity: Arc::new(OtlpIdentity::generate().unwrap()),
    }
}

/// A relay to `target` that keeps the bytes of its one connection, in both directions.
async fn relay(target: SocketAddr) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = tokio::spawn(async move {
        let (mut near, _) = listener.accept().await.unwrap();
        let mut far = TcpStream::connect(target).await.unwrap();
        let (mut out, mut back) = (vec![0u8; 4096], vec![0u8; 4096]);
        let mut seen = Vec::new();
        loop {
            tokio::select! {
                read = near.read(&mut out) => match read {
                    Ok(n) if n > 0 => {
                        seen.extend_from_slice(&out[..n]);
                        if far.write_all(&out[..n]).await.is_err() { return seen; }
                    }
                    _ => return seen,
                },
                read = far.read(&mut back) => match read {
                    Ok(n) if n > 0 => {
                        seen.extend_from_slice(&back[..n]);
                        if near.write_all(&back[..n]).await.is_err() { return seen; }
                    }
                    _ => return seen,
                },
            }
        }
    });
    (address, seen)
}

#[tokio::test]
async fn telemetry_reaches_the_attested_collector_and_nobody_on_the_way() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path()).await;
    let identity = OtlpIdentity::generate().unwrap();
    let client = client(identity.fingerprint());
    let clients = BTreeSet::from([client.identity.fingerprint()]);
    let attestation = attest(identity.fingerprint(), &attestor());
    let collector = AttestedOtlpMtlsServer::start(&identity, Some(attestation), clients).await.unwrap();

    let (address, seen) = relay(collector.local_addr()).await;
    assert_eq!(client.export_from_store(address, &store, 10).await.unwrap(), 1);
    assert_eq!(collector.received_entries().await[0].event, SECRET_EVENT);
    let seen = seen.await.unwrap();
    assert!(!seen.is_empty());
    assert!(!seen.windows(SECRET_EVENT.len()).any(|bytes| bytes == SECRET_EVENT.as_bytes()));
}

#[tokio::test]
async fn a_collector_without_its_own_attestation_receives_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path()).await;
    let identity = OtlpIdentity::generate().unwrap();
    let other = OtlpIdentity::generate().unwrap().fingerprint();
    let client = client(identity.fingerprint());
    for (what, attestation) in [
        ("none", None),
        ("of another certificate", Some(attest(other, &attestor()))),
        ("by another signer", Some(attest(identity.fingerprint(), &SigningKey::from_bytes(&[0x32; 32])))),
    ] {
        let clients = BTreeSet::from([client.identity.fingerprint()]);
        let collector = AttestedOtlpMtlsServer::start(&identity, attestation, clients).await.unwrap();
        let sent = client.export_from_store(collector.local_addr(), &store, 10).await;
        assert!(sent.is_err(), "{what}: {sent:?}");
        assert!(collector.received_entries().await.is_empty(), "{what}");
    }
}

#[tokio::test]
async fn neither_end_accepts_a_certificate_that_it_does_not_know() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path()).await;
    let identity = OtlpIdentity::generate().unwrap();
    let known = client(identity.fingerprint());
    let clients = BTreeSet::from([known.identity.fingerprint()]);
    let attestation = attest(identity.fingerprint(), &attestor());
    let collector = AttestedOtlpMtlsServer::start(&identity, Some(attestation), clients).await.unwrap();

    let unknown = client(identity.fingerprint());
    let other = OtlpIdentity::generate().unwrap().fingerprint();
    let mut elsewhere = known.clone();
    elsewhere.exporter.expected_tee_fingerprint = other;
    for (what, client) in [("client", unknown), ("collector", elsewhere)] {
        let sent = client.export_from_store(collector.local_addr(), &store, 10).await;
        assert!(matches!(sent, Err(FabricError::Denied(_))), "{what}: {sent:?}");
    }
    assert!(collector.received_entries().await.is_empty());
    assert_eq!(known.export_from_store(collector.local_addr(), &store, 10).await.unwrap(), 1);
}

/// Presents a certificate with the key of another one.
#[derive(Debug)]
struct Borrowed(Arc<CertifiedKey>);

impl ResolvesServerCert for Borrowed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[tokio::test]
async fn a_certificate_is_of_no_use_without_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path()).await;
    let identity = OtlpIdentity::generate().unwrap();
    let client = client(identity.fingerprint());
    let own = OtlpIdentity::generate().unwrap();
    let mut config = server_config(&own, BTreeSet::from([client.identity.fingerprint()])).unwrap();
    let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&own.key).unwrap();
    config.cert_resolver =
        Arc::new(Borrowed(Arc::new(CertifiedKey::new(vec![identity.certificate.clone()], key))));
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        acceptor.accept(stream).await.is_ok()
    });
    let sent = client.export_from_store(address, &store, 10).await;
    assert!(matches!(sent, Err(FabricError::Denied(_))), "{sent:?}");
    assert!(!accepted.await.unwrap());
}
