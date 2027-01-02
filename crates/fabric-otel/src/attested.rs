//! Export of telemetry to a collector that attested itself, over mutual TLS 1.3.
//!
//! Both ends present a self-signed certificate, and each knows the other by the fingerprint of it. The session keys come from the key exchange of TLS 1.3. The attestation of the collector signs the fingerprint of its certificate, so the attested environment that has the secret key of the certificate is the one that reads the telemetry.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use fabric_schema::cose::CoseSign1Envelope;
use fabric_traits::{ExplainQuerySource, FabricError, FabricResult};
use minicbor::{Decode, Encode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::version::TLS13;
use rustls::{
    AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig,
    SignatureScheme,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::{OtelRingStore, TelemetryEntry};

/// The name in the certificates, which neither end checks.
const CERTIFICATE_NAME: &str = "otlp.fabric.invalid";

/// The largest frame that either end reads.
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// What a collector answers to a batch that it kept.
const ACCEPTED: &[u8] = b"OK";

/// The certificate of one end and its secret key.
pub struct OtlpIdentity {
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

impl std::fmt::Debug for OtlpIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtlpIdentity").field("fingerprint", &self.fingerprint()).finish_non_exhaustive()
    }
}

impl OtlpIdentity {
    /// A new random key with a certificate for it.
    pub fn generate() -> FabricResult<Self> {
        let made = rcgen::generate_simple_self_signed([CERTIFICATE_NAME.to_owned()])
            .map_err(|e| FabricError::InvalidState(format!("make an OTLP certificate: {e}")))?;
        let key = PrivateKeyDer::try_from(made.signing_key.serialize_der())
            .map_err(|e| FabricError::InvalidState(format!("make an OTLP key: {e}")))?;
        Ok(Self { certificate: made.cert.der().clone(), key })
    }

    /// What the other end knows this one by.
    pub fn fingerprint(&self) -> [u8; 32] {
        fingerprint(&self.certificate)
    }
}

fn fingerprint(certificate: &CertificateDer<'_>) -> [u8; 32] {
    *blake3::hash(certificate).as_bytes()
}

/// Accepts the certificates with these fingerprints. The handshake proves that the other end has the secret key.
#[derive(Debug)]
struct KnownCertificates {
    fingerprints: BTreeSet<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl KnownCertificates {
    fn check(&self, certificate: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        if self.fingerprints.contains(&fingerprint(certificate)) {
            Ok(())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    fn check_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, certificate, signature, algorithms)
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The answer to a signature of TLS 1.2, which neither end offers.
fn only_tls13() -> rustls::Error {
    rustls::Error::General("only TLS 1.3 is offered".into())
}

impl ServerCertVerifier for KnownCertificates {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity).map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(only_tls13())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.check_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

impl ClientCertVerifier for KnownCertificates {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity).map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(only_tls13())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.check_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

fn unusable(error: rustls::Error) -> FabricError {
    FabricError::InvalidState(format!("OTLP TLS configuration: {error}"))
}

fn server_config(identity: &OtlpIdentity, clients: BTreeSet<[u8; 32]>) -> FabricResult<ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let known = Arc::new(KnownCertificates { fingerprints: clients, provider: Arc::clone(&provider) });
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(unusable)?
        .with_client_cert_verifier(known)
        .with_single_cert(vec![identity.certificate.clone()], identity.key.clone_key())
        .map_err(unusable)
}

fn client_config(identity: &OtlpIdentity, collector: [u8; 32]) -> FabricResult<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let known = KnownCertificates { fingerprints: BTreeSet::from([collector]), provider: Arc::clone(&provider) };
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(unusable)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(known))
        .with_client_auth_cert(vec![identity.certificate.clone()], identity.key.clone_key())
        .map_err(unusable)
}

/// `Denied` when either end refused the certificate of the other, else `Transport`.
fn failed(what: &str, error: std::io::Error) -> FabricError {
    let refused = matches!(
        error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()),
        Some(
            rustls::Error::InvalidCertificate(_)
                | rustls::Error::AlertReceived(
                    AlertDescription::BadCertificate
                        | AlertDescription::AccessDenied
                        | AlertDescription::DecryptError
                        | AlertDescription::CertificateRequired
                )
        )
    );
    if refused {
        FabricError::Denied(format!("{what}: {error}"))
    } else {
        FabricError::Transport(format!("{what}: {error}"))
    }
}

async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, bytes: &[u8]) -> FabricResult<()> {
    let length = u32::try_from(bytes.len())
        .map_err(|_| FabricError::InvalidState("OTLP frame exceeds u32".into()))?;
    w.write_all(&length.to_be_bytes()).await.map_err(|e| failed("write OTLP frame length", e))?;
    w.write_all(bytes).await.map_err(|e| failed("write OTLP frame", e))?;
    w.flush().await.map_err(|e| failed("flush OTLP frame", e))
}

async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> FabricResult<Vec<u8>> {
    let mut header = [0u8; 4];
    r.read_exact(&mut header).await.map_err(|e| failed("read OTLP frame length", e))?;
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_FRAME_BYTES {
        return Err(FabricError::InvalidState(format!(
            "OTLP frame length {length} exceeds {MAX_FRAME_BYTES} bytes"
        )));
    }
    let mut frame = vec![0u8; length];
    r.read_exact(&mut frame).await.map_err(|e| failed("read OTLP frame", e))?;
    Ok(frame)
}

/// Which collector may receive telemetry.
#[derive(Debug, Clone)]
pub struct AttestedOtlpExporter {
    /// The key that signs the attestations of collectors.
    pub collector_vk: ed25519_dalek::VerifyingKey,
    /// The fingerprint of the certificate of the collector.
    pub expected_tee_fingerprint: [u8; 32],
    /// Whether the collector must be attested.
    pub strict_cvm_mode: bool,
}

impl AttestedOtlpExporter {
    /// What the signature of an attestation is bound to besides its payload, which is the fingerprint of the certificate of the collector.
    pub const AAD: &'static [u8] = b"fabric/otel/collector-mtls/v1";

    /// How many records of `store`, at most `max_records`, the collector with the certificate `presented_fingerprint` may have.
    ///
    /// Fails with `Denied` for another certificate than the expected one and, in strict mode, without an attestation of this certificate.
    pub async fn export_attested_batch(
        &self,
        store: &OtelRingStore,
        max_records: usize,
        collector_attestation: Option<&CoseSign1Envelope>,
        presented_fingerprint: [u8; 32],
    ) -> FabricResult<usize> {
        if presented_fingerprint != self.expected_tee_fingerprint {
            return Err(FabricError::Denied("OTLP collector certificate fingerprint mismatch".into()));
        }
        if self.strict_cvm_mode {
            let envelope = collector_attestation.ok_or_else(|| {
                FabricError::Denied(
                    "strict CVM OTLP export blocked: missing collector COSE_Sign1 attestation".into(),
                )
            })?;
            envelope.verify_ed25519(&self.collector_vk, Self::AAD)?;
            if envelope.payload != presented_fingerprint {
                return Err(FabricError::Denied(
                    "the attestation of the OTLP collector is for another certificate".into(),
                ));
            }
        }
        store.export_batch_qos_p4(max_records).await
    }
}

/// What a collector sends first on a connection.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct CollectorHello {
    #[n(0)]
    attestation: Option<CoseSign1Envelope>,
}

/// A collector that receives telemetry from the clients that it knows.
pub struct AttestedOtlpMtlsServer {
    local_addr: SocketAddr,
    received: Arc<Mutex<Vec<TelemetryEntry>>>,
    task: tokio::task::JoinHandle<()>,
}

impl AttestedOtlpMtlsServer {
    /// Listen on a free port of the loopback interface. `attestation` signs the fingerprint of `identity`, and `clients` are the fingerprints of the clients that may send.
    pub async fn start(
        identity: &OtlpIdentity,
        attestation: Option<CoseSign1Envelope>,
        clients: BTreeSet<[u8; 32]>,
    ) -> FabricResult<Self> {
        let acceptor = TlsAcceptor::from(Arc::new(server_config(identity, clients)?));
        let hello: Arc<[u8]> = minicbor::to_vec(CollectorHello { attestation })
            .map_err(|e| FabricError::InvalidState(format!("encode OTLP hello: {e}")))?
            .into();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| FabricError::Transport(format!("bind OTLP mTLS server: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("OTLP server local_addr: {e}")))?;
        let received = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&received);
        let task = tokio::spawn(async move {
            // Connections end with the server.
            let mut connections = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                while connections.try_join_next().is_some() {}
                let (acceptor, hello, kept) = (acceptor.clone(), Arc::clone(&hello), Arc::clone(&kept));
                connections.spawn(async move { receive(&acceptor, stream, &hello, &kept).await });
            }
        });
        Ok(Self { local_addr, received, task })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn received_entries(&self) -> Vec<TelemetryEntry> {
        self.received.lock().await.clone()
    }
}

impl Drop for AttestedOtlpMtlsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Receive the batch of one connection. The client learns of a failure when the connection ends without an answer.
async fn receive(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    hello: &[u8],
    kept: &Mutex<Vec<TelemetryEntry>>,
) -> FabricResult<()> {
    let mut stream = acceptor.accept(stream).await.map_err(|e| failed("accept OTLP client", e))?;
    write_frame(&mut stream, hello).await?;
    let batch = read_frame(&mut stream).await?;
    let records: Vec<TelemetryEntry> = minicbor::decode(&batch)
        .map_err(|e| FabricError::InvalidState(format!("decode OTLP batch: {e}")))?;
    kept.lock().await.extend(records);
    write_frame(&mut stream, ACCEPTED).await?;
    stream.shutdown().await.map_err(|e| failed("close OTLP connection", e))
}

/// Sends telemetry to the collector that [`AttestedOtlpExporter`] allows.
#[derive(Debug, Clone)]
pub struct AttestedOtlpMtlsClient {
    pub exporter: AttestedOtlpExporter,
    /// What the collector knows this client by.
    pub identity: Arc<OtlpIdentity>,
}

impl AttestedOtlpMtlsClient {
    /// Send at most `max_records` records of `store` to the collector at `server_addr`, and return how many it kept.
    ///
    /// No record is sent before the collector is found to be the allowed one. Fails with `Denied` when it is not, or when it does not know this client.
    pub async fn export_from_store(
        &self,
        server_addr: SocketAddr,
        store: &OtelRingStore,
        max_records: usize,
    ) -> FabricResult<usize> {
        let collector = self.exporter.expected_tee_fingerprint;
        let connector = TlsConnector::from(Arc::new(client_config(&self.identity, collector)?));
        let name = ServerName::try_from(CERTIFICATE_NAME)
            .map_err(|e| FabricError::InvalidState(format!("OTLP server name: {e}")))?;
        let stream = TcpStream::connect(server_addr)
            .await
            .map_err(|e| FabricError::Transport(format!("connect OTLP mTLS server: {e}")))?;
        let mut stream =
            connector.connect(name, stream).await.map_err(|e| failed("connect OTLP mTLS server", e))?;
        let hello: CollectorHello = minicbor::decode(&read_frame(&mut stream).await?)
            .map_err(|e| FabricError::InvalidState(format!("decode OTLP hello: {e}")))?;

        // The handshake accepted no certificate but the expected one.
        let allowed = self
            .exporter
            .export_attested_batch(store, max_records, hello.attestation.as_ref(), collector)
            .await?;

        let mut records = store.entries().await?;
        records.truncate(allowed);
        let batch = minicbor::to_vec(&records)
            .map_err(|e| FabricError::InvalidState(format!("encode OTLP records: {e}")))?;
        write_frame(&mut stream, &batch).await?;
        let answer = read_frame(&mut stream).await?;
        if answer != ACCEPTED {
            return Err(FabricError::Denied("the OTLP collector refused the batch".into()));
        }
        Ok(records.len())
    }
}

#[cfg(test)]
mod tests;
