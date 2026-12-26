//! TLS of the egress gateway and of public ingress.

use std::sync::Arc;

use fabric_traits::{FabricError, FabricResult};
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};

/// TLS 1.2 or 1.3 to a server that has a certificate from one of `roots`.
pub(crate) fn client_config(roots: RootCertStore) -> FabricResult<ClientConfig> {
    // The provider is named, because the default one of the process is what another library chose, or none.
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| FabricError::InvalidState(format!("TLS versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}
