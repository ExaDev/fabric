//! Keys that two hosts agree over X25519MLKEM768 for one use. The frames between hosts are signed but not encrypted, so a secret in one needs such a key.
//!
//! One host makes a key pair for a single answer, and the other completes the exchange with its public key.

use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use rustls::crypto::ActiveKeyExchange;
use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
use zeroize::Zeroizing;

pub type AgreedKey = Zeroizing<[u8; 32]>;

/// The two hosts of a key, which it is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Between {
    /// The host that completes the exchange.
    pub from: HostId,
    /// The host that started it.
    pub to: HostId,
}

/// Starts an exchange, whose public key goes to the other host.
pub fn start() -> FabricResult<Box<dyn ActiveKeyExchange>> {
    X25519MLKEM768.start().map_err(refused)
}

/// Completes the exchange that `public_key` started. Returns the key for `purpose` and the share that the other host needs for [`finish`].
pub fn answer(
    purpose: &str,
    public_key: &[u8],
    between: Between,
) -> FabricResult<(AgreedKey, Vec<u8>)> {
    let exchange = X25519MLKEM768.start_and_complete(public_key).map_err(refused)?;
    let key = derive(purpose, exchange.secret.secret_bytes(), public_key, &exchange.pub_key, between);
    Ok((key, exchange.pub_key))
}

/// The key that [`answer`] of the other host returned with `key_share`.
pub fn finish(
    purpose: &str,
    exchange: Box<dyn ActiveKeyExchange>,
    key_share: &[u8],
    between: Between,
) -> FabricResult<AgreedKey> {
    let public_key = exchange.pub_key().to_vec();
    let secret = exchange.complete(key_share).map_err(refused)?;
    Ok(derive(purpose, secret.secret_bytes(), &public_key, key_share, between))
}

fn refused(error: rustls::Error) -> FabricError {
    FabricError::Denied(format!("key exchange: {error}"))
}

fn derive(
    purpose: &str,
    secret: &[u8],
    public_key: &[u8],
    key_share: &[u8],
    between: Between,
) -> AgreedKey {
    let mut hasher = blake3::Hasher::new_derive_key(purpose);
    // Each part has a length fixed by the key exchange or its type.
    for part in [secret, public_key, key_share, &between.from.0, &between.to.0] {
        hasher.update(part);
    }
    Zeroizing::new(*hasher.finalize().as_bytes())
}
