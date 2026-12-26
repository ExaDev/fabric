//! Messages that only their receiver can read, over channels that others read too.
//!
//! The receiver makes a [`MessageKey`] for a single message and gives its public half to the sender in something that it signs. The key exchange is X25519MLKEM768.

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use rustls::crypto::ActiveKeyExchange;
use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
use zeroize::Zeroizing;

/// What the key of a message is derived for.
const MESSAGE_KEY: &str = "fabric-control sealed message v1";

/// The two hosts of a message, which it is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Between {
    pub from: HostId,
    pub to: HostId,
}

/// The secret half of a key that opens one message.
pub struct MessageKey(Box<dyn ActiveKeyExchange>);

impl fmt::Debug for MessageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MessageKey")
    }
}

impl MessageKey {
    /// A new random key.
    pub fn new() -> FabricResult<Self> {
        X25519MLKEM768.start().map(Self).map_err(refused)
    }

    /// What the sender encrypts with.
    pub fn public_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    /// Decrypt `message`. Fails with `Denied` when it was not encrypted for this key and these hosts.
    pub fn open(self, message: &EncryptedMessage, between: Between) -> FabricResult<Zeroizing<Vec<u8>>> {
        let public_key = self.0.pub_key().to_vec();
        let secret = self.0.complete(&message.key_share).map_err(refused)?;
        cipher(secret.secret_bytes(), &public_key, &message.key_share, between)
            .decrypt(&Nonce::default(), Payload::from(&*message.ciphertext))
            .map(Zeroizing::new)
            .map_err(|_| FabricError::Denied("a message was not encrypted for this host".into()))
    }
}

/// Bytes that only the holder of one [`MessageKey`] can read.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct EncryptedMessage {
    #[cbor(n(0), with = "minicbor::bytes")]
    key_share: Vec<u8>,
    #[cbor(n(1), with = "minicbor::bytes")]
    ciphertext: Vec<u8>,
}

impl EncryptedMessage {
    /// Encrypt `message` to the [`MessageKey`] that `public_key` is of. Fails with `Denied` when it is no such key.
    pub fn new(public_key: &[u8], between: Between, message: &[u8]) -> FabricResult<Self> {
        let exchange = X25519MLKEM768.start_and_complete(public_key).map_err(refused)?;
        let ciphertext = cipher(exchange.secret.secret_bytes(), public_key, &exchange.pub_key, between)
            .encrypt(&Nonce::default(), Payload::from(message))
            .map_err(|_| FabricError::InvalidState("a message is too large to encrypt".into()))?;
        Ok(Self { key_share: exchange.pub_key, ciphertext })
    }
}

fn refused(error: rustls::Error) -> FabricError {
    FabricError::Denied(format!("key exchange: {error}"))
}

/// The cipher for one message, whose nonce can therefore be constant.
fn cipher(secret: &[u8], public_key: &[u8], key_share: &[u8], between: Between) -> Aes256Gcm {
    let mut hasher = blake3::Hasher::new_derive_key(MESSAGE_KEY);
    // Each part has a length fixed by the key exchange or its type.
    for part in [secret, public_key, key_share, &between.from.0, &between.to.0] {
        hasher.update(part);
    }
    let key = Zeroizing::new(*hasher.finalize().as_bytes());
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_opens_only_with_its_key_and_between_the_hosts_it_was_made_for() {
        let [from, to] = [HostId([1; 32]), HostId([2; 32])];
        let open = |own: bool, between| {
            let keys = [MessageKey::new().unwrap(), MessageKey::new().unwrap()];
            let message = EncryptedMessage::new(keys[0].public_key(), Between { from, to }, b"share").unwrap();
            assert!(!message.ciphertext.windows(5).any(|part| part == b"share"));
            let [key, other] = keys;
            let opener = if own { key } else { other };
            opener.open(&message, between)
        };
        assert_eq!(open(true, Between { from, to }).unwrap().as_slice(), b"share");
        assert!(open(true, Between { from: to, to: from }).is_err());
        assert!(open(false, Between { from, to }).is_err());
    }
}
