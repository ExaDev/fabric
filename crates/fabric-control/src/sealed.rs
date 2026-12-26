//! Messages that only their receiver can read, over channels that others read too.
//!
//! The receiver makes a [`MessageKey`] for a single message and gives its public half to the sender in something that it signs. The key exchange is X25519MLKEM768.

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use rustls::crypto::ActiveKeyExchange;
use zeroize::Zeroizing;

use crate::key_agreement::{self, AgreedKey};

pub use crate::key_agreement::Between;

/// What the key of a message is derived for.
const MESSAGE_KEY: &str = "fabric-control sealed message v1";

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
        key_agreement::start().map(Self)
    }

    /// What the sender encrypts with.
    pub fn public_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    /// Decrypt `message`. Fails with `Denied` when it was not encrypted for this key and these hosts.
    pub fn open(self, message: &EncryptedMessage, between: Between) -> FabricResult<Zeroizing<Vec<u8>>> {
        let key = key_agreement::finish(MESSAGE_KEY, self.0, &message.key_share, between)?;
        cipher(&key)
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
        let (key, key_share) = key_agreement::answer(MESSAGE_KEY, public_key, between)?;
        let ciphertext = cipher(&key)
            .encrypt(&Nonce::default(), Payload::from(message))
            .map_err(|_| FabricError::InvalidState("a message is too large to encrypt".into()))?;
        Ok(Self { key_share, ciphertext })
    }
}

/// The cipher for one message, whose nonce can therefore be constant.
fn cipher(key: &AgreedKey) -> Aes256Gcm {
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&**key))
}

#[cfg(test)]
mod tests {
    use fabric_schema::identity::HostId;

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
