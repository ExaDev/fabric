//! Secrets sealed under a threshold of hosts (`t_vault` of `n_vault`).
//!
//! A secret is encrypted with a key of its own, and the key is split by Shamir's scheme over GF(2^8), one share for each host. Fewer shares than the threshold say nothing about the key.

use std::fmt;

use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const KEY_BYTES: usize = 32;

/// A secret that opens with [`threshold`](Self::threshold) shares of its key.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SealedSecret {
    #[n(0)]
    pub threshold: u8,
    #[cbor(n(1), with = "minicbor::bytes")]
    nonce: [u8; 12],
    #[cbor(n(2), with = "minicbor::bytes")]
    ciphertext: Vec<u8>,
}

/// One host's share of the key of a [`SealedSecret`].
#[derive(Clone, PartialEq, Eq, Encode, Decode, Zeroize, ZeroizeOnDrop)]
#[cbor(map)]
pub struct KeyShare {
    /// Where the polynomials were evaluated, never 0, which is where the key is.
    #[n(0)]
    index: u8,
    #[cbor(n(1), with = "minicbor::bytes")]
    bytes: [u8; KEY_BYTES],
}

impl fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyShare").field("index", &self.index).finish_non_exhaustive()
    }
}

/// Encrypt `secret` and split its key into `shares` shares, any `threshold` of which open it again.
///
/// `purpose` is what the secret may be used for. It is not stored, and the secret opens only for the same bytes, so a host cannot use it for something else by editing its record.
///
/// # Errors
///
/// [`FabricError::InvalidState`] when the threshold is 0 or above the number of shares.
pub fn seal(
    secret: &[u8],
    purpose: &[u8],
    threshold: u8,
    shares: u8,
) -> FabricResult<(SealedSecret, Vec<KeyShare>)> {
    if threshold == 0 || threshold > shares {
        return Err(FabricError::InvalidState(format!(
            "a secret cannot need {threshold} of {shares} shares"
        )));
    }
    let mut key = Zeroizing::new([0; KEY_BYTES]);
    OsRng.fill_bytes(&mut *key);
    let mut nonce = [0; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key))
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: secret, aad: purpose })
        .map_err(|_| FabricError::InvalidState("a secret is too large to seal".into()))?;

    // Coefficients of one polynomial for each byte of the key, which is the constant term.
    let mut coefficients = vec![key];
    for _ in 1..threshold {
        let mut coefficient = Zeroizing::new([0; KEY_BYTES]);
        OsRng.fill_bytes(&mut *coefficient);
        coefficients.push(coefficient);
    }
    let shares = (1..=shares)
        .map(|index| {
            let mut bytes = [0; KEY_BYTES];
            for coefficient in coefficients.iter().rev() {
                for (byte, term) in bytes.iter_mut().zip(coefficient.iter()) {
                    *byte = multiply(*byte, index) ^ term;
                }
            }
            KeyShare { index, bytes }
        })
        .collect();
    Ok((SealedSecret { threshold, nonce, ciphertext }, shares))
}

impl SealedSecret {
    /// Decrypt the secret, sealed for `purpose`, with the first [`threshold`](Self::threshold) of `shares`.
    ///
    /// # Errors
    ///
    /// [`FabricError::Denied`] when there are too few shares, or when one of them, the ciphertext or `purpose` is not what was sealed.
    pub fn open(&self, purpose: &[u8], shares: &[KeyShare]) -> FabricResult<Zeroizing<Vec<u8>>> {
        let threshold = usize::from(self.threshold);
        let shares = shares.get(..threshold).filter(|shares| !shares.is_empty()).ok_or_else(|| {
            FabricError::Denied(format!("{} of {threshold} shares of a key", shares.len()))
        })?;
        let mut key = Zeroizing::new([0; KEY_BYTES]);
        for share in shares {
            let weight = weight_at_zero(share, shares)?;
            for (byte, value) in key.iter_mut().zip(share.bytes) {
                *byte ^= multiply(value, weight);
            }
        }
        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key))
            .decrypt(
                Nonce::from_slice(&self.nonce),
                Payload { msg: &self.ciphertext, aad: purpose },
            )
            .map(Zeroizing::new)
            .map_err(|_| FabricError::Denied("a sealed secret does not open".into()))
    }
}

/// Lagrange weight of `share` for the value at 0 of the polynomial through `shares`.
fn weight_at_zero(share: &KeyShare, shares: &[KeyShare]) -> FabricResult<u8> {
    let mut weight = 1;
    let mut same = 0;
    for other in shares {
        if other.index == share.index {
            same += 1;
        } else {
            // Subtraction is XOR in this field.
            weight = multiply(weight, multiply(other.index, invert(other.index ^ share.index)));
        }
    }
    if same != 1 || share.index == 0 {
        return Err(FabricError::Denied("shares of a key repeat an index or have none".into()));
    }
    Ok(weight)
}

/// Product in GF(2^8) with the polynomial of AES, in the same steps for every input.
fn multiply(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    for _ in 0..8 {
        product ^= a & (b & 1).wrapping_neg();
        a = (a << 1) ^ (0x1b & (a >> 7).wrapping_neg());
        b >>= 1;
    }
    product
}

/// Inverse in GF(2^8), which is the 254th power.
fn invert(a: u8) -> u8 {
    let mut power = a;
    let mut inverse = 1;
    for _ in 1..8 {
        power = multiply(power, power);
        inverse = multiply(inverse, power);
    }
    inverse
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"made-up credential";
    const PURPOSE: &[u8] = b"route";

    #[test]
    fn every_element_but_zero_has_an_inverse() {
        assert_eq!(multiply(0x57, 0x83), 0xc1, "the example of FIPS 197");
        for a in 1..=u8::MAX {
            assert_eq!(multiply(a, invert(a)), 1, "{a}");
        }
    }

    #[test]
    fn a_threshold_of_any_shares_opens_a_secret_and_fewer_do_not() {
        for (threshold, count) in [(1, 1), (1, 3), (2, 3), (3, 5)] {
            let (sealed, shares) = seal(SECRET, PURPOSE, threshold, count).unwrap();
            let threshold = usize::from(threshold);
            for start in 0..shares.len() {
                let mut chosen = shares.clone();
                chosen.rotate_left(start);
                let opened = sealed.open(PURPOSE, &chosen[..threshold]).unwrap();
                assert_eq!(opened.as_slice(), SECRET);
                let refusal = sealed.open(PURPOSE, &chosen[..threshold - 1]).unwrap_err();
                assert!(matches!(refusal, FabricError::Denied(_)), "{refusal}");
            }
        }
    }

    #[test]
    fn too_few_shares_give_no_key_even_if_the_threshold_is_edited() {
        let (mut sealed, shares) = seal(SECRET, PURPOSE, 3, 3).unwrap();
        sealed.threshold = 2;
        assert!(sealed.open(PURPOSE, &shares).is_err());
        sealed.threshold = 0;
        assert!(sealed.open(PURPOSE, &shares).is_err());
    }

    #[test]
    fn a_secret_opens_only_for_the_purpose_it_was_sealed_for() {
        let (sealed, shares) = seal(SECRET, PURPOSE, 2, 2).unwrap();
        assert!(sealed.open(b"another route", &shares).is_err());
        assert!(!sealed.ciphertext.windows(SECRET.len()).any(|part| part == SECRET));
    }

    #[test]
    fn a_share_counts_once() {
        let (sealed, shares) = seal(SECRET, PURPOSE, 2, 3).unwrap();
        let twice = [shares[0].clone(), shares[0].clone()];
        assert!(sealed.open(PURPOSE, &twice).is_err());
    }

    #[test]
    fn a_threshold_above_the_number_of_shares_is_refused() {
        for (threshold, count) in [(0, 0), (0, 1), (3, 2)] {
            assert!(seal(SECRET, PURPOSE, threshold, count).is_err());
        }
    }

    #[test]
    fn the_debug_form_of_a_share_hides_it() {
        let share = KeyShare { index: 7, bytes: [201; KEY_BYTES] };
        assert_eq!(format!("{share:?}"), "KeyShare { index: 7, .. }");
    }
}
