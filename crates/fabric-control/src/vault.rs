//! Threshold secrets: `threshold` of the holders of a vault recover its secret together, and fewer learn nothing about it (`t_vault`, Architecture Section 6.6).
//!
//! The key of a stolen machine still opens the share that the machine holds. After [`ControlQuorum::revoke_machine`], [`ControlQuorum::reshare_after_revocation`] therefore starts a new sharing of every vault that the machine held a share of:
//!
//! 1. Each of `threshold` holders that are left deals its own share out to all recipients ([`VaultShare::deal`]), so the secret itself is never in one place.
//! 2. Each recipient checks its sub-shares against what the dealers committed to and combines them into its new share ([`VaultReshare::receive`]).
//! 3. Once at least `threshold` recipients hold a new share, [`ControlQuorum::finish_reshare`] puts the new sharing in the place of the old one, whose holders then delete their shares ([`VaultShare::purge`]).
//!
//! Shares of two sharings do not combine, so the share of the revoked machine is of no use once fewer than `threshold` old ones exist. The secret stays the same.
//!
//! The scheme is Feldman's verifiable secret sharing over the prime-order group of edwards25519, with the arithmetic of `curve25519-dalek`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use zeroize::Zeroizing;

use crate::ControlQuorum;
use crate::machine_ownership::MachineOwnershipRegistry;

/// External AAD that the signature of a [`VaultStatement`] covers.
pub const VAULT_STATEMENT_AAD: &[u8] = b"fabric/vault/statement/v1";

/// Content type of an envelope whose payload is a [`VaultStatement`].
pub const VAULT_STATEMENT_CONTENT_TYPE: &str = "application/fabric-vault-statement+cbor";

/// `epoch` of the first sharing of a vault.
const FIRST_EPOCH: u64 = 1;

/// Room for a share or a sub-share in CBOR: a map of at most five fields, none of them longer than a 32-byte string with its header and key. A buffer that never grows leaves no copy behind.
const SECRET_CBOR_LEN: usize = 1 + 5 * (1 + 2 + 32);

fn denied<T>(reason: impl Into<String>) -> FabricResult<T> {
    Err(FabricError::Denied(format!("vault: {}", reason.into())))
}

fn invalid(reason: impl fmt::Display) -> FabricError {
    FabricError::InvalidState(format!("vault: {reason}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct VaultId(#[cbor(with = "minicbor::bytes")] pub [u8; 16]);

impl VaultId {
    /// An id that no other vault has.
    pub fn random() -> FabricResult<Self> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|e| invalid(format!("no randomness for an id: {e}")))?;
        Ok(Self(bytes))
    }
}

/// A point that commits to one coefficient of a polynomial, in its compressed form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(transparent)]
pub struct Commitment(#[cbor(with = "minicbor::bytes")] pub [u8; 32]);

impl Commitment {
    fn of(point: &EdwardsPoint) -> Self {
        Self(point.compress().to_bytes())
    }

    /// The point, which has to be in the group that the base point generates.
    fn point(&self) -> FabricResult<EdwardsPoint> {
        CompressedEdwardsY(self.0)
            .decompress()
            .filter(EdwardsPoint::is_torsion_free)
            .ok_or_else(|| invalid("a commitment is not a point of the group"))
    }
}

/// A secret scalar. It is overwritten when it is dropped, and `Debug` does not show it.
struct Secret(Zeroizing<Scalar>);

impl Secret {
    fn random() -> FabricResult<Self> {
        let mut wide = Zeroizing::new([0; 64]);
        getrandom::fill(wide.as_mut())
            .map_err(|e| invalid(format!("no randomness for a secret: {e}")))?;
        Ok(Self(Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide))))
    }

    fn commitment(&self) -> EdwardsPoint {
        EdwardsPoint::mul_base(&self.0)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret")
    }
}

impl<C> Encode<C> for Secret {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut minicbor::Encoder<W>,
        _: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.bytes(self.0.as_bytes())?.ok()
    }
}

impl<'b, C> Decode<'b, C> for Secret {
    fn decode(d: &mut minicbor::Decoder<'b>, _: &mut C) -> Result<Self, minicbor::decode::Error> {
        let bytes = d.bytes()?;
        let scalar = <[u8; 32]>::try_from(bytes)
            .ok()
            .and_then(|bytes| Option::from(Scalar::from_canonical_bytes(bytes)))
            .ok_or_else(|| minicbor::decode::Error::message("not a canonical scalar"))?;
        Ok(Self(Zeroizing::new(scalar)))
    }
}

/// Encode something that holds a [`Secret`], of at most [`SECRET_CBOR_LEN`] bytes.
fn secret_cbor(value: &impl Encode<()>) -> FabricResult<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(SECRET_CBOR_LEN));
    minicbor::encode(value, &mut *bytes).map_err(invalid)?;
    Ok(bytes)
}

/// Where the polynomials of a vault are evaluated for the share of `host`. It follows from the identity of the host, so no two hosts have to agree on a number.
fn point_of(host: &HostId) -> Scalar {
    let mut wide = [0; 64];
    blake3::Hasher::new_derive_key("fabric vault share point v1")
        .update(&host.0)
        .finalize_xof()
        .fill(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// The factor that the share at the point of `host` has when the shares of `hosts` interpolate the value at zero.
fn weight_of(host: &HostId, hosts: &[HostId]) -> Scalar {
    let own = point_of(host);
    let (top, bottom) = hosts
        .iter()
        .filter(|other| *other != host)
        .map(point_of)
        .fold((Scalar::ONE, Scalar::ONE), |(top, bottom), x| (top * x, bottom * (x - own)));
    top * bottom.invert()
}

/// What the committed polynomial commits to at the point of `host`.
fn committed_at(commitments: &[Commitment], host: &HostId) -> FabricResult<EdwardsPoint> {
    let x = point_of(host);
    commitments.iter().rev().try_fold(EdwardsPoint::identity(), |sum, commitment| {
        Ok(sum * x + commitment.point()?)
    })
}

/// A random polynomial of `threshold` coefficients with `secret` as its value at zero.
struct Polynomial(Vec<Secret>);

impl Polynomial {
    fn new(secret: &Scalar, threshold: u16) -> FabricResult<Self> {
        let mut coefficients = Vec::with_capacity(usize::from(threshold));
        coefficients.push(Secret(Zeroizing::new(*secret)));
        for _ in 1..threshold {
            coefficients.push(Secret::random()?);
        }
        Ok(Self(coefficients))
    }

    fn commitments(&self) -> Vec<Commitment> {
        self.0.iter().map(|secret| Commitment::of(&secret.commitment())).collect()
    }

    fn at(&self, host: &HostId) -> Secret {
        let x = point_of(host);
        let mut sum = Zeroizing::new(Scalar::ZERO);
        for coefficient in self.0.iter().rev() {
            *sum = *sum * x + *coefficient.0;
        }
        Secret(sum)
    }
}

/// The public part of one sharing of the secret of a vault.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct VaultSharing {
    #[n(1)]
    pub vault_id: VaultId,
    /// Greater for each later sharing of the vault that anyone starts.
    #[n(2)]
    pub epoch: u64,
    /// Commitments to the coefficients of the polynomial that the shares lie on, the secret itself first. There are as many as shares are needed.
    #[n(3)]
    pub commitments: Vec<Commitment>,
}

impl VaultSharing {
    /// How many holders recover the secret together.
    pub fn threshold(&self) -> usize {
        self.commitments.len()
    }

    /// Fail with `Denied` unless `share` is of this sharing and lies on the committed polynomial.
    pub fn check(&self, share: &VaultShare) -> FabricResult<()> {
        if (share.vault_id, share.epoch) != (self.vault_id, self.epoch) {
            return denied("a share is of another sharing");
        }
        if share.value.commitment() != committed_at(&self.commitments, &share.holder)? {
            return denied("a share does not match the commitments of its sharing");
        }
        Ok(())
    }
}

/// The share that one host holds in one sharing.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
pub struct VaultShare {
    #[n(1)]
    vault_id: VaultId,
    #[n(2)]
    epoch: u64,
    #[n(3)]
    holder: HostId,
    #[n(4)]
    value: Secret,
}

/// What one dealer gives one recipient of a reshare. Only the recipient may read it.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
pub struct VaultSubShare {
    #[n(1)]
    vault_id: VaultId,
    #[n(2)]
    epoch: u64,
    #[n(3)]
    dealer: HostId,
    #[n(4)]
    recipient: HostId,
    #[n(5)]
    value: Secret,
}

impl VaultSubShare {
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn dealer(&self) -> HostId {
        self.dealer
    }

    pub fn recipient(&self) -> HostId {
        self.recipient
    }

    /// The form that goes to the recipient, over a channel that nobody else reads.
    pub fn to_cbor(&self) -> FabricResult<Zeroizing<Vec<u8>>> {
        secret_cbor(self)
    }

    /// Read what [`Self::to_cbor`] wrote.
    pub fn from_cbor(bytes: &[u8]) -> FabricResult<Self> {
        minicbor::decode(bytes).map_err(invalid)
    }
}

/// What a host states about a sharing of a vault, exchanged as a `COSE_Sign1` envelope that the host signs.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct VaultStatement {
    #[n(1)]
    pub vault_id: VaultId,
    #[n(2)]
    pub epoch: u64,
    #[n(3)]
    pub host: HostId,
    #[n(4)]
    pub event: VaultEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub enum VaultEvent {
    /// The host has dealt its share of the present sharing out for the one of `epoch`, on a polynomial with these commitments.
    #[n(0)]
    Dealt {
        #[n(1)]
        commitments: Vec<Commitment>,
    },
    /// The host has stored its share of the sharing of `epoch`.
    #[n(1)]
    Holds,
    /// The host has deleted its share of the sharing of `epoch`, or never had one.
    #[n(2)]
    Purged,
}

impl VaultStatement {
    fn sign(&self, host_key: &SigningKey) -> FabricResult<CoseSign1Envelope> {
        if host_key.verifying_key().to_bytes() != self.host.0 {
            return denied("the key is not that of the host that states it");
        }
        let payload = minicbor::to_vec(self).map_err(invalid)?;
        let content_type = Some(VAULT_STATEMENT_CONTENT_TYPE);
        Ok(CoseSign1Envelope::sign_ed25519(host_key, self.host, content_type, payload, VAULT_STATEMENT_AAD)?)
    }

    /// The statement in `envelope`, which the host that it names has to have signed.
    fn verify(envelope: &CoseSign1Envelope) -> FabricResult<Self> {
        let statement: Self = minicbor::decode(&envelope.payload).map_err(invalid)?;
        let host_key = VerifyingKey::from_bytes(&statement.host.0).map_err(invalid)?;
        envelope.verify_ed25519(&host_key, VAULT_STATEMENT_AAD)?;
        Ok(statement)
    }

    /// The statement of a host that it has no share of the sharing of `epoch`. A host that never got one makes it for [`VaultRegistry::due_purges`]; one that has a share calls [`VaultShare::purge`].
    pub fn purged(vault_id: VaultId, epoch: u64, host_key: &SigningKey) -> FabricResult<CoseSign1Envelope> {
        let host = HostId(host_key.verifying_key().to_bytes());
        Self { vault_id, epoch, host, event: VaultEvent::Purged }.sign(host_key)
    }
}

impl VaultShare {
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn holder(&self) -> HostId {
        self.holder
    }

    /// The form that the holder stores where only it can read it.
    pub fn to_cbor(&self) -> FabricResult<Zeroizing<Vec<u8>>> {
        secret_cbor(self)
    }

    /// Read what [`Self::to_cbor`] wrote.
    pub fn from_cbor(bytes: &[u8]) -> FabricResult<Self> {
        minicbor::decode(bytes).map_err(invalid)
    }

    /// Deal this share out to the recipients of `reshare`. Returns the signed statement for [`ControlQuorum::record_vault_statement`] and one sub-share for each recipient.
    ///
    /// Whoever gets the sub-shares of `threshold` dealers can recover the secret, so the caller has to have `reshare` from the control quorum. It sends the sub-shares only once the quorum has recorded the statement, because the quorum does not expect shares of a reshare that is given up before enough dealers are recorded. Every call deals on a new polynomial, so the sub-shares of one call do not go with the statement of another. Fails with `Denied` when the holder is not a dealer of `reshare`.
    pub fn deal(
        &self,
        reshare: &VaultReshare,
        host_key: &SigningKey,
    ) -> FabricResult<(CoseSign1Envelope, Vec<VaultSubShare>)> {
        if (self.vault_id, self.epoch) != (reshare.vault_id, reshare.from_epoch) {
            return denied("the share is not of the sharing that is dealt out");
        }
        if !reshare.dealers.contains(&self.holder) {
            return denied("the holder does not deal in this reshare");
        }
        let polynomial = Polynomial::new(&self.value.0, reshare.threshold)?;
        let statement = VaultStatement {
            vault_id: self.vault_id,
            epoch: reshare.epoch,
            host: self.holder,
            event: VaultEvent::Dealt { commitments: polynomial.commitments() },
        };
        let sub_shares = reshare
            .recipients
            .iter()
            .map(|recipient| VaultSubShare {
                vault_id: self.vault_id,
                epoch: reshare.epoch,
                dealer: self.holder,
                recipient: *recipient,
                value: polynomial.at(recipient),
            })
            .collect();
        Ok((statement.sign(host_key)?, sub_shares))
    }

    /// The signed statement that the holder has stored this share. The holder makes it only once the share would survive a restart.
    pub fn receipt(&self, host_key: &SigningKey) -> FabricResult<CoseSign1Envelope> {
        VaultStatement {
            vault_id: self.vault_id,
            epoch: self.epoch,
            host: self.holder,
            event: VaultEvent::Holds,
        }
        .sign(host_key)
    }

    /// Overwrite this share in memory and return the signed statement that it is gone. The caller has deleted every stored copy before.
    pub fn purge(self, host_key: &SigningKey) -> FabricResult<CoseSign1Envelope> {
        VaultStatement::purged(self.vault_id, self.epoch, host_key)
    }
}

/// The key that the secret of a vault stands for. It is overwritten when it is dropped, and `Debug` does not show it.
pub struct VaultKey(Zeroizing<[u8; 32]>);

impl VaultKey {
    fn of(secret: &Scalar) -> Self {
        Self(Zeroizing::new(blake3::derive_key("fabric vault key v1", secret.as_bytes())))
    }

    /// Recover the key from the shares of `threshold` holders of `sharing`.
    ///
    /// Fails with `Denied` for a share of another sharing, one that does not lie on the committed polynomial, and when fewer holders than needed give theirs.
    pub fn recover(sharing: &VaultSharing, shares: &[VaultShare]) -> FabricResult<Self> {
        let mut values = BTreeMap::new();
        for share in shares {
            sharing.check(share)?;
            values.insert(share.holder, &share.value);
        }
        if values.len() < sharing.threshold() {
            return denied(format!("{} of {} shares", values.len(), sharing.threshold()));
        }
        Ok(Self::of(&interpolate(&values)))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encrypt `secret` so that only this key opens it, and only for `purpose`, which is what the secret may be used for. The purpose is not stored, so a host cannot use the secret for something else by editing its record.
    pub fn seal(&self, secret: &[u8], purpose: &[u8]) -> FabricResult<SealedSecret> {
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).map_err(|e| invalid(format!("no randomness for a nonce: {e}")))?;
        let ciphertext = self
            .cipher()
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: secret, aad: purpose })
            .map_err(|_| invalid("a secret is too large to seal"))?;
        Ok(SealedSecret { nonce, ciphertext })
    }

    /// Decrypt what [`Self::seal`] made. Fails with `Denied` when this is another key, or `sealed` or `purpose` is not the same.
    pub fn open(&self, sealed: &SealedSecret, purpose: &[u8]) -> FabricResult<Zeroizing<Vec<u8>>> {
        self.cipher()
            .decrypt(
                Nonce::from_slice(&sealed.nonce),
                Payload { msg: &sealed.ciphertext, aad: purpose },
            )
            .map(Zeroizing::new)
            .or_else(|_| denied("a sealed secret does not open"))
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*self.0))
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey")
    }
}

/// Bytes that a [`VaultKey`] encrypted.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SealedSecret {
    #[cbor(n(1), with = "minicbor::bytes")]
    nonce: [u8; 12],
    #[cbor(n(2), with = "minicbor::bytes")]
    ciphertext: Vec<u8>,
}

/// The value at zero of the polynomial through `values`, which lie at the points of the hosts.
fn interpolate(values: &BTreeMap<HostId, &Secret>) -> Zeroizing<Scalar> {
    let hosts: Vec<HostId> = values.keys().copied().collect();
    let mut sum = Zeroizing::new(Scalar::ZERO);
    for (host, value) in values {
        *sum += weight_of(host, &hosts) * *value.0;
    }
    sum
}

/// Make a vault with a new random secret that `threshold` of `holders` recover together. Returns its key, its public part for [`ControlQuorum::register_vault`] and the share of every holder.
///
/// Fails when `threshold` is zero or greater than the number of holders.
pub fn create_vault(
    vault_id: VaultId,
    threshold: u16,
    holders: &BTreeSet<HostId>,
) -> FabricResult<(VaultKey, VaultSharing, Vec<VaultShare>)> {
    if threshold == 0 || usize::from(threshold) > holders.len() {
        return Err(invalid(format!("{threshold} of {} holders", holders.len())));
    }
    let secret = Secret::random()?;
    let polynomial = Polynomial::new(&secret.0, threshold)?;
    let shares = holders
        .iter()
        .map(|holder| VaultShare {
            vault_id,
            epoch: FIRST_EPOCH,
            holder: *holder,
            value: polynomial.at(holder),
        })
        .collect();
    let sharing =
        VaultSharing { vault_id, epoch: FIRST_EPOCH, commitments: polynomial.commitments() };
    Ok((VaultKey::of(&secret.0), sharing, shares))
}

/// A new sharing of the same secret that is not in force yet.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct VaultReshare {
    #[n(1)]
    vault_id: VaultId,
    /// The sharing whose shares are dealt out.
    #[n(2)]
    from_epoch: u64,
    /// The sharing that this makes.
    #[n(3)]
    epoch: u64,
    #[n(4)]
    threshold: u16,
    /// Holders that may deal. The first `threshold` of them to do so are enough.
    #[n(5)]
    dealers: BTreeSet<HostId>,
    #[n(6)]
    recipients: BTreeSet<HostId>,
    /// The commitments of each dealer that has dealt.
    #[n(7)]
    dealt: BTreeMap<HostId, Vec<Commitment>>,
    /// Recipients that hold their new share.
    #[n(8)]
    holders: BTreeSet<HostId>,
}

impl VaultReshare {
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The epoch of the sharing whose shares are dealt out.
    pub fn from_epoch(&self) -> u64 {
        self.from_epoch
    }

    /// How many holders recover the secret together, and how many dealers are needed.
    pub fn threshold(&self) -> u16 {
        self.threshold
    }

    /// Hosts that may deal. The first `threshold` of them to do so are enough.
    pub fn dealers(&self) -> &BTreeSet<HostId> {
        &self.dealers
    }

    pub fn recipients(&self) -> &BTreeSet<HostId> {
        &self.recipients
    }

    fn all_dealt(&self) -> bool {
        self.dealt.len() == usize::from(self.threshold)
    }

    /// The public part of the new sharing. Fails with `InvalidState` until enough dealers have dealt.
    pub fn sharing(&self) -> FabricResult<VaultSharing> {
        if !self.all_dealt() {
            return Err(invalid(format!("{} of {} dealers have dealt", self.dealt.len(), self.threshold)));
        }
        let dealers: Vec<HostId> = self.dealt.keys().copied().collect();
        let mut sums = vec![EdwardsPoint::identity(); usize::from(self.threshold)];
        for (dealer, commitments) in &self.dealt {
            let weight = weight_of(dealer, &dealers);
            for (sum, commitment) in sums.iter_mut().zip(commitments) {
                *sum += commitment.point()? * weight;
            }
        }
        Ok(VaultSharing {
            vault_id: self.vault_id,
            epoch: self.epoch,
            commitments: sums.iter().map(Commitment::of).collect(),
        })
    }

    /// Combine the sub-shares that `recipient` has from the dealers into its new share. Those of a dealer that came too late to count are ignored.
    ///
    /// Fails with `InvalidState` until enough dealers have dealt, and with `Denied` when the sub-share of one of them is missing or does not match its commitments. [`VaultReshareChange::without`] then starts again without that dealer.
    pub fn receive(&self, recipient: HostId, sub_shares: &[VaultSubShare]) -> FabricResult<VaultShare> {
        if !self.recipients.contains(&recipient) {
            return denied("the host is not a recipient of this reshare");
        }
        if !self.all_dealt() {
            return Err(invalid(format!("{} of {} dealers have dealt", self.dealt.len(), self.threshold)));
        }
        let mut values = BTreeMap::new();
        for (dealer, commitments) in &self.dealt {
            let committed = committed_at(commitments, &recipient)?;
            let genuine = sub_shares.iter().find(|sub_share| {
                (sub_share.vault_id, sub_share.epoch) == (self.vault_id, self.epoch)
                    && (sub_share.dealer, sub_share.recipient) == (*dealer, recipient)
                    && sub_share.value.commitment() == committed
            });
            let Some(genuine) = genuine else {
                return denied(format!("no sub-share of dealer {dealer:?} matches its commitments"));
            };
            values.insert(*dealer, &genuine.value);
        }
        Ok(VaultShare {
            vault_id: self.vault_id,
            epoch: self.epoch,
            holder: recipient,
            value: Secret(interpolate(&values)),
        })
    }
}

/// How the hosts of a reshare differ from those of the present sharing. Revoked hosts are left out whatever it says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultReshareChange {
    /// Hosts that get a share and had none.
    pub joining: BTreeSet<HostId>,
    /// Hosts that neither deal nor get a share, such as one that dealt out sub-shares that do not match.
    pub without: BTreeSet<HostId>,
}

/// A sharing that is no longer in force, while enough of its shares may still exist to recover the secret.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RetiredSharing {
    #[n(1)]
    threshold: u16,
    /// Hosts that may still have a share.
    #[n(2)]
    remaining: BTreeSet<HostId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct VaultRecord {
    #[n(1)]
    sharing: VaultSharing,
    #[n(2)]
    threshold: u16,
    /// Hosts that may have a share of the present sharing.
    #[n(3)]
    recipients: BTreeSet<HostId>,
    /// Those of `recipients` that have stated that they do.
    #[n(4)]
    holders: BTreeSet<HostId>,
    #[n(5)]
    last_epoch: u64,
    #[n(6)]
    reshare: Option<VaultReshare>,
    /// By epoch.
    #[n(7)]
    retired: BTreeMap<u64, RetiredSharing>,
}

impl VaultRecord {
    fn retire(&mut self, epoch: u64, recipients: BTreeSet<HostId>) {
        self.retired.insert(epoch, RetiredSharing { threshold: self.threshold, remaining: recipients });
    }

    /// Whether the hosts of `revoked` have the shares of one sharing that recover the secret.
    fn is_exposed(&self, revoked: &BTreeSet<HostId>) -> bool {
        let unfinished = self.reshare.as_ref().filter(|reshare| reshare.all_dealt());
        std::iter::once(&self.recipients)
            .chain(unfinished.map(|reshare| &reshare.recipients))
            .chain(self.retired.values().map(|retired| &retired.remaining))
            .any(|hosts| hosts.intersection(revoked).count() >= usize::from(self.threshold))
    }

    /// Whether a revoked host gets a share, or revoked hosts have enough shares of any sharing. A host that a reshare left out still has an old one.
    fn needs_reshare(&self, revoked: &BTreeSet<HostId>) -> bool {
        let recipients = self.reshare.as_ref().map_or(&self.recipients, VaultReshare::recipients);
        !recipients.is_disjoint(revoked) || self.is_exposed(revoked)
    }

    /// How the hosts of the reshare that is under way differ from those of the present sharing.
    fn present_change(&self) -> VaultReshareChange {
        let Some(reshare) = &self.reshare else {
            return VaultReshareChange::default();
        };
        VaultReshareChange {
            joining: reshare.recipients.difference(&self.recipients).copied().collect(),
            without: self.recipients.difference(&reshare.recipients).copied().collect(),
        }
    }

    fn begin_reshare(
        &mut self,
        change: &VaultReshareChange,
        revoked: &BTreeSet<HostId>,
    ) -> FabricResult<&VaultReshare> {
        if self.is_exposed(revoked) {
            return denied("the revoked hosts have enough shares to recover the secret, so a new vault with a new secret has to take the place of this one");
        }
        let stays = |host: &&HostId| !revoked.contains(host) && !change.without.contains(host);
        let dealers: BTreeSet<HostId> = self.holders.iter().filter(stays).copied().collect();
        if dealers.len() < usize::from(self.threshold) {
            return denied(format!(
                "{} holders are left to deal and {} are needed",
                dealers.len(),
                self.threshold
            ));
        }
        let recipients = self.recipients.union(&change.joining).filter(stays).copied().collect();
        // Once all have dealt, recipients may have shares of the sharing that is given up here.
        if let Some(given_up) = self.reshare.take().filter(VaultReshare::all_dealt) {
            self.retire(given_up.epoch, given_up.recipients);
        }
        self.last_epoch =
            self.last_epoch.checked_add(1).ok_or_else(|| invalid("no epoch is left"))?;
        Ok(self.reshare.insert(VaultReshare {
            vault_id: self.sharing.vault_id,
            from_epoch: self.sharing.epoch,
            epoch: self.last_epoch,
            threshold: self.threshold,
            dealers,
            recipients,
            dealt: BTreeMap::new(),
            holders: BTreeSet::new(),
        }))
    }

    fn record_dealing(&mut self, epoch: u64, dealer: HostId, commitments: Vec<Commitment>) -> FabricResult<()> {
        let Some(reshare) = self.reshare.as_mut().filter(|reshare| reshare.epoch == epoch) else {
            return denied("no reshare of this epoch is under way");
        };
        if !reshare.dealers.contains(&dealer) {
            return denied("the host does not deal in this reshare");
        }
        if let Some(present) = reshare.dealt.get(&dealer) {
            if *present == commitments {
                return Ok(());
            }
            return denied("the host has dealt already");
        }
        if reshare.all_dealt() {
            return denied("enough others have dealt already");
        }
        if commitments.len() != usize::from(reshare.threshold) {
            return denied("the dealing has another threshold");
        }
        let points = commitments.iter().map(Commitment::point).collect::<FabricResult<Vec<_>>>()?;
        // The value at zero is then the share of the dealer, so the new shares recover the same secret.
        if points.first() != Some(&committed_at(&self.sharing.commitments, &dealer)?) {
            return denied("the host has dealt out something else than its share");
        }
        reshare.dealt.insert(dealer, commitments);
        Ok(())
    }

    fn record_holder(&mut self, epoch: u64, holder: HostId) -> FabricResult<()> {
        let (recipients, holders) = match &mut self.reshare {
            Some(reshare) if reshare.epoch == epoch && reshare.all_dealt() => {
                (&reshare.recipients, &mut reshare.holders)
            }
            _ if self.sharing.epoch == epoch => (&self.recipients, &mut self.holders),
            _ => return denied("no sharing of this epoch has shares to hold"),
        };
        if !recipients.contains(&holder) {
            return denied("the host is not a recipient of this sharing");
        }
        holders.insert(holder);
        Ok(())
    }

    fn record_purge(&mut self, epoch: u64, host: HostId) -> FabricResult<()> {
        let unfinished = self.reshare.as_ref().is_some_and(|reshare| reshare.epoch == epoch);
        if unfinished || epoch == self.sharing.epoch {
            return denied("the sharing is not retired");
        }
        if let Some(retired) = self.retired.get_mut(&epoch) {
            retired.remaining.remove(&host);
            if retired.remaining.len() < usize::from(retired.threshold) {
                self.retired.remove(&epoch);
            }
        }
        Ok(())
    }

    fn finish_reshare(&mut self, revoked: &BTreeSet<HostId>) -> FabricResult<&VaultSharing> {
        let Some(reshare) = &self.reshare else {
            return Err(FabricError::NotFound("vault: no reshare is under way".into()));
        };
        let holders = reshare.holders.difference(revoked).count();
        if holders < usize::from(reshare.threshold) {
            return Err(invalid(format!(
                "{holders} recipients hold a new share and {} are needed",
                reshare.threshold
            )));
        }
        let sharing = reshare.sharing()?;
        let VaultReshare { recipients, holders, .. } = reshare.clone();
        let retired = std::mem::replace(&mut self.sharing, sharing);
        let had_shares = std::mem::replace(&mut self.recipients, recipients);
        self.holders = holders;
        self.reshare = None;
        self.retire(retired.epoch, had_shares);
        Ok(&self.sharing)
    }
}

/// The public part of every vault, as the control quorum records it. It holds no share.
///
/// Its stored form keeps a reshare that is under way, so a restart goes on with it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct VaultRegistry {
    #[n(1)]
    vaults: BTreeMap<VaultId, VaultRecord>,
}

impl VaultRegistry {
    fn record(&mut self, vault_id: VaultId) -> FabricResult<&mut VaultRecord> {
        self.vaults
            .get_mut(&vault_id)
            .ok_or_else(|| FabricError::NotFound(format!("vault {vault_id:?}")))
    }

    /// The sharing of a vault that is in force.
    pub fn sharing(&self, vault_id: &VaultId) -> Option<&VaultSharing> {
        self.vaults.get(vault_id).map(|record| &record.sharing)
    }

    /// The reshare of a vault that is under way.
    pub fn reshare(&self, vault_id: &VaultId) -> Option<&VaultReshare> {
        self.vaults.get(vault_id)?.reshare.as_ref()
    }

    /// The hosts that a share of the sharing in force was meant for and that have not stated that they hold it. Only another reshare gives them one.
    pub fn without_share(&self, vault_id: &VaultId) -> BTreeSet<HostId> {
        let Some(record) = self.vaults.get(vault_id) else { return BTreeSet::new() };
        record.recipients.difference(&record.holders).copied().collect()
    }

    /// Every vault whose reshare that is under way, or whose present sharing when there is none, gives a share to a host whose key `owners` holds as revoked.
    ///
    /// A vault whose secret the revoked hosts can recover is named too, although [`ControlQuorum::begin_reshare`] fails for it, until [`ControlQuorum::remove_vault`] takes it away.
    pub fn need_reshare(&self, owners: &MachineOwnershipRegistry) -> Vec<VaultId> {
        let revoked = owners.revoked_hosts().copied().collect();
        self.vaults
            .iter()
            .filter(|(_, record)| record.needs_reshare(&revoked))
            .map(|(vault_id, _)| *vault_id)
            .collect()
    }

    /// The sharings that `host` has to delete its share of, each by its vault and epoch. A sharing leaves the list of every host once too few shares of it can exist to recover the secret.
    pub fn due_purges(&self, host: &HostId) -> Vec<(VaultId, u64)> {
        self.vaults
            .iter()
            .flat_map(|(vault_id, record)| {
                record
                    .retired
                    .iter()
                    .filter(|(_, retired)| retired.remaining.contains(host))
                    .map(|(epoch, _)| (*vault_id, *epoch))
            })
            .collect()
    }

    pub fn to_cbor(&self) -> FabricResult<Vec<u8>> {
        minicbor::to_vec(self).map_err(invalid)
    }

    /// Read what [`Self::to_cbor`] wrote.
    pub fn from_cbor(bytes: &[u8]) -> FabricResult<Self> {
        minicbor::decode(bytes).map_err(invalid)
    }
}

/// Fails with `Denied` unless each of `hosts` has an owner in `owners`, which a revoked host does not.
fn check_owned(owners: &MachineOwnershipRegistry, hosts: &BTreeSet<HostId>) -> FabricResult<()> {
    let owned: BTreeSet<HostId> = owners.owners().map(|ownership| ownership.host_id).collect();
    if hosts.is_subset(&owned) {
        return Ok(());
    }
    denied("a host that nobody owns cannot hold a share")
}

impl ControlQuorum {
    /// Record a vault that [`create_vault`] made, whose `holders` have all stored their shares.
    ///
    /// Fails with `AlreadyExists` for a vault that is recorded, and with `Denied` when a holder has no owner.
    pub fn register_vault(
        &self,
        vaults: &mut VaultRegistry,
        owners: &MachineOwnershipRegistry,
        sharing: VaultSharing,
        holders: BTreeSet<HostId>,
    ) -> FabricResult<()> {
        let _majority = self.lock_with_majority()?;
        check_owned(owners, &holders)?;
        let threshold = u16::try_from(sharing.threshold()).map_err(invalid)?;
        if threshold == 0 || sharing.threshold() > holders.len() || sharing.epoch != FIRST_EPOCH {
            return Err(invalid("not the first sharing of a vault"));
        }
        if vaults.vaults.contains_key(&sharing.vault_id) {
            return Err(FabricError::AlreadyExists(format!("vault {:?}", sharing.vault_id)));
        }
        let record = VaultRecord {
            threshold,
            recipients: holders.clone(),
            holders,
            last_epoch: sharing.epoch,
            reshare: None,
            retired: BTreeMap::new(),
            sharing,
        };
        vaults.vaults.insert(record.sharing.vault_id, record);
        Ok(())
    }

    /// Take a vault away. The caller has sealed everything that its key sealed under that of another vault.
    pub fn remove_vault(&self, vaults: &mut VaultRegistry, vault_id: VaultId) -> FabricResult<()> {
        let _majority = self.lock_with_majority()?;
        vaults.record(vault_id)?;
        vaults.vaults.remove(&vault_id);
        Ok(())
    }

    /// Start a new sharing of the secret of a vault, in the place of one that is under way.
    ///
    /// No revoked host deals or gets a share. Fails with `Denied`, and leaves the vault as it is, when a joining host has no owner, when fewer holders than `threshold` are left to deal, and when the revoked hosts alone can recover the secret, which no new sharing undoes.
    pub fn begin_reshare(
        &self,
        vaults: &mut VaultRegistry,
        owners: &MachineOwnershipRegistry,
        vault_id: VaultId,
        change: &VaultReshareChange,
    ) -> FabricResult<VaultReshare> {
        self.begin_reshare_in(vaults, owners, vault_id, |_, _| change.clone())
    }

    fn begin_reshare_in(
        &self,
        vaults: &mut VaultRegistry,
        owners: &MachineOwnershipRegistry,
        vault_id: VaultId,
        change: impl FnOnce(&VaultRecord, &BTreeSet<HostId>) -> VaultReshareChange,
    ) -> FabricResult<VaultReshare> {
        let _majority = self.lock_with_majority()?;
        let revoked = owners.revoked_hosts().copied().collect();
        let record = vaults.record(vault_id)?;
        let change = change(record, &revoked);
        check_owned(owners, &change.joining)?;
        record.begin_reshare(&change, &revoked).cloned()
    }

    /// Start a new sharing, without the revoked hosts, of every vault that [`VaultRegistry::need_reshare`] names, and return how that went for each.
    ///
    /// A reshare that is under way with a revoked host starts again with the rest of its hosts. The revocation itself does not wait for this. The need follows from the two registries, so it outlives a restart, and calling this again starts nothing that is under way again.
    pub fn reshare_after_revocation(
        &self,
        vaults: &mut VaultRegistry,
        owners: &MachineOwnershipRegistry,
    ) -> Vec<(VaultId, FabricResult<VaultReshare>)> {
        vaults
            .need_reshare(owners)
            .into_iter()
            .map(|vault_id| {
                let reshare = self.begin_reshare_in(vaults, owners, vault_id, |record, revoked| {
                    let mut change = record.present_change();
                    change.joining.retain(|host| !revoked.contains(host));
                    change
                });
                (vault_id, reshare)
            })
            .collect()
    }

    /// Record what a host states about its share. The same statement again changes nothing.
    ///
    /// Fails with `Denied` for a bad signature, a revoked host, a host that has no part in the sharing, and a dealer that deals out anything but its own share.
    pub fn record_vault_statement(
        &self,
        vaults: &mut VaultRegistry,
        owners: &MachineOwnershipRegistry,
        envelope: &CoseSign1Envelope,
    ) -> FabricResult<()> {
        let _majority = self.lock_with_majority()?;
        let VaultStatement { vault_id, epoch, host, event } = VaultStatement::verify(envelope)?;
        if owners.revoked_hosts().any(|revoked| *revoked == host) {
            return denied("the key of the host is revoked");
        }
        let record = vaults.record(vault_id)?;
        match event {
            VaultEvent::Dealt { commitments } => record.record_dealing(epoch, host, commitments),
            VaultEvent::Holds => record.record_holder(epoch, host),
            VaultEvent::Purged => record.record_purge(epoch, host),
        }
    }

    /// Put the new sharing of a vault in force and retire the old one, whose holders then find it in [`VaultRegistry::due_purges`].
    ///
    /// Recipients that have no share yet can still get one from the dealers and state it, so a caller may wait for them, but does not have to. Fails, and leaves the old sharing in force, until `threshold` recipients that are not revoked hold a new share.
    pub fn finish_reshare(
        &self,
        vaults: &mut VaultRegistry,
        owners: &MachineOwnershipRegistry,
        vault_id: VaultId,
    ) -> FabricResult<VaultSharing> {
        let _majority = self.lock_with_majority()?;
        let revoked = owners.revoked_hosts().copied().collect();
        vaults.record(vault_id)?.finish_reshare(&revoked).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(bytes: std::ops::RangeInclusive<u8>) -> BTreeSet<HostId> {
        bytes.map(|byte| HostId([byte; 32])).collect()
    }

    /// The value at zero that `shares` interpolate, whatever sharings they are of.
    fn combined(shares: &[&VaultShare]) -> Scalar {
        *interpolate(&shares.iter().map(|share| (share.holder, &share.value)).collect())
    }

    #[test]
    fn shares_of_two_sharings_do_not_combine() {
        let all = hosts(1..=4);
        let (_, sharing, old) = create_vault(VaultId([1; 16]), 2, &all).unwrap();
        let mut record = VaultRecord {
            sharing,
            threshold: 2,
            recipients: all.clone(),
            holders: all,
            last_epoch: FIRST_EPOCH,
            reshare: None,
            retired: BTreeMap::new(),
        };
        let reshare = record.begin_reshare(&VaultReshareChange::default(), &hosts(1..=1)).unwrap().clone();
        let mut sub_shares = Vec::new();
        for share in &old[1..=2] {
            let polynomial = Polynomial::new(&share.value.0, 2).unwrap();
            record.record_dealing(reshare.epoch, share.holder, polynomial.commitments()).unwrap();
            sub_shares.extend(reshare.recipients.iter().map(|recipient| VaultSubShare {
                vault_id: reshare.vault_id,
                epoch: reshare.epoch,
                dealer: share.holder,
                recipient: *recipient,
                value: polynomial.at(recipient),
            }));
        }
        let reshare = record.reshare.unwrap();
        let new: Vec<VaultShare> = reshare
            .recipients
            .iter()
            .map(|recipient| reshare.receive(*recipient, &sub_shares).unwrap())
            .collect();

        let secret = combined(&[&old[0], &old[1]]);
        assert_eq!(combined(&[&new[0], &new[1]]), secret);
        assert_eq!(combined(&[&new[1], &new[2]]), secret);
        for share in &new {
            assert_ne!(combined(&[&old[0], share]), secret, "a revoked share and a new one");
        }
        assert_eq!(reshare.sharing().unwrap().commitments[0], record.sharing.commitments[0]);
    }

    #[test]
    fn debug_shows_no_secret() {
        let (key, _, shares) = create_vault(VaultId([1; 16]), 1, &hosts(1..=1)).unwrap();
        assert_eq!(format!("{key:?}"), "VaultKey");
        assert!(format!("{:?}", shares[0]).ends_with("value: Secret }"));
    }

    #[test]
    fn the_buffer_of_a_secret_never_grows() {
        let sub_share = VaultSubShare {
            vault_id: VaultId([255; 16]),
            epoch: u64::MAX,
            dealer: HostId([255; 32]),
            recipient: HostId([255; 32]),
            value: Secret::random().unwrap(),
        };
        assert!(sub_share.to_cbor().unwrap().len() <= SECRET_CBOR_LEN);
    }
}
