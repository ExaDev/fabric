//! Self-certifying Fabric identities, deterministic IPv6 ULA IPAM, `wg_vip`,
//! NAT46/NAT64 CGNAT mapping, and endpoint topology records.

use crate::SchemaError;
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

/// 40-bit Fabric network identifier embedded in `fd<40-bit fabric_id>::/48` ULAs.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(transparent)]
pub struct FabricId(#[cbor(with = "minicbor::bytes")] pub [u8; 5]);

impl FabricId {
    /// Parse a 10-hex-character 40-bit Fabric ID.
    pub fn from_hex(hex: &str) -> Result<Self, SchemaError> {
        let bytes = decode_hex::<5>(hex)?;
        Ok(Self(bytes))
    }

    /// Render as lowercase 10-character hex.
    pub fn to_hex(self) -> String {
        encode_hex(&self.0)
    }
}

/// 256-bit cryptographic host identity (typically Ed25519 / BLAKE3 hardware public key digest).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(transparent)]
pub struct HostId(#[cbor(with = "minicbor::bytes")] pub [u8; 32]);

/// 256-bit deterministic entity identifier used for `wg_vip` allocation.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(transparent)]
pub struct EntityId(#[cbor(with = "minicbor::bytes")] pub [u8; 32]);

/// 256-bit group / team / tenant membership identifier.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(transparent)]
pub struct MemberId(#[cbor(with = "minicbor::bytes")] pub [u8; 32]);

/// Owner principal (`User`, `Team`, `Dept` or `Org`) that contributes hosts, is charged for usage, and holds credit.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(transparent)]
pub struct PrincipalId(pub String);

impl PrincipalId {
    /// Check that this is the only spelling of its principal: one or more `/`-separated segments, each of one or more of `a-z`, `0-9`, `.`, `_`, `-`, `@` and `:`.
    ///
    /// Credit is minted between owners that differ, so a second accepted spelling of one owner (another case, a space) would let that owner earn credit from itself. Such a spelling is refused, never rewritten.
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.0.split('/').all(is_name_segment) {
            Ok(())
        } else {
            Err(SchemaError::InvalidPrincipal(self.0.clone()))
        }
    }
}

/// Whether `segment` is one level of a [`PrincipalId`] or a [`PoolPath`].
fn is_name_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'-' | b'@' | b':')
        })
}

/// A group of machines in a tree of groups, such as `pool/org/lab/tier` (Architecture Section 6.6).
///
/// The tree says who administers and shares machines together. It says nothing about which of them fail together.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(transparent)]
pub struct PoolPath(pub String);

impl PoolPath {
    /// Check that this is the only spelling of its group: `pool` and then one or more segments, each spelt as one of [`PrincipalId::validate`].
    pub fn validate(&self) -> Result<(), SchemaError> {
        match self.0.strip_prefix("pool/") {
            Some(groups) if groups.split('/').all(is_name_segment) => Ok(()),
            Some(_) | None => Err(SchemaError::InvalidPool(self.0.clone())),
        }
    }

    /// Whether `other` is this group or one below it.
    pub fn contains(&self, other: &Self) -> bool {
        other
            .0
            .strip_prefix(&self.0)
            .is_some_and(|below| below.is_empty() || below.starts_with('/'))
    }
}

/// Which principal owns the machine with a host key, as bound at Day-0 enrolment (Architecture Section 6.6).
///
/// Wire form: a CBOR map with integer keys; new fields take the next unused key, so a reader that predates one skips it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct MachineOwnership {
    #[n(1)]
    pub host_id: HostId,
    #[n(2)]
    pub owner_principal: PrincipalId,
    /// [`Self::DAY0_EPOCH`] at enrolment; each transfer to another owner raises it by one.
    #[n(3)]
    pub ownership_epoch: u64,
}

impl MachineOwnership {
    /// `ownership_epoch` of the owner bound at enrolment.
    pub const DAY0_EPOCH: u64 = 1;
}

/// Domain-separated entity identifier derivation:
/// `entity_id = BLAKE3("fabric/entity_id" || u32_le(len(hw_pubkey)) || hw_pubkey || local_session_id)`.
pub fn derive_entity_id(hw_pubkey: &[u8], local_session_id: &[u8]) -> Result<EntityId, SchemaError> {
    let pubkey_len = u32::try_from(hw_pubkey.len()).map_err(|_| SchemaError::InputTooLarge)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fabric/entity_id");
    hasher.update(&pubkey_len.to_le_bytes());
    hasher.update(hw_pubkey);
    hasher.update(local_session_id);
    Ok(EntityId(*hasher.finalize().as_bytes()))
}

/// Build an RFC 4193 IPv6 ULA (`fd<40-bit fabric_id>:<80-bit suffix>`).
fn ula_from_80bit(fabric_id: FabricId, digest_bytes: &[u8; 32]) -> Ipv6Addr {
    let mut addr = [0u8; 16];
    addr[0] = 0xfd;
    addr[1..6].copy_from_slice(&fabric_id.0);
    addr[6..16].copy_from_slice(&digest_bytes[0..10]);
    Ipv6Addr::from(addr)
}

/// Derive per-interface physical underlay ULA:
/// `underlay_ula = fd<40-bit fabric_id>:<80-bit BLAKE3(host_id || underlay_id)>`.
/// Avoids Linux `MPTCP` `-EEXIST` collisions by assigning distinct `/128`s per `(host_id, underlay_id)`.
pub fn derive_underlay_ula(fabric_id: FabricId, host_id: &HostId, underlay_id: &str) -> Ipv6Addr {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&host_id.0);
    hasher.update(underlay_id.as_bytes());
    let hash = hasher.finalize();
    ula_from_80bit(fabric_id, hash.as_bytes())
}

/// Derive virtual entity WireGuard endpoint IP:
/// `wg_vip = fd<40-bit fabric_id>:<80-bit BLAKE3(entity_id)>`.
pub fn derive_wg_vip(fabric_id: FabricId, entity_id: &EntityId) -> Ipv6Addr {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&entity_id.0);
    let hash = hasher.finalize();
    ula_from_80bit(fabric_id, hash.as_bytes())
}

/// Deterministically map a `wg_vip` into a synthetic CGNAT `100.64.0.0/10` IPv4 address for
/// DNS-coupled NAT46/inbound-NAT64 translation (retaining 22 bits of suffix entropy).
pub fn derive_nat64_cgnat_v4(wg_vip: Ipv6Addr) -> Ipv4Addr {
    let octets = wg_vip.octets();
    let tail = u32::from_be_bytes([0, octets[13], octets[14], octets[15]]);
    let host_bits = tail & ((1u32 << 22) - 1);
    // Avoid .0.0 network address collisions inside 100.64.0.0/10 where possible.
    let adjusted = if host_bits == 0 { 1 } else { host_bits };
    let base: u32 = u32::from_be_bytes([100, 64, 0, 0]);
    Ipv4Addr::from(base | adjusted)
}

/// Map an IPv4 address into the NAT64 well-known/fabric prefix `64:ff9b::<ipv4>` (RFC 6052).
pub fn ipv4_to_nat64_v6(v4: Ipv4Addr) -> Ipv6Addr {
    let b = v4.octets();
    Ipv6Addr::new(
        0x0064,
        0xff9b,
        0,
        0,
        0,
        0,
        u16::from_be_bytes([b[0], b[1]]),
        u16::from_be_bytes([b[2], b[3]]),
    )
}

/// Endpoint lifecycle state within a `wg_vip` endpoint record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum EndpointState {
    #[n(0)]
    Active,
    #[n(1)]
    Draining,
    #[n(2)]
    Dormant,
}

/// Implicit fault/topology domain tuple for anti-affinity & scheduling locality.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct FaultDomainTuple {
    #[n(1)]
    pub site: String,
    #[n(2)]
    pub host: String,
    #[n(3)]
    pub rack_or_switch: Option<String>,
    #[n(4)]
    pub shared_domain_id: Option<String>,
    #[n(5)]
    pub asn: Option<u32>,
}

/// Canonical `wg_vip` endpoint record advertised across mesh & DNS-coupled routers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct EndpointRecord {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub wg_vip: [u8; 16],
    #[n(2)]
    pub host_id: HostId,
    #[n(3)]
    pub member_id: MemberId,
    #[n(4)]
    pub state: EndpointState,
    #[n(5)]
    pub epoch: u64,
    #[n(6)]
    pub weight: u32,
    #[n(7)]
    pub fault_domain: FaultDomainTuple,
}

/// Dual-stack / roaming VIP binding issued when a local-first session tethers to a fleet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct SecondaryFleetBinding {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub standalone_ula: [u8; 16],
    #[n(2)]
    pub standalone_deprecated: bool,
    #[n(3)]
    pub target_fabric_id: FabricId,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub fleet_wg_vip: [u8; 16],
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_hex<const N: usize>(hex: &str) -> Result<[u8; N], SchemaError> {
    if hex.len() != N * 2 {
        return Err(SchemaError::InvalidHexLength {
            expected: N * 2,
            actual: hex.len(),
        });
    }
    let mut out = [0u8; N];
    let raw = hex.as_bytes();
    for i in 0..N {
        let hi = hex_nibble(raw[i * 2])?;
        let lo = hex_nibble(raw[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, SchemaError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(SchemaError::InvalidHexCharacter(b as char)),
    }
}
