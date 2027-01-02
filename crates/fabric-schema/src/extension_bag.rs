//! CBOR codec for extension bags, for use as `#[cbor(with = "fabric_schema::extension_bag")]`.
//!
//! A plain `BTreeMap<K, Vec<u8>>` encodes each value as an array of integers; this module encodes each value as a byte string, the `{ "<domain>/<key>": bstr }` form every Fabric and wire-mesh implementation reads.

use minicbor::bytes::ByteVec;
use minicbor::decode::Error as DecodeError;
use minicbor::encode::{Error as EncodeError, Write};
use minicbor::{Decode, Decoder, Encode, Encoder};
use std::collections::BTreeMap;

/// Encode `bag` as a definite-length map, in key order, whose values are byte strings.
pub fn encode<C, K, W>(
    bag: &BTreeMap<K, Vec<u8>>,
    e: &mut Encoder<W>,
    ctx: &mut C,
) -> Result<(), EncodeError<W::Error>>
where
    K: Encode<C>,
    W: Write,
{
    e.map(bag.len() as u64)?;
    for (key, value) in bag {
        key.encode(e, ctx)?;
        e.bytes(value)?;
    }
    Ok(())
}

/// Decode a map whose values are byte strings, failing on any other value type.
pub fn decode<'b, C, K>(
    d: &mut Decoder<'b>,
    ctx: &mut C,
) -> Result<BTreeMap<K, Vec<u8>>, DecodeError>
where
    K: Decode<'b, C> + Ord,
{
    let bag: BTreeMap<K, ByteVec> = d.decode_with(ctx)?;
    Ok(bag.into_iter().map(|(key, value)| (key, value.into())).collect())
}
