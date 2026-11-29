//! Huawei Share custom varint (high bit set on FINAL byte) & bounded TLV codec.

use std::collections::BTreeMap;

use crate::types::{CoreError, CoreResult};

pub const MAX_TLV_FIELDS: usize = 32;

/// Encode a 28-bit unsigned integer where the MSB (`0x80`) marks the FINAL byte.
pub fn encode_varint(mut value: usize) -> CoreResult<Vec<u8>> {
    if value >= (1usize << 28) {
        return Err(CoreError::InvalidInput("varint out of 28-bit protocol range".into()));
    }
    let mut out = Vec::with_capacity(4);
    while value > 127 {
        out.push((value & 0x7F) as u8);
        value >>= 7;
    }
    out.push((value as u8) | 0x80);
    Ok(out)
}

/// Decode a Huawei Share varint from `data[offset..]`, returning `(value, next_offset)`.
pub fn decode_varint(data: &[u8], mut offset: usize) -> CoreResult<(usize, usize)> {
    let mut value = 0usize;
    for shift in (0..28).step_by(7) {
        if offset >= data.len() {
            return Err(CoreError::Protocol("truncated Huawei Share varint".into()));
        }
        let byte = data[offset];
        offset += 1;
        value |= ((byte & 0x7F) as usize) << shift;
        if (byte & 0x80) != 0 {
            return Ok((value, offset));
        }
    }
    Err(CoreError::Protocol("oversized Huawei Share varint".into()))
}

/// Encode a single TLV field `(tag, value)`.
pub fn encode_field(tag: usize, value: &[u8]) -> CoreResult<Vec<u8>> {
    let mut out = encode_varint(tag)?;
    out.extend_from_slice(&encode_varint(value.len())?);
    out.extend_from_slice(value);
    Ok(out)
}

/// Decode a sequence of unique TLV fields with strict bounds checks.
pub fn decode_fields(data: &[u8]) -> CoreResult<BTreeMap<usize, Vec<u8>>> {
    let mut map = BTreeMap::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let (tag, next) = decode_varint(data, offset)?;
        let (len, start) = decode_varint(data, next)?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| CoreError::Protocol("TLV length overflow".into()))?;
        if end > data.len() || map.contains_key(&tag) || map.len() >= MAX_TLV_FIELDS {
            return Err(CoreError::Protocol("invalid or duplicate TLV field".into()));
        }
        map.insert(tag, data[start..end].to_vec());
        offset = end;
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_and_tlv_roundtrip() {
        for sample in [0usize, 1, 127, 128, 16383, 16384, 65535, (1 << 28) - 1] {
            let enc = encode_varint(sample).unwrap();
            assert_ne!(enc.last().unwrap() & 0x80, 0);
            for &b in &enc[..enc.len() - 1] {
                assert_eq!(b & 0x80, 0);
            }
            let (dec, consumed) = decode_varint(&enc, 0).unwrap();
            assert_eq!(dec, sample);
            assert_eq!(consumed, enc.len());
        }

        let mut blob = encode_field(1, b"alpha").unwrap();
        blob.extend_from_slice(&encode_field(7, b"beta").unwrap());
        let parsed = decode_fields(&blob).unwrap();
        assert_eq!(parsed.get(&1).map(Vec::as_slice), Some(b"alpha".as_slice()));
        assert_eq!(parsed.get(&7).map(Vec::as_slice), Some(b"beta".as_slice()));
    }
}
