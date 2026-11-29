//! Minimal Independent Apple Binary Plist (`bplist00`) Encoder & Decoder for AirDrop `/Discover` & `/Ask`.
//!
//! Supports the exact object subset required by Apple `sharingd` AirDrop payloads:
//! Null, Bool, Int, ASCII/UTF-16BE Strings, Raw Data, Arrays, and String-keyed Dictionaries.

use std::collections::BTreeMap;

use crate::types::{CoreError, CoreResult};

const BPLIST_MAGIC: &[u8; 8] = b"bplist00";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlistValue {
    Bool(bool),
    Int(i64),
    String(String),
    Data(Vec<u8>),
    Array(Vec<PlistValue>),
    Dict(BTreeMap<String, PlistValue>),
}

/// Encode a `PlistValue` tree into standard Apple `bplist00` binary format.
pub fn encode_bplist(root: &PlistValue) -> CoreResult<Vec<u8>> {
    let mut objects: Vec<Vec<u8>> = Vec::new();

    fn flatten(val: &PlistValue, objects: &mut Vec<Vec<u8>>) -> CoreResult<usize> {
        let idx = objects.len();
        objects.push(Vec::new()); // reserve slot for pre-order index
        let encoded = match val {
            PlistValue::Bool(false) => vec![0x08],
            PlistValue::Bool(true) => vec![0x09],
            PlistValue::Int(n) => {
                if *n >= 0 && *n <= u8::MAX as i64 {
                    vec![0x10, *n as u8]
                } else if *n >= 0 && *n <= u16::MAX as i64 {
                    let b = (*n as u16).to_be_bytes();
                    vec![0x11, b[0], b[1]]
                } else if *n >= 0 && *n <= u32::MAX as i64 {
                    let mut v = vec![0x12];
                    v.extend_from_slice(&(*n as u32).to_be_bytes());
                    v
                } else {
                    let mut v = vec![0x13];
                    v.extend_from_slice(&n.to_be_bytes());
                    v
                }
            }
            PlistValue::String(s) => {
                if s.is_ascii() {
                    let mut v = encode_marker_len(0x50, s.len());
                    v.extend_from_slice(s.as_bytes());
                    v
                } else {
                    let utf16: Vec<u16> = s.encode_utf16().collect();
                    let mut v = encode_marker_len(0x60, utf16.len());
                    for unit in utf16 {
                        v.extend_from_slice(&unit.to_be_bytes());
                    }
                    v
                }
            }
            PlistValue::Data(bytes) => {
                let mut v = encode_marker_len(0x40, bytes.len());
                v.extend_from_slice(bytes);
                v
            }
            PlistValue::Array(items) => {
                let mut refs = Vec::with_capacity(items.len());
                for item in items {
                    refs.push(flatten(item, objects)?);
                }
                let mut v = encode_marker_len(0xA0, refs.len());
                for r in refs {
                    v.extend_from_slice(&(r as u16).to_be_bytes());
                }
                v
            }
            PlistValue::Dict(map) => {
                let mut key_refs = Vec::with_capacity(map.len());
                let mut val_refs = Vec::with_capacity(map.len());
                for (k, v) in map {
                    key_refs.push(flatten(&PlistValue::String(k.clone()), objects)?);
                    val_refs.push(flatten(v, objects)?);
                }
                let mut v = encode_marker_len(0xD0, map.len());
                for r in key_refs {
                    v.extend_from_slice(&(r as u16).to_be_bytes());
                }
                for r in val_refs {
                    v.extend_from_slice(&(r as u16).to_be_bytes());
                }
                v
            }
        };
        objects[idx] = encoded;
        Ok(idx)
    }

    let root_idx = flatten(root, &mut objects)?;
    if objects.len() > u16::MAX as usize {
        return Err(CoreError::InvalidInput("bplist object graph exceeds u16 refs".into()));
    }

    let mut out = Vec::from(BPLIST_MAGIC.as_slice());
    let mut offsets: Vec<u32> = Vec::with_capacity(objects.len());
    for obj in &objects {
        offsets.push(out.len() as u32);
        out.extend_from_slice(obj);
    }

    let offset_table_offset = out.len() as u64;
    for off in &offsets {
        out.extend_from_slice(&off.to_be_bytes());
    }

    // 32-byte bplist00 trailer
    let mut trailer = [0u8; 32];
    trailer[6] = 4; // offset_int_size = 4 bytes
    trailer[7] = 2; // object_ref_size = 2 bytes
    trailer[8..16].copy_from_slice(&(objects.len() as u64).to_be_bytes());
    trailer[16..24].copy_from_slice(&(root_idx as u64).to_be_bytes());
    trailer[24..32].copy_from_slice(&offset_table_offset.to_be_bytes());
    out.extend_from_slice(&trailer);
    Ok(out)
}

fn encode_marker_len(high_nibble: u8, len: usize) -> Vec<u8> {
    if len < 15 {
        vec![high_nibble | (len as u8)]
    } else if len <= u8::MAX as usize {
        vec![high_nibble | 0x0F, 0x10, len as u8]
    } else if len <= u16::MAX as usize {
        let b = (len as u16).to_be_bytes();
        vec![high_nibble | 0x0F, 0x11, b[0], b[1]]
    } else {
        let mut v = vec![high_nibble | 0x0F, 0x12];
        v.extend_from_slice(&(len as u32).to_be_bytes());
        v
    }
}

/// Decode an Apple `bplist00` binary buffer into a `PlistValue` tree.
pub fn decode_bplist(data: &[u8]) -> CoreResult<PlistValue> {
    if data.len() < 40 || &data[0..8] != BPLIST_MAGIC {
        return Err(CoreError::Protocol("not a bplist00 payload".into()));
    }
    let trailer = &data[data.len() - 32..];
    let offset_int_size = trailer[6] as usize;
    let object_ref_size = trailer[7] as usize;
    let num_objects = u64::from_be_bytes(trailer[8..16].try_into().unwrap()) as usize;
    let top_object = u64::from_be_bytes(trailer[16..24].try_into().unwrap()) as usize;
    let offset_table_offset = u64::from_be_bytes(trailer[24..32].try_into().unwrap()) as usize;

    if !matches!(offset_int_size, 1 | 2 | 4 | 8)
        || !matches!(object_ref_size, 1 | 2 | 4)
        || num_objects == 0
        || num_objects > 4096
        || top_object >= num_objects
    {
        return Err(CoreError::Protocol("invalid bplist00 trailer".into()));
    }
    let table_end = offset_table_offset
        .checked_add(num_objects * offset_int_size)
        .ok_or_else(|| CoreError::Protocol("bplist offset table overflow".into()))?;
    if table_end > data.len() - 32 {
        return Err(CoreError::Protocol("bplist offset table out of bounds".into()));
    }

    let mut offsets = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let start = offset_table_offset + i * offset_int_size;
        offsets.push(read_be_uint(&data[start..start + offset_int_size])?);
    }

    decode_object(data, &offsets, object_ref_size, top_object, 0)
}

fn read_be_uint(bytes: &[u8]) -> CoreResult<usize> {
    let mut v = 0u64;
    for &b in bytes {
        v = (v << 8) | (b as u64);
    }
    usize::try_from(v).map_err(|_| CoreError::Protocol("bplist integer overflow".into()))
}

fn read_obj_len(data: &[u8], low: u8, cursor: &mut usize) -> CoreResult<usize> {
    if low < 0x0F {
        return Ok(low as usize);
    }
    if *cursor >= data.len() {
        return Err(CoreError::Protocol("truncated bplist length marker".into()));
    }
    let int_marker = data[*cursor];
    *cursor += 1;
    if (int_marker & 0xF0) != 0x10 {
        return Err(CoreError::Protocol("expected int marker for bplist length".into()));
    }
    let byte_count = 1usize << (int_marker & 0x0F);
    if *cursor + byte_count > data.len() || byte_count > 8 {
        return Err(CoreError::Protocol("invalid bplist length size".into()));
    }
    let len = read_be_uint(&data[*cursor..*cursor + byte_count])?;
    *cursor += byte_count;
    Ok(len)
}

fn decode_object(
    data: &[u8],
    offsets: &[usize],
    ref_size: usize,
    index: usize,
    depth: usize,
) -> CoreResult<PlistValue> {
    if depth > 32 || index >= offsets.len() {
        return Err(CoreError::Protocol("bplist recursion limit or bad ref".into()));
    }
    let mut cursor = offsets[index];
    if cursor >= data.len() - 32 {
        return Err(CoreError::Protocol("bplist object offset out of bounds".into()));
    }
    let marker = data[cursor];
    cursor += 1;
    let hi = marker & 0xF0;
    let lo = marker & 0x0F;

    match hi {
        0x00 => match lo {
            0x08 => Ok(PlistValue::Bool(false)),
            0x09 => Ok(PlistValue::Bool(true)),
            _ => Err(CoreError::Protocol("unsupported bplist primitive".into())),
        },
        0x10 => {
            let byte_count = 1usize << lo;
            if cursor + byte_count > data.len() - 32 || byte_count > 8 {
                return Err(CoreError::Protocol("invalid bplist int".into()));
            }
            let val = if byte_count == 8 {
                i64::from_be_bytes(data[cursor..cursor + 8].try_into().unwrap())
            } else {
                read_be_uint(&data[cursor..cursor + byte_count])? as i64
            };
            Ok(PlistValue::Int(val))
        }
        0x40 => {
            let len = read_obj_len(data, lo, &mut cursor)?;
            if cursor + len > data.len() - 32 {
                return Err(CoreError::Protocol("truncated bplist data".into()));
            }
            Ok(PlistValue::Data(data[cursor..cursor + len].to_vec()))
        }
        0x50 => {
            let len = read_obj_len(data, lo, &mut cursor)?;
            if cursor + len > data.len() - 32 {
                return Err(CoreError::Protocol("truncated bplist ASCII string".into()));
            }
            let s = std::str::from_utf8(&data[cursor..cursor + len])
                .map_err(|_| CoreError::Protocol("invalid ASCII string".into()))?;
            Ok(PlistValue::String(s.to_string()))
        }
        0x60 => {
            let count = read_obj_len(data, lo, &mut cursor)?;
            let byte_len = count * 2;
            if cursor + byte_len > data.len() - 32 {
                return Err(CoreError::Protocol("truncated bplist UTF-16 string".into()));
            }
            let units: Vec<u16> = data[cursor..cursor + byte_len]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            let s = String::from_utf16(&units)
                .map_err(|_| CoreError::Protocol("invalid UTF-16 string".into()))?;
            Ok(PlistValue::String(s))
        }
        0xA0 => {
            let count = read_obj_len(data, lo, &mut cursor)?;
            if cursor + count * ref_size > data.len() - 32 {
                return Err(CoreError::Protocol("truncated bplist array".into()));
            }
            let mut items = Vec::with_capacity(count);
            for i in 0..count {
                let r = read_be_uint(&data[cursor + i * ref_size..cursor + (i + 1) * ref_size])?;
                items.push(decode_object(data, offsets, ref_size, r, depth + 1)?);
            }
            Ok(PlistValue::Array(items))
        }
        0xD0 => {
            let count = read_obj_len(data, lo, &mut cursor)?;
            if cursor + count * 2 * ref_size > data.len() - 32 {
                return Err(CoreError::Protocol("truncated bplist dict".into()));
            }
            let mut map = BTreeMap::new();
            let vals_start = cursor + count * ref_size;
            for i in 0..count {
                let kr = read_be_uint(&data[cursor + i * ref_size..cursor + (i + 1) * ref_size])?;
                let vr = read_be_uint(
                    &data[vals_start + i * ref_size..vals_start + (i + 1) * ref_size],
                )?;
                let PlistValue::String(k) = decode_object(data, offsets, ref_size, kr, depth + 1)?
                else {
                    return Err(CoreError::Protocol("non-string bplist dict key".into()));
                };
                let v = decode_object(data, offsets, ref_size, vr, depth + 1)?;
                map.insert(k, v);
            }
            Ok(PlistValue::Dict(map))
        }
        _ => Err(CoreError::Protocol(format!("unsupported bplist marker {marker:#x}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_bplist00_airdrop_ask_roundtrip_with_utf16() {
        let mut file_dict = BTreeMap::new();
        file_dict.insert("FileName".into(), PlistValue::String("隔空投送_测试.pdf".into()));
        file_dict.insert("FileType".into(), PlistValue::String("com.adobe.pdf".into()));
        file_dict.insert("FileBomPath".into(), PlistValue::String("./隔空投送_测试.pdf".into()));
        file_dict.insert("ConvertMediaFormats".into(), PlistValue::Bool(false));

        let mut root = BTreeMap::new();
        root.insert("SenderComputerName".into(), PlistValue::String("Nadago MacBook".into()));
        root.insert("SenderModelName".into(), PlistValue::String("Mac16,1".into()));
        root.insert("BundleID".into(), PlistValue::String("com.apple.finder".into()));
        root.insert("Files".into(), PlistValue::Array(vec![PlistValue::Dict(file_dict)]));
        root.insert("TotalSize".into(), PlistValue::Int(196608));

        let val = PlistValue::Dict(root);
        let encoded = encode_bplist(&val).unwrap();
        assert_eq!(&encoded[0..8], b"bplist00");
        let decoded = decode_bplist(&encoded).unwrap();
        assert_eq!(decoded, val);
    }
}
