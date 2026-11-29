//! Huawei Share 24-byte `0xBABEFACE` wire framing, module-9 envelopes, and module-21 metadata.

use std::io::{Read, Write};

use crate::huawei_share::crypto::{aes256_gcm_decrypt_12, aes256_gcm_encrypt_12};
use crate::huawei_share::tlv::{decode_varint, encode_varint};
use crate::types::{CoreError, CoreResult};

pub const FRAME_MAGIC: u32 = 0xBABEFACE;
pub const MAX_CONTROL_FRAME: usize = 65_536;

pub const MODULE_OPENING: u32 = 8;
pub const MODULE_AUTH_ENVELOPE: u32 = 9;
pub const MODULE_CHANNEL_META: u32 = 21;

pub const META_KIND_DEVICE_INFO: u32 = 0xFFFF_0002;
pub const META_KIND_CHANNEL_OPEN: u32 = 0xFFFF_0004;
pub const META_KIND_DEVICE_INFO_ACK: u32 = 0xFFFF_0008;

#[derive(Debug, Clone)]
pub struct ControlFrame {
    pub module: u32,
    pub sequence: u64,
    pub flags: u32,
    pub payload: Vec<u8>,
}

pub fn write_control_frame<W: Write>(
    writer: &mut W,
    module: u32,
    sequence: u64,
    flags: u32,
    payload: &[u8],
) -> CoreResult<()> {
    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&FRAME_MAGIC.to_le_bytes());
    header[4..8].copy_from_slice(&module.to_le_bytes());
    header[8..16].copy_from_slice(&sequence.to_le_bytes());
    header[16..20].copy_from_slice(&flags.to_le_bytes());
    header[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    writer.write_all(&header)?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

pub fn read_control_frame<R: Read>(reader: &mut R) -> CoreResult<ControlFrame> {
    let mut header = [0u8; 24];
    reader.read_exact(&mut header)?;
    let magic = u32::from_le_bytes(header[0..4].try_into().unwrap());
    let module = u32::from_le_bytes(header[4..8].try_into().unwrap());
    let sequence = u64::from_le_bytes(header[8..16].try_into().unwrap());
    let flags = u32::from_le_bytes(header[16..20].try_into().unwrap());
    let length = u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
    if magic != FRAME_MAGIC || length > MAX_CONTROL_FRAME {
        return Err(CoreError::Protocol("invalid 0xBABEFACE control frame".into()));
    }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload)?;
    Ok(ControlFrame {
        module,
        sequence,
        flags,
        payload,
    })
}

/// Encode a module-9 envelope: `identity_hash(16B) || varint(1, 101, mode, meta_len) || meta || varint(body_len) || body`.
pub fn encode_envelope(
    identity_hash: &[u8; 16],
    mode: usize,
    metadata: &[u8],
    body: &[u8],
) -> CoreResult<Vec<u8>> {
    let mut out = Vec::with_capacity(32 + metadata.len() + body.len());
    out.extend_from_slice(identity_hash);
    for v in [1usize, 101, mode, metadata.len()] {
        out.extend_from_slice(&encode_varint(v)?);
    }
    out.extend_from_slice(metadata);
    out.extend_from_slice(&encode_varint(body.len())?);
    out.extend_from_slice(body);
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct Envelope {
    pub identity_hash: [u8; 16],
    pub mode: usize,
    pub metadata: Vec<u8>,
    pub body: Vec<u8>,
}

pub fn decode_envelope(data: &[u8]) -> CoreResult<Envelope> {
    if data.len() < 21 {
        return Err(CoreError::Protocol("truncated module-9 envelope".into()));
    }
    let mut identity_hash = [0u8; 16];
    identity_hash.copy_from_slice(&data[0..16]);
    let mut offset = 16usize;
    let (magic, o1) = decode_varint(data, offset)?;
    let (version, o2) = decode_varint(data, o1)?;
    let (mode, o3) = decode_varint(data, o2)?;
    let (meta_len, o4) = decode_varint(data, o3)?;
    offset = o4;
    if magic != 1 || version != 101 || offset + meta_len > data.len() {
        return Err(CoreError::Protocol("invalid envelope header".into()));
    }
    let metadata = data[offset..offset + meta_len].to_vec();
    offset += meta_len;
    let (body_len, body_start) = decode_varint(data, offset)?;
    if body_start + body_len != data.len() {
        return Err(CoreError::Protocol("invalid envelope body length".into()));
    }
    Ok(Envelope {
        identity_hash,
        mode,
        metadata,
        body: data[body_start..].to_vec(),
    })
}

#[derive(Debug, Clone, Copy)]
pub struct ChannelMetaHeader {
    pub kind: u32,
    pub module: u32,
    pub sequence: u64,
    pub flags: u32,
}

pub fn wrap_channel_metadata(
    key: &[u8; 32],
    inner: ChannelMetaHeader,
    body: &[u8],
) -> CoreResult<Vec<u8>> {
    let (nonce, ciphertext) = aes256_gcm_encrypt_12(key, body)?;
    let sealed_len = nonce.len() + ciphertext.len();
    let mut out = Vec::with_capacity(24 + sealed_len);
    out.extend_from_slice(&inner.kind.to_le_bytes());
    out.extend_from_slice(&inner.module.to_le_bytes());
    out.extend_from_slice(&inner.sequence.to_le_bytes());
    out.extend_from_slice(&inner.flags.to_le_bytes());
    out.extend_from_slice(&(sealed_len as u32).to_le_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn unwrap_channel_metadata(
    key: &[u8; 32],
    payload: &[u8],
) -> CoreResult<(ChannelMetaHeader, Vec<u8>)> {
    if payload.len() < 24 + 28 {
        return Err(CoreError::Protocol("truncated channel metadata".into()));
    }
    let kind = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    let module = u32::from_le_bytes(payload[4..8].try_into().unwrap());
    let sequence = u64::from_le_bytes(payload[8..16].try_into().unwrap());
    let flags = u32::from_le_bytes(payload[16..20].try_into().unwrap());
    let size = u32::from_le_bytes(payload[20..24].try_into().unwrap()) as usize;
    let sealed = &payload[24..];
    if size != sealed.len() {
        return Err(CoreError::Protocol("mismatched channel metadata length".into()));
    }
    let nonce: [u8; 12] = sealed[0..12].try_into().unwrap();
    let plaintext = aes256_gcm_decrypt_12(key, &nonce, &sealed[12..])?;
    Ok((
        ChannelMetaHeader {
            kind,
            module,
            sequence,
            flags,
        },
        plaintext,
    ))
}

pub fn json_null_terminated(value: &serde_json::Value) -> CoreResult<Vec<u8>> {
    let mut out = serde_json::to_vec(value)?;
    out.push(0);
    Ok(out)
}
