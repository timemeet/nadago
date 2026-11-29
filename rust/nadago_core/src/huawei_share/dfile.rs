//! DFile v2 encrypted streaming multi-file & multi-block file transfer engine.
//!
//! Supports arbitrary multi-file batches, empty (0 B) files, multi-block large files (65,485 B chunks),
//! UTF-8 / CJK filenames, incremental SHA-256 hashing, and atomic rename on commit.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::huawei_share::crypto::{hex_lower, DFileCipher};
use crate::types::{reserve_unique_path, sanitize_filename, CoreError, CoreResult, SharedFileMeta};

pub const DFILE_AAD: [u8; 64] = [b'A'; 64];
pub const DFILE_MAX_CHUNK_BYTES: usize = 65_535 - 50; // 65,485 bytes verified on HarmonyOS 7

pub const KIND_MANIFEST: u8 = 1;
pub const KIND_ACCEPT_A: u8 = 2;
pub const KIND_ACCEPT_B: u8 = 3;
pub const KIND_DATA: u8 = 4;
pub const KIND_DONE: u8 = 6;
pub const KIND_DONE_ACK: u8 = 7;
pub const KIND_SETTINGS: u8 = 8;
pub const KIND_CONGESTION: u8 = 11;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DFileHeader {
    pub kind: u8,
    pub flags: u8,
    pub session: u16,
    pub transaction: u16,
    pub length: u16,
}

impl DFileHeader {
    pub fn encode(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0] = self.kind;
        out[1] = self.flags;
        out[2..4].copy_from_slice(&self.session.to_be_bytes());
        out[4..6].copy_from_slice(&self.transaction.to_be_bytes());
        out[6..8].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    pub fn decode(raw: &[u8; 8]) -> Self {
        Self {
            kind: raw[0],
            flags: raw[1],
            session: u16::from_be_bytes([raw[2], raw[3]]),
            transaction: u16::from_be_bytes([raw[4], raw[5]]),
            length: u16::from_be_bytes([raw[6], raw[7]]),
        }
    }
}

pub fn write_dfile_packet<W: Write>(
    writer: &mut W,
    kind: u8,
    flags: u8,
    session: u16,
    transaction: u16,
    payload: &[u8],
) -> CoreResult<()> {
    if payload.len() > u16::MAX as usize {
        return Err(CoreError::InvalidInput("DFile packet exceeds 65535 bytes".into()));
    }
    let header = DFileHeader {
        kind,
        flags,
        session,
        transaction,
        length: payload.len() as u16,
    };
    writer.write_all(&header.encode())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

pub fn read_dfile_packet<R: Read>(reader: &mut R) -> CoreResult<(DFileHeader, Vec<u8>)> {
    let mut raw = [0u8; 8];
    reader.read_exact(&mut raw)?;
    let header = DFileHeader::decode(&raw);
    let mut payload = vec![0u8; header.length as usize];
    reader.read_exact(&mut payload)?;
    Ok((header, payload))
}

fn timestamp_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

pub fn send_dfile_control<W: Write>(
    writer: &mut W,
    cipher: &DFileCipher,
    kind: u8,
    transaction: u16,
    payload: &[u8],
) -> CoreResult<()> {
    let mut inner = Vec::with_capacity(8 + 8 + payload.len());
    inner.extend_from_slice(&timestamp_micros().to_be_bytes());
    inner.extend_from_slice(
        &DFileHeader {
            kind,
            flags: 0,
            session: 0,
            transaction,
            length: payload.len() as u16,
        }
        .encode(),
    );
    inner.extend_from_slice(payload);

    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut sealed = cipher.encrypt(&nonce, &inner, &DFILE_AAD)?;
    sealed.extend_from_slice(&nonce);
    write_dfile_packet(writer, kind, 0, 0, transaction, &sealed)
}

pub fn open_dfile_control(
    cipher: &DFileCipher,
    header: DFileHeader,
    body: &[u8],
) -> CoreResult<Vec<u8>> {
    if body.len() < 12 + 16 {
        return Err(CoreError::Protocol("truncated encrypted DFile control".into()));
    }
    let nonce: [u8; 12] = body[body.len() - 12..].try_into().unwrap();
    let opened = cipher.decrypt(&nonce, &body[..body.len() - 12], &DFILE_AAD)?;
    if opened.len() < 16 {
        return Err(CoreError::Protocol("truncated decrypted DFile control".into()));
    }
    let inner_bytes = &opened[8..];
    let inner_hdr = DFileHeader::decode(inner_bytes[0..8].try_into().unwrap());
    if inner_hdr.kind != header.kind
        || inner_hdr.flags != header.flags
        || inner_hdr.session != header.session
        || inner_hdr.transaction != header.transaction
        || inner_hdr.length as usize != inner_bytes.len() - 8
    {
        return Err(CoreError::Protocol("DFile inner header mismatch".into()));
    }
    Ok(inner_bytes[8..].to_vec())
}

/// Sender-side DFile v2 settings negotiation.
pub fn negotiate_dfile_sender<S: Read + Write>(
    stream: &mut S,
    file_key: &[u8; 32],
) -> CoreResult<DFileCipher> {
    let mut settings = Vec::with_capacity(100);
    settings.extend_from_slice(&1472u16.to_be_bytes());
    settings.extend_from_slice(&2u16.to_be_bytes());
    settings.extend_from_slice(&1u32.to_be_bytes());
    settings.extend_from_slice(&0u32.to_be_bytes());
    settings.extend_from_slice(&0u32.to_be_bytes());
    settings.extend_from_slice(&65535u32.to_be_bytes());
    settings.extend_from_slice(&0x144u32.to_be_bytes());
    settings.extend_from_slice(&[0u8; 67]);
    settings.push(1);
    settings.extend_from_slice(&0u32.to_be_bytes());
    settings.extend_from_slice(&1u32.to_be_bytes());
    write_dfile_packet(stream, KIND_SETTINGS, 0, 0, 0, &settings)?;

    let (hdr, reply) = read_dfile_packet(stream)?;
    if hdr.kind != KIND_SETTINGS || reply.len() < 100 {
        return Err(CoreError::Protocol("invalid DFile settings reply".into()));
    }
    let ver = u16::from_be_bytes([reply[2], reply[3]]);
    if ver != 2 {
        return Err(CoreError::Protocol(format!("unsupported DFile version {ver}")));
    }
    let enc_flag = u32::from_be_bytes(reply[96..100].try_into().unwrap());
    if reply[91] != 1 && (enc_flag & 1) == 0 {
        return Err(CoreError::Protocol("peer declined encrypted DFile headers".into()));
    }
    let cap_slice: [u8; 4] = reply[reply.len() - 4..].try_into().unwrap();
    let capabilities = if reply.len() >= 103 {
        u32::from_le_bytes(cap_slice)
    } else {
        u32::from_be_bytes(cap_slice)
    };
    if (capabilities & 4) != 0 {
        Ok(DFileCipher::aes128(file_key))
    } else if (capabilities & 2) != 0 {
        Ok(DFileCipher::chacha20(file_key))
    } else {
        Err(CoreError::Protocol(format!(
            "unsupported DFile cipher capabilities {capabilities:#x}"
        )))
    }
}

/// Receiver-side DFile v2 settings negotiation.
pub fn negotiate_dfile_receiver<S: Read + Write>(
    stream: &mut S,
    file_key: &[u8; 32],
) -> CoreResult<DFileCipher> {
    let (hdr, body) = read_dfile_packet(stream)?;
    if hdr.kind != KIND_SETTINGS || body.len() < 100 {
        return Err(CoreError::Protocol("invalid incoming DFile settings".into()));
    }
    let ver = u16::from_be_bytes([body[2], body[3]]);
    if ver != 2 {
        return Err(CoreError::Protocol(format!("unsupported DFile version {ver}")));
    }
    let mut own = Vec::with_capacity(104);
    own.extend_from_slice(&1472u16.to_be_bytes());
    own.extend_from_slice(&2u16.to_be_bytes());
    own.extend_from_slice(&1u32.to_be_bytes());
    own.extend_from_slice(&0u32.to_be_bytes());
    own.extend_from_slice(&0u32.to_be_bytes());
    own.extend_from_slice(&(DFILE_MAX_CHUNK_BYTES as u32).to_be_bytes());
    own.extend_from_slice(&0x100u32.to_be_bytes());
    own.extend_from_slice(&[0u8; 67]);
    own.push(1);
    own.extend_from_slice(&0u32.to_be_bytes());
    own.extend_from_slice(&1u32.to_be_bytes()); // encrypted header flag at [96..100]
    own.extend_from_slice(&4u32.to_le_bytes()); // AES-128-GCM cipher capability at [-4..]
    write_dfile_packet(stream, KIND_SETTINGS, 0, 0, 0, &own)?;

    let mut congest = Vec::with_capacity(24);
    congest.extend_from_slice(&432u32.to_be_bytes());
    congest.extend_from_slice(&432u32.to_be_bytes());
    congest.extend_from_slice(&(-22i32).to_be_bytes());
    congest.extend_from_slice(&[0u8; 12]);
    write_dfile_packet(stream, KIND_CONGESTION, 0, 0, 0, &congest)?;

    Ok(DFileCipher::aes128(file_key))
}

#[derive(Debug, Clone)]
pub struct OutboundFile {
    pub file_id: u16,
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
}

/// Stream a batch of arbitrary files (including 0-byte and multi-block files) over DFile v2.
pub fn send_dfile_batch<S: Read + Write>(
    stream: &mut S,
    cipher: &DFileCipher,
    files: &[OutboundFile],
) -> CoreResult<(Vec<SharedFileMeta>, u64)> {
    if files.is_empty() || files.len() > 4096 {
        return Err(CoreError::InvalidInput("file batch size must be 1..=4096".into()));
    }
    let transaction: u16 = 1;
    let mut manifest = Vec::new();
    manifest.extend_from_slice(&(files.len() as u16).to_be_bytes());
    for f in files {
        let name_bytes = f.name.as_bytes();
        manifest.extend_from_slice(&f.file_id.to_be_bytes());
        manifest.extend_from_slice(&f.size.to_be_bytes());
        manifest.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        manifest.extend_from_slice(name_bytes);
    }
    send_dfile_control(stream, cipher, KIND_MANIFEST, transaction, &manifest)?;

    let mut sent_ids: HashMap<u16, SharedFileMeta> = HashMap::new();
    let mut done_ids: HashMap<u16, bool> = HashMap::new();
    let mut total_chunks = 0u64;
    let mut buffer = vec![0u8; DFILE_MAX_CHUNK_BYTES];

    // Large transfers (200 MiB+) trigger hundreds of receiver congestion/status
    // frames (KIND_CONGESTION = 11) before KIND_DONE arrives; rely on socket
    // read timeout for liveness and keep a high safety ceiling on packet count.
    let max_packets = files.len().saturating_mul(8).saturating_add(65_536);
    for _ in 0..max_packets {
        let (hdr, body) = read_dfile_packet(stream)?;
        if hdr.transaction != transaction
            || !matches!(hdr.kind, KIND_ACCEPT_A | KIND_ACCEPT_B | KIND_DONE)
        {
            continue;
        }
        let ids_raw = open_dfile_control(cipher, hdr, &body)?;
        let ids: Vec<u16> = ids_raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();

        if matches!(hdr.kind, KIND_ACCEPT_A | KIND_ACCEPT_B) {
            for id in ids {
                if sent_ids.contains_key(&id) {
                    continue;
                }
                let Some(file) = files.iter().find(|f| f.file_id == id) else {
                    continue;
                };
                let mut handle = File::open(&file.path)?;
                let mut hasher = Sha256::new();
                if file.size == 0 {
                    // Empty file: emit a single final empty data chunk (flags = 3).
                    let mut nonce = [0u8; 12];
                    rand::thread_rng().fill_bytes(&mut nonce);
                    let mut offset_hdr = [0u8; 6];
                    offset_hdr[0..2].copy_from_slice(&file.file_id.to_be_bytes());
                    offset_hdr[2..6].copy_from_slice(&0u32.to_be_bytes());
                    let mut plain = Vec::with_capacity(8);
                    plain.extend_from_slice(&offset_hdr);
                    plain.extend_from_slice(&transaction.to_be_bytes());
                    let sealed = cipher.encrypt(&nonce, &plain, &DFILE_AAD)?;
                    let mut payload = Vec::with_capacity(6 + sealed.len() + 12);
                    payload.extend_from_slice(&offset_hdr);
                    payload.extend_from_slice(&sealed);
                    payload.extend_from_slice(&nonce);
                    write_dfile_packet(stream, KIND_DATA, 3, 0, transaction, &payload)?;
                    total_chunks += 1;
                } else {
                    let mut remaining = file.size;
                    let mut index = 0u32;
                    while remaining > 0 {
                        let to_read = (remaining as usize).min(DFILE_MAX_CHUNK_BYTES);
                        handle.read_exact(&mut buffer[..to_read])?;
                        hasher.update(&buffer[..to_read]);
                        remaining -= to_read as u64;
                        let flags = if remaining == 0 {
                            3
                        } else if index == 0 {
                            0
                        } else {
                            1
                        };
                        let mut nonce = [0u8; 12];
                        rand::thread_rng().fill_bytes(&mut nonce);
                        let mut offset_hdr = [0u8; 6];
                        offset_hdr[0..2].copy_from_slice(&file.file_id.to_be_bytes());
                        offset_hdr[2..6].copy_from_slice(&index.to_be_bytes());

                        let mut plain = Vec::with_capacity(8 + to_read);
                        plain.extend_from_slice(&offset_hdr);
                        plain.extend_from_slice(&transaction.to_be_bytes());
                        plain.extend_from_slice(&buffer[..to_read]);
                        let sealed = cipher.encrypt(&nonce, &plain, &DFILE_AAD)?;

                        let mut payload = Vec::with_capacity(6 + sealed.len() + 12);
                        payload.extend_from_slice(&offset_hdr);
                        payload.extend_from_slice(&sealed);
                        payload.extend_from_slice(&nonce);
                        write_dfile_packet(stream, KIND_DATA, flags, 0, transaction, &payload)?;

                        index += 1;
                        total_chunks += 1;
                    }
                }
                sent_ids.insert(
                    id,
                    SharedFileMeta {
                        name: file.name.clone(),
                        size: file.size,
                        mime_type: "application/octet-stream".into(),
                        local_path: Some(file.path.to_string_lossy().into_owned()),
                        sha256: Some(hex_lower(&hasher.finalize())),
                    },
                );
            }
        } else if hdr.kind == KIND_DONE {
            for id in ids {
                if sent_ids.contains_key(&id) {
                    done_ids.insert(id, true);
                }
            }
            if done_ids.len() == files.len() {
                send_dfile_control(stream, cipher, KIND_DONE_ACK, transaction, &[])?;
                let metas = files
                    .iter()
                    .filter_map(|f| sent_ids.remove(&f.file_id))
                    .collect();
                return Ok((metas, total_chunks));
            }
        }
    }
    Err(CoreError::Timeout("missing DFile completion from receiver".into()))
}

struct IncomingFileState {
    name: String,
    expected_size: u64,
    received_bytes: u64,
    next_block: u32,
    temp_path: PathBuf,
    writer: Option<File>,
    hasher: Sha256,
    finished: bool,
    final_path: Option<PathBuf>,
    sha256_hex: Option<String>,
}

/// Receive a batch of arbitrary files over DFile v2, writing into temporary files first and
/// atomically renaming to `destination` only after complete byte-length verification.
pub fn receive_dfile_batch<S: Read + Write>(
    stream: &mut S,
    cipher: &DFileCipher,
    destination: &Path,
) -> CoreResult<(Vec<SharedFileMeta>, u64)> {
    fs::create_dir_all(destination)?;
    let stage_dir = destination.join(format!(".receiving-hw-{}", rand::random::<u64>()));
    fs::create_dir_all(&stage_dir)?;

    let result = receive_dfile_batch_inner(stream, cipher, destination, &stage_dir);
    let _ = fs::remove_dir_all(&stage_dir);
    result
}

fn receive_dfile_batch_inner<S: Read + Write>(
    stream: &mut S,
    cipher: &DFileCipher,
    destination: &Path,
    stage_dir: &Path,
) -> CoreResult<(Vec<SharedFileMeta>, u64)> {
    let mut transaction: Option<u16> = None;
    let mut file_order: Vec<u16> = Vec::new();
    let mut files: HashMap<u16, IncomingFileState> = HashMap::new();
    let mut completed_count = 0usize;
    let mut total_chunks = 0u64;

    loop {
        let (hdr, body) = read_dfile_packet(stream)?;
        match hdr.kind {
            KIND_MANIFEST if transaction.is_none() => {
                let manifest = open_dfile_control(cipher, hdr, &body)?;
                if manifest.len() < 2 {
                    return Err(CoreError::Protocol("truncated DFile manifest".into()));
                }
                let count = u16::from_be_bytes([manifest[0], manifest[1]]) as usize;
                if count == 0 || count > 4096 {
                    return Err(CoreError::Protocol("invalid DFile manifest count".into()));
                }
                let mut offset = 2usize;
                let mut accept_ids = Vec::with_capacity(count * 2);
                for _ in 0..count {
                    if offset + 12 > manifest.len() {
                        return Err(CoreError::Protocol("truncated DFile manifest entry".into()));
                    }
                    let file_id = u16::from_be_bytes([manifest[offset], manifest[offset + 1]]);
                    let size = u64::from_be_bytes(manifest[offset + 2..offset + 10].try_into().unwrap());
                    let name_len =
                        u16::from_be_bytes([manifest[offset + 10], manifest[offset + 11]]) as usize;
                    offset += 12;
                    if offset + name_len > manifest.len() || file_id == 0 || files.contains_key(&file_id) {
                        return Err(CoreError::Protocol("invalid DFile manifest file entry".into()));
                    }
                    let raw_name = std::str::from_utf8(&manifest[offset..offset + name_len])
                        .map_err(|_| CoreError::Protocol("non-UTF8 filename in DFile manifest".into()))?;
                    let safe_name = sanitize_filename(raw_name);
                    offset += name_len;

                    let temp_path = stage_dir.join(format!("file-{file_id}.part"));
                    let writer = File::create(&temp_path)?;
                    file_order.push(file_id);
                    accept_ids.extend_from_slice(&file_id.to_be_bytes());
                    files.insert(
                        file_id,
                        IncomingFileState {
                            name: safe_name,
                            expected_size: size,
                            received_bytes: 0,
                            next_block: 0,
                            temp_path,
                            writer: Some(writer),
                            hasher: Sha256::new(),
                            finished: false,
                            final_path: None,
                            sha256_hex: None,
                        },
                    );
                }
                transaction = Some(hdr.transaction);
                send_dfile_control(stream, cipher, KIND_ACCEPT_A, hdr.transaction, &accept_ids)?;
            }
            KIND_DATA if transaction == Some(hdr.transaction) => {
                if body.len() < 6 + 16 + 12 {
                    return Err(CoreError::Protocol("truncated DFile data chunk".into()));
                }
                let file_id = u16::from_be_bytes([body[0], body[1]]);
                let block_index = u32::from_be_bytes([body[2], body[3], body[4], body[5]]);
                let state = files
                    .get_mut(&file_id)
                    .ok_or_else(|| CoreError::Protocol("unknown file_id in DFile data".into()))?;
                if state.finished || block_index != state.next_block {
                    return Err(CoreError::Protocol("out-of-order DFile block".into()));
                }
                let nonce: [u8; 12] = body[body.len() - 12..].try_into().unwrap();
                let opened = cipher.decrypt(&nonce, &body[6..body.len() - 12], &DFILE_AAD)?;
                if opened.len() < 8
                    || opened[0..6] != body[0..6]
                    || u16::from_be_bytes([opened[6], opened[7]]) != hdr.transaction
                {
                    return Err(CoreError::Protocol("authenticated DFile block header mismatch".into()));
                }
                let chunk = &opened[8..];
                let new_total = state
                    .received_bytes
                    .checked_add(chunk.len() as u64)
                    .ok_or_else(|| CoreError::Protocol("received byte overflow".into()))?;
                if new_total > state.expected_size {
                    return Err(CoreError::Protocol("DFile chunk exceeds declared file size".into()));
                }
                let expected_flag = if new_total == state.expected_size {
                    3
                } else if state.next_block == 0 {
                    0
                } else {
                    1
                };
                if hdr.flags != expected_flag {
                    return Err(CoreError::Protocol("unexpected DFile chunk flag".into()));
                }
                if !chunk.is_empty() {
                    state
                        .writer
                        .as_mut()
                        .ok_or_else(|| CoreError::Protocol("file writer already closed".into()))?
                        .write_all(chunk)?;
                    state.hasher.update(chunk);
                }
                state.received_bytes = new_total;
                state.next_block += 1;
                total_chunks += 1;

                if new_total == state.expected_size {
                    if let Some(mut w) = state.writer.take() {
                        w.flush()?;
                    }
                    let final_path = reserve_unique_path(destination, &state.name);
                    fs::rename(&state.temp_path, &final_path)?;
                    state.final_path = Some(final_path);
                    state.sha256_hex = Some(hex_lower(&state.hasher.clone().finalize()));
                    state.finished = true;
                    completed_count += 1;

                    if completed_count == file_order.len() {
                        let mut done_ids = Vec::with_capacity(file_order.len() * 2);
                        for &fid in &file_order {
                            done_ids.extend_from_slice(&fid.to_be_bytes());
                        }
                        send_dfile_control(stream, cipher, KIND_DONE, hdr.transaction, &done_ids)?;
                    }
                }
            }
            KIND_DONE_ACK if transaction == Some(hdr.transaction) && completed_count == file_order.len() => {
                let _ = open_dfile_control(cipher, hdr, &body)?;
                let mut metas = Vec::with_capacity(file_order.len());
                for fid in file_order {
                    if let Some(st) = files.remove(&fid) {
                        let final_name = st
                            .final_path
                            .as_ref()
                            .and_then(|p| p.file_name())
                            .and_then(|s| s.to_str())
                            .unwrap_or(&st.name)
                            .to_string();
                        metas.push(SharedFileMeta {
                            name: final_name,
                            size: st.expected_size,
                            mime_type: "application/octet-stream".into(),
                            local_path: st.final_path.map(|p| p.to_string_lossy().into_owned()),
                            sha256: st.sha256_hex,
                        });
                    }
                }
                return Ok((metas, total_chunks));
            }
            _ => continue,
        }
    }
}
