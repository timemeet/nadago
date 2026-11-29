//! Independent RFC 6455 WebSocket & Streaming PKZIP Codec for Mutual Transmission Alliance (MTA).
//!
//! Real MTA (Xiaomi / OPPO / vivo / Honor / OnePlus / realme / Meizu) runs:
//! 1. Control plane over WebSocket (`GET /websocket` Upgrade) for version negotiation, offer, accept/decline.
//! 2. Bulk data plane over HTTP/HTTPS (`GET /download?taskId=<id>`) streaming a PKZIP archive.

use std::fs::{self, File};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::{Compression, Crc};
use rand::RngCore;
use sha1::{Digest, Sha1};
use sha2::Sha256;

use crate::huawei_share::crypto::hex_lower;
use crate::types::{
    reserve_unique_path, sanitize_filename, CoreError, CoreResult, SharedFileMeta,
};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const ZIP_LOCAL_HDR_SIG: u32 = 0x0403_4b50;
const ZIP_CENTRAL_HDR_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;

/// Compute RFC 6455 `Sec-WebSocket-Accept` from `Sec-WebSocket-Key`.
pub fn ws_accept_key(client_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(client_key.trim().as_bytes());
    hasher.update(WS_GUID.as_bytes());
    BASE64.encode(hasher.finalize())
}

/// Generate a random 16-byte base64 `Sec-WebSocket-Key`.
pub fn ws_random_key() -> String {
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    BASE64.encode(raw)
}

/// Perform client-side RFC 6455 HTTP/1.1 WebSocket upgrade on `path` (e.g. `/websocket`).
pub fn ws_client_handshake<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    host: &str,
    path: &str,
) -> CoreResult<()> {
    let key = ws_random_key();
    let expected = ws_accept_key(&key);
    write!(
        writer,
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    )?;
    writer.flush()?;

    let mut status = String::new();
    if reader.read_line(&mut status)? == 0 || !status.contains("101") {
        return Err(CoreError::Protocol(format!(
            "MTA WebSocket upgrade rejected: {}",
            status.trim()
        )));
    }
    let mut accept_ok = false;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':')
            && k.trim().eq_ignore_ascii_case("sec-websocket-accept")
            && v.trim() == expected
        {
            accept_ok = true;
        }
    }
    if !accept_ok {
        return Err(CoreError::Protocol("invalid Sec-WebSocket-Accept".into()));
    }
    Ok(())
}

/// Write RFC 6455 server 101 Switching Protocols response for a pre-parsed `Sec-WebSocket-Key`.
pub fn ws_server_accept<W: Write>(writer: &mut W, client_key: &str) -> CoreResult<()> {
    let accept = ws_accept_key(client_key);
    write!(
        writer,
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )?;
    writer.flush()?;
    Ok(())
}

/// Write a single RFC 6455 text frame (`masked = true` for client -> server, `false` for server -> client).
pub fn ws_write_text<W: Write>(writer: &mut W, text: &str, masked: bool) -> CoreResult<()> {
    let payload = text.as_bytes();
    let mut header = Vec::with_capacity(14);
    header.push(0x81); // FIN=1, opcode=Text (1)
    let mask_bit = if masked { 0x80 } else { 0x00 };
    if payload.len() < 126 {
        header.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        header.push(mask_bit | 126);
        header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        header.push(mask_bit | 127);
        header.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if masked {
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        header.extend_from_slice(&mask);
        writer.write_all(&header)?;
        let mut masked_buf = Vec::with_capacity(payload.len());
        for (i, &b) in payload.iter().enumerate() {
            masked_buf.push(b ^ mask[i % 4]);
        }
        writer.write_all(&masked_buf)?;
    } else {
        writer.write_all(&header)?;
        writer.write_all(payload)?;
    }
    writer.flush()?;
    Ok(())
}

/// Read one RFC 6455 text/binary frame, handling mask unmasking and Ping/Close opcodes cleanly.
pub fn ws_read_text<R: Read>(reader: &mut R) -> CoreResult<String> {
    loop {
        let mut hdr = [0u8; 2];
        reader.read_exact(&mut hdr)?;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len_code = hdr[1] & 0x7F;
        let len: usize = match len_code {
            0..=125 => len_code as usize,
            126 => {
                let mut b = [0u8; 2];
                reader.read_exact(&mut b)?;
                u16::from_be_bytes(b) as usize
            }
            _ => {
                let mut b = [0u8; 8];
                reader.read_exact(&mut b)?;
                let v = u64::from_be_bytes(b);
                if v > 4 * 1024 * 1024 {
                    return Err(CoreError::Protocol("MTA WebSocket frame exceeds 4 MiB".into()));
                }
                v as usize
            }
        };
        let mask = if masked {
            let mut m = [0u8; 4];
            reader.read_exact(&mut m)?;
            Some(m)
        } else {
            None
        };
        let mut payload = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut payload)?;
        }
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }
        match opcode {
            0x01 | 0x02 => {
                return String::from_utf8(payload)
                    .map_err(|_| CoreError::Protocol("non-UTF8 WebSocket text".into()));
            }
            0x08 => return Err(CoreError::Cancelled),
            0x09 | 0x0A => continue, // ignore ping/pong
            _ => return Err(CoreError::Protocol(format!("unsupported WS opcode {opcode}"))),
        }
    }
}

/// Stream a single file in 64 KiB chunks to compute CRC32 & SHA-256 without loading huge files into RAM.
fn stream_file_hashes(path: &Path) -> CoreResult<(u64, u32, String)> {
    let mut f = File::open(path)?;
    let mut crc = Crc::new();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        crc.update(&buf[..n]);
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, crc.sum(), hex_lower(&hasher.finalize())))
}

/// Build a standard PKZIP 2.0 archive directly into any `Write` sink using 64 KiB streaming chunks
/// (Store method for large >= 1 MiB files to guarantee O(1) RAM on 200 MB+ mobile transfers,
/// Deflate for small compressible files).
pub fn encode_zip_to_writer<W: Write>(
    paths: &[PathBuf],
    writer: &mut W,
) -> CoreResult<Vec<SharedFileMeta>> {
    let mut central = Vec::new();
    let mut metas = Vec::with_capacity(paths.len());
    let mut offset = 0u64;
    let mut buf = [0u8; 64 * 1024];

    for path in paths {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CoreError::InvalidInput("invalid filename".into()))?
            .to_string();
        let name_bytes = name.as_bytes();
        let (size, crc32, sha256) = stream_file_hashes(path)?;

        let (method, comp_size, small_deflated) = if size > 128 && size <= 1024 * 1024 {
            let raw = fs::read(path)?;
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(&raw)?;
            let def = enc.finish()?;
            if def.len() < raw.len() {
                (8u16, def.len() as u64, Some(def))
            } else {
                (0u16, size, None)
            }
        } else {
            (0u16, size, None)
        };

        let local_offset = offset as u32;
        let mut lfh = Vec::with_capacity(30 + name_bytes.len());
        lfh.extend_from_slice(&ZIP_LOCAL_HDR_SIG.to_le_bytes());
        lfh.extend_from_slice(&20u16.to_le_bytes());
        lfh.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        lfh.extend_from_slice(&method.to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes());
        lfh.extend_from_slice(&crc32.to_le_bytes());
        lfh.extend_from_slice(&(comp_size as u32).to_le_bytes());
        lfh.extend_from_slice(&(size as u32).to_le_bytes());
        lfh.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes());
        lfh.extend_from_slice(name_bytes);
        writer.write_all(&lfh)?;
        offset += lfh.len() as u64;

        if let Some(def) = small_deflated {
            writer.write_all(&def)?;
            offset += def.len() as u64;
        } else {
            let mut f = File::open(path)?;
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buf[..n])?;
                offset += n as u64;
            }
        }

        central.extend_from_slice(&ZIP_CENTRAL_HDR_SIG.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc32.to_le_bytes());
        central.extend_from_slice(&(comp_size as u32).to_le_bytes());
        central.extend_from_slice(&(size as u32).to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);

        metas.push(SharedFileMeta {
            name,
            size,
            mime_type: "application/octet-stream".into(),
            local_path: Some(path.to_string_lossy().into_owned()),
            sha256: Some(sha256),
        });
    }

    let central_offset = offset as u32;
    let central_size = central.len() as u32;
    writer.write_all(&central)?;

    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&(metas.len() as u16).to_le_bytes());
    eocd.extend_from_slice(&(metas.len() as u16).to_le_bytes());
    eocd.extend_from_slice(&central_size.to_le_bytes());
    eocd.extend_from_slice(&central_offset.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    writer.write_all(&eocd)?;
    writer.flush()?;

    Ok(metas)
}

/// Build a standard PKZIP 2.0 archive (UTF-8 flag `0x0800`, Deflate or Store) for MTA `/download?taskId=...`.
pub fn encode_zip_archive(paths: &[PathBuf]) -> CoreResult<(Vec<u8>, Vec<SharedFileMeta>)> {
    let mut out = Vec::new();
    let metas = encode_zip_to_writer(paths, &mut out)?;
    Ok((out, metas))
}

/// Safely extract a PKZIP 2.0 archive into `destination` with staging, CRC32 & SHA-256 verification.
pub fn extract_zip_archive(archive: &[u8], destination: &Path) -> CoreResult<Vec<SharedFileMeta>> {
    fs::create_dir_all(destination)?;
    let stage_dir = destination.join(format!(".receiving-mta-zip-{}", rand::random::<u64>()));
    fs::create_dir_all(&stage_dir)?;

    let res = (|| -> CoreResult<Vec<SharedFileMeta>> {
        let mut cursor = 0usize;
        let mut staged: Vec<(PathBuf, String, u64, String)> = Vec::new();

        while cursor + 4 <= archive.len() {
            let sig = u32::from_le_bytes(archive[cursor..cursor + 4].try_into().unwrap());
            if sig == ZIP_CENTRAL_HDR_SIG || sig == ZIP_EOCD_SIG {
                break;
            }
            if sig != ZIP_LOCAL_HDR_SIG || cursor + 30 > archive.len() {
                return Err(CoreError::Protocol("invalid MTA ZIP local header".into()));
            }
            let method = u16::from_le_bytes(archive[cursor + 8..cursor + 10].try_into().unwrap());
            let expected_crc =
                u32::from_le_bytes(archive[cursor + 14..cursor + 18].try_into().unwrap());
            let comp_size =
                u32::from_le_bytes(archive[cursor + 18..cursor + 22].try_into().unwrap()) as usize;
            let uncomp_size =
                u32::from_le_bytes(archive[cursor + 22..cursor + 26].try_into().unwrap()) as usize;
            let name_len =
                u16::from_le_bytes(archive[cursor + 26..cursor + 28].try_into().unwrap()) as usize;
            let extra_len =
                u16::from_le_bytes(archive[cursor + 28..cursor + 30].try_into().unwrap()) as usize;
            cursor += 30;
            if cursor + name_len + extra_len + comp_size > archive.len() {
                return Err(CoreError::Protocol("truncated MTA ZIP entry".into()));
            }
            let raw_name = std::str::from_utf8(&archive[cursor..cursor + name_len])
                .map_err(|_| CoreError::Protocol("non-UTF8 ZIP filename".into()))?;
            cursor += name_len + extra_len;
            let comp_slice = &archive[cursor..cursor + comp_size];
            cursor += comp_size;

            let data = match method {
                0 => comp_slice.to_vec(),
                8 => {
                    let mut dec = DeflateDecoder::new(comp_slice);
                    let mut buf = Vec::with_capacity(uncomp_size);
                    dec.read_to_end(&mut buf)?;
                    buf
                }
                other => {
                    return Err(CoreError::Protocol(format!(
                        "unsupported MTA ZIP method {other}"
                    )));
                }
            };
            let mut crc = Crc::new();
            crc.update(&data);
            if crc.sum() != expected_crc {
                return Err(CoreError::Protocol("MTA ZIP CRC32 mismatch".into()));
            }

            let safe_name = sanitize_filename(raw_name);
            let tmp_path = stage_dir.join(format!("zip-{}.part", staged.len()));
            let mut f = File::create(&tmp_path)?;
            f.write_all(&data)?;
            f.flush()?;
            let digest = hex_lower(&Sha256::digest(&data));
            staged.push((tmp_path, safe_name, data.len() as u64, digest));
        }

        let mut out = Vec::with_capacity(staged.len());
        for (tmp_path, safe_name, size, digest) in staged {
            let final_path = reserve_unique_path(destination, &safe_name);
            fs::rename(&tmp_path, &final_path)?;
            let final_name = final_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&safe_name)
                .to_string();
            out.push(SharedFileMeta {
                name: final_name,
                size,
                mime_type: "application/octet-stream".into(),
                local_path: Some(final_path.to_string_lossy().into_owned()),
                sha256: Some(digest),
            });
        }
        Ok(out)
    })();

    let _ = fs::remove_dir_all(&stage_dir);
    res
}
