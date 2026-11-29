//! iOS 26+ `WiFiAware` <-> Android `WifiAwareManager` (NAN 4.0) Dual-Network Concurrent Transfer Engine.
//!
//! Aligns service name, matching filter, NAN 4.0 Secure NDP pairing profile, 4-digit SAS
//! confirmation PIN, and AES-256-GCM authenticated streaming over NAN Data Path (NDP) sockets.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::huawei_share::crypto::{aes256_gcm_decrypt_12, aes256_gcm_encrypt_12, hex_lower};
use crate::types::{
    reserve_unique_path, sanitize_filename, CoreError, CoreResult, ProtocolKind, SharedFileMeta,
    TransferSummary,
};

type HmacSha256 = Hmac<Sha256>;

/// Standardized Wi-Fi Aware NAN service identifier shared between iOS 26 `WiFiAware` & Android `WifiAwareManager`.
pub const NAN_SERVICE_NAME: &str = "_nadago-nan._tcp";
pub const NAN_PROTOCOL_VERSION: u8 = 1;
const NAN_CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiAwarePairingProfile {
    pub service_name: String,
    pub matching_filter_version: u8,
    pub requires_secure_ndp: bool,
    pub dual_network_concurrent: bool,
    pub pairing_pin: String,
}

impl WifiAwarePairingProfile {
    pub fn default_secure(pin: &str) -> Self {
        Self {
            service_name: NAN_SERVICE_NAME.to_string(),
            matching_filter_version: NAN_PROTOCOL_VERSION,
            requires_secure_ndp: true,
            dual_network_concurrent: true,
            pairing_pin: pin.to_string(),
        }
    }

    /// Derive a 32-byte symmetric session key and 4-digit SAS confirmation PIN from shared pairing material.
    pub fn derive_session_key_and_sas(
        pairing_secret: &[u8],
        sender_nonce: &[u8; 16],
        receiver_nonce: &[u8; 16],
    ) -> CoreResult<([u8; 32], String)> {
        let mut mac = HmacSha256::new_from_slice(pairing_secret)
            .map_err(|e| CoreError::Crypto(e.to_string()))?;
        mac.update(b"nadago-nan-4.0-ndp-key\0");
        mac.update(sender_nonce);
        mac.update(receiver_nonce);
        let key_bytes = mac.finalize().into_bytes();
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes);

        let sas_hash = Sha256::digest(key);
        let code = u16::from_be_bytes([sas_hash[0], sas_hash[1]]) % 10000;
        Ok((key, format!("{code:04}")))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanOffer {
    pub sender_name: String,
    pub files: Vec<(String, u64)>,
}

fn write_encrypted_frame<W: Write>(writer: &mut W, key: &[u8; 32], tag: u8, body: &[u8]) -> CoreResult<()> {
    let mut plain = Vec::with_capacity(1 + body.len());
    plain.push(tag);
    plain.extend_from_slice(body);
    let (nonce, ct) = aes256_gcm_encrypt_12(key, &plain)?;
    let frame_len = (nonce.len() + ct.len()) as u32;
    writer.write_all(&frame_len.to_be_bytes())?;
    writer.write_all(&nonce)?;
    writer.write_all(&ct)?;
    writer.flush()?;
    Ok(())
}

fn read_encrypted_frame<R: Read>(reader: &mut R, key: &[u8; 32]) -> CoreResult<(u8, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if !(29..=2 * 1024 * 1024).contains(&frame_len) {
        return Err(CoreError::Protocol("invalid Wi-Fi Aware frame length".into()));
    }
    let mut raw = vec![0u8; frame_len];
    reader.read_exact(&mut raw)?;
    let nonce: [u8; 12] = raw[0..12].try_into().unwrap();
    let plain = aes256_gcm_decrypt_12(key, &nonce, &raw[12..])?;
    Ok((plain[0], plain[1..].to_vec()))
}

/// Sender over an established Wi-Fi Aware NDP socket (IPv6 link-local or IPv4 loopback).
pub fn send_wifi_aware_files(
    target: SocketAddr,
    pairing_secret: &[u8],
    sender_name: &str,
    file_paths: &[PathBuf],
    timeout: Duration,
) -> CoreResult<(TransferSummary, String)> {
    let mut stream = TcpStream::connect_timeout(&target, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut sender_nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut sender_nonce);
    stream.write_all(&sender_nonce)?;
    stream.flush()?;

    let mut receiver_nonce = [0u8; 16];
    stream.read_exact(&mut receiver_nonce)?;
    let (key, sas_pin) =
        WifiAwarePairingProfile::derive_session_key_and_sas(pairing_secret, &sender_nonce, &receiver_nonce)?;

    let mut file_descs = Vec::with_capacity(file_paths.len());
    for path in file_paths {
        let meta = fs::metadata(path)?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CoreError::InvalidInput("invalid filename".into()))?
            .to_string();
        file_descs.push((name, meta.len()));
    }
    let offer = NanOffer {
        sender_name: sender_name.to_string(),
        files: file_descs.clone(),
    };
    write_encrypted_frame(&mut stream, &key, 1, &serde_json::to_vec(&offer)?)?;

    let (resp_tag, resp_body) = read_encrypted_frame(&mut stream, &key)?;
    if resp_tag != 2 || resp_body != b"ACCEPT" {
        return Err(CoreError::Declined);
    }

    let mut metas = Vec::with_capacity(file_paths.len());
    let mut chunks = 0u64;
    let mut buf = vec![0u8; NAN_CHUNK_SIZE];
    for (idx, ((name, size), path)) in file_descs.into_iter().zip(file_paths.iter()).enumerate() {
        let mut f = File::open(path)?;
        let mut hasher = Sha256::new();
        let mut rem = size;
        while rem > 0 {
            let n = (rem as usize).min(NAN_CHUNK_SIZE);
            f.read_exact(&mut buf[..n])?;
            hasher.update(&buf[..n]);
            let mut payload = Vec::with_capacity(2 + n);
            payload.extend_from_slice(&(idx as u16).to_be_bytes());
            payload.extend_from_slice(&buf[..n]);
            write_encrypted_frame(&mut stream, &key, 3, &payload)?;
            rem -= n as u64;
            chunks += 1;
        }
        write_encrypted_frame(&mut stream, &key, 4, &(idx as u16).to_be_bytes())?;
        metas.push(SharedFileMeta {
            name,
            size,
            mime_type: "application/octet-stream".into(),
            local_path: Some(path.to_string_lossy().into_owned()),
            sha256: Some(hex_lower(&hasher.finalize())),
        });
    }
    write_encrypted_frame(&mut stream, &key, 5, b"DONE")?;
    let (ack_tag, _) = read_encrypted_frame(&mut stream, &key)?;
    if ack_tag != 6 {
        return Err(CoreError::Protocol("missing Wi-Fi Aware DONE_ACK".into()));
    }

    Ok((
        TransferSummary {
            protocol: ProtocolKind::WifiAwareNadago,
            total_bytes: metas.iter().map(|m| m.size).sum(),
            chunks_transferred: chunks.max(metas.len() as u64),
            files: metas,
        },
        sas_pin,
    ))
}

/// Receiver over an established Wi-Fi Aware NDP socket.
pub fn handle_incoming_wifi_aware_session<F>(
    mut stream: TcpStream,
    pairing_secret: &[u8],
    destination: &Path,
    timeout: Duration,
    decide: F,
) -> CoreResult<(TransferSummary, String)>
where
    F: FnOnce(&NanOffer, &str) -> bool,
{
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut sender_nonce = [0u8; 16];
    stream.read_exact(&mut sender_nonce)?;
    let mut receiver_nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut receiver_nonce);
    stream.write_all(&receiver_nonce)?;
    stream.flush()?;

    let (key, sas_pin) =
        WifiAwarePairingProfile::derive_session_key_and_sas(pairing_secret, &sender_nonce, &receiver_nonce)?;

    let (tag, offer_bytes) = read_encrypted_frame(&mut stream, &key)?;
    if tag != 1 {
        return Err(CoreError::Protocol("expected Wi-Fi Aware offer".into()));
    }
    let offer: NanOffer = serde_json::from_slice(&offer_bytes)?;
    if !decide(&offer, &sas_pin) {
        write_encrypted_frame(&mut stream, &key, 2, b"REJECT")?;
        return Err(CoreError::Declined);
    }
    write_encrypted_frame(&mut stream, &key, 2, b"ACCEPT")?;

    fs::create_dir_all(destination)?;
    let stage_dir = destination.join(format!(".receiving-nan-{}", rand::random::<u64>()));
    fs::create_dir_all(&stage_dir)?;

    let res = (|| -> CoreResult<(TransferSummary, String)> {
        let mut writers: Vec<(PathBuf, File, Sha256, String, u64, u64)> = Vec::new();
        for (idx, (name, size)) in offer.files.iter().enumerate() {
            let safe = sanitize_filename(name);
            let tmp = stage_dir.join(format!("item-{idx}.part"));
            let file = File::create(&tmp)?;
            writers.push((tmp, file, Sha256::new(), safe, *size, 0));
        }
        let mut chunks = 0u64;
        loop {
            let (t, body) = read_encrypted_frame(&mut stream, &key)?;
            match t {
                3 => {
                    if body.len() < 2 {
                        return Err(CoreError::Protocol("truncated NAN chunk".into()));
                    }
                    let idx = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let entry = writers
                        .get_mut(idx)
                        .ok_or_else(|| CoreError::Protocol("invalid NAN file index".into()))?;
                    let payload = &body[2..];
                    entry.1.write_all(payload)?;
                    entry.2.update(payload);
                    entry.5 += payload.len() as u64;
                    if entry.5 > entry.4 {
                        return Err(CoreError::Protocol("NAN file exceeded declared size".into()));
                    }
                    chunks += 1;
                }
                4 => {}
                5 => break,
                _ => return Err(CoreError::Protocol("unexpected NAN frame tag".into())),
            }
        }

        let mut committed = Vec::with_capacity(writers.len());
        let mut total_bytes = 0u64;
        for (tmp, mut file, hasher, safe, expected, actual) in writers {
            if actual != expected {
                return Err(CoreError::Protocol("incomplete NAN file".into()));
            }
            file.flush()?;
            drop(file);
            let final_path = reserve_unique_path(destination, &safe);
            fs::rename(&tmp, &final_path)?;
            let final_name = final_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&safe)
                .to_string();
            total_bytes += expected;
            committed.push(SharedFileMeta {
                name: final_name,
                size: expected,
                mime_type: "application/octet-stream".into(),
                local_path: Some(final_path.to_string_lossy().into_owned()),
                sha256: Some(hex_lower(&hasher.finalize())),
            });
        }
        write_encrypted_frame(&mut stream, &key, 6, b"DONE_ACK")?;
        Ok((
            TransferSummary {
                protocol: ProtocolKind::WifiAwareNadago,
                total_bytes,
                chunks_transferred: chunks.max(committed.len() as u64),
                files: committed,
            },
            sas_pin,
        ))
    })();

    let _ = fs::remove_dir_all(&stage_dir);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn wifi_aware_nan4_secure_ndp_multifile_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();

        let f1 = src.join("WiFiAware并发测试.mp4");
        let f2 = src.join("empty.txt");
        fs::write(&f1, (0..200_000).map(|i| (i % 241) as u8).collect::<Vec<u8>>()).unwrap();
        fs::write(&f2, b"").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dst_clone = dst.clone();
        let secret = b"nan-4.0-secure-ndp-pairing-key";

        let t = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle_incoming_wifi_aware_session(
                s,
                secret,
                &dst_clone,
                Duration::from_secs(10),
                |offer, pin| {
                    assert_eq!(offer.files.len(), 2);
                    assert_eq!(pin.len(), 4);
                    true
                },
            )
            .unwrap()
        });

        let (sent, pin_s) =
            send_wifi_aware_files(addr, secret, "iPhone test device", &[f1, f2], Duration::from_secs(10))
                .unwrap();
        let (recvd, pin_r) = t.join().unwrap();
        assert_eq!(pin_s, pin_r);
        assert_eq!(sent.files[0].sha256, recvd.files[0].sha256);
        assert_eq!(sent.files[1].sha256, recvd.files[1].sha256);
    }
}
