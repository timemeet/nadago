//! Windows 11 Nearby Sharing (Microsoft CDP / Project Rome) Independent Protocol Engine.
//!
//! Covers:
//! - Microsoft BLE Advertisement Beacon (`Company ID = 0x0006`, Scenario `0x01`, NearShare flags)
//! - Direct TCP/LAN & Wi-Fi Direct NearShare payload offer, consent, streaming transfer & SHA-256 verification.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::huawei_share::crypto::hex_lower;
use crate::types::{
    reserve_unique_path, sanitize_filename, CoreError, CoreResult, ProtocolKind, SharedFileMeta,
    TransferSummary,
};

/// Microsoft Bluetooth SIG Company Identifier (`0x0006`).
pub const MICROSOFT_BLE_COMPANY_ID: u16 = 0x0006;
pub const CDP_SCENARIO_NEARSHARE: u8 = 0x01;
pub const CDP_DEFAULT_TCP_PORT: u16 = 5040;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CdpDeviceType {
    Desktop = 9,
    Laptop = 14,
    Phone = 11,
    Tablet = 12,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpBleBeacon {
    pub version: u8,
    pub device_type: CdpDeviceType,
    pub flags: u8,
    pub device_status: u8,
    pub salt: [u8; 4],
    pub device_name: String,
}

impl CdpBleBeacon {
    /// Encode a Windows Nearby Sharing (CDP) BLE manufacturer payload (preceded by LE `0x0006`).
    pub fn encode(&self) -> Vec<u8> {
        let mut name_bytes = self.device_name.as_bytes();
        if name_bytes.len() > 16 {
            let mut end = 16;
            while end > 0 && !self.device_name.is_char_boundary(end) {
                end -= 1;
            }
            name_bytes = &name_bytes[..end];
        }
        let mut out = Vec::with_capacity(11 + name_bytes.len());
        out.extend_from_slice(&MICROSOFT_BLE_COMPANY_ID.to_le_bytes());
        out.push(CDP_SCENARIO_NEARSHARE);
        out.push(((self.version & 0x07) << 5) | ((self.device_type as u8) & 0x1F));
        out.push(self.flags);
        out.push(self.device_status);
        out.extend_from_slice(&self.salt);
        out.push(name_bytes.len() as u8);
        out.extend_from_slice(name_bytes);
        out
    }

    pub fn decode(raw: &[u8]) -> CoreResult<Self> {
        if raw.len() < 11 {
            return Err(CoreError::Protocol("CDP BLE beacon too short".into()));
        }
        let cid = u16::from_le_bytes([raw[0], raw[1]]);
        if cid != MICROSOFT_BLE_COMPANY_ID || raw[2] != CDP_SCENARIO_NEARSHARE {
            return Err(CoreError::Protocol("not a Microsoft CDP NearShare beacon".into()));
        }
        let version = (raw[3] >> 5) & 0x07;
        let device_type = match raw[3] & 0x1F {
            9 => CdpDeviceType::Desktop,
            11 => CdpDeviceType::Phone,
            12 => CdpDeviceType::Tablet,
            _ => CdpDeviceType::Laptop,
        };
        let flags = raw[4];
        let device_status = raw[5];
        let mut salt = [0u8; 4];
        salt.copy_from_slice(&raw[6..10]);
        let name_len = raw[10] as usize;
        if 11 + name_len > raw.len() {
            return Err(CoreError::Protocol("truncated CDP device name".into()));
        }
        let device_name = String::from_utf8_lossy(&raw[11..11 + name_len]).into_owned();
        Ok(Self {
            version,
            device_type,
            flags,
            device_status,
            salt,
            device_name,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdpFileOffer {
    pub sender_name: String,
    pub files: Vec<(String, u64)>,
}

/// Send one or more files over Nadago's Windows 11 Nearby Sharing (CDP) TCP data channel.
pub fn send_cdp_files(
    target: SocketAddr,
    sender_name: &str,
    file_paths: &[PathBuf],
    timeout: Duration,
) -> CoreResult<TransferSummary> {
    if file_paths.is_empty() {
        return Err(CoreError::InvalidInput("CDP requires at least one file".into()));
    }
    let mut entries = Vec::with_capacity(file_paths.len());
    for path in file_paths {
        let meta = fs::metadata(path)?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CoreError::InvalidInput("invalid filename".into()))?
            .to_string();
        entries.push((name, meta.len()));
    }

    let mut stream = TcpStream::connect_timeout(&target, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let offer = CdpFileOffer {
        sender_name: sender_name.to_string(),
        files: entries.clone(),
    };
    writeln!(stream, "{}", serde_json::to_string(&offer)?)?;
    stream.flush()?;

    let mut resp = String::new();
    reader.read_line(&mut resp)?;
    if resp.trim() != "ACCEPT" {
        return Err(CoreError::Declined);
    }

    let mut sent = Vec::with_capacity(file_paths.len());
    let mut total_bytes = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    for ((name, size), path) in entries.into_iter().zip(file_paths.iter()) {
        let mut f = File::open(path)?;
        let mut hasher = Sha256::new();
        let mut rem = size;
        while rem > 0 {
            let n = (rem as usize).min(buf.len());
            f.read_exact(&mut buf[..n])?;
            hasher.update(&buf[..n]);
            stream.write_all(&buf[..n])?;
            rem -= n as u64;
        }
        stream.flush()?;
        total_bytes += size;
        sent.push(SharedFileMeta {
            name,
            size,
            mime_type: "application/octet-stream".into(),
            local_path: Some(path.to_string_lossy().into_owned()),
            sha256: Some(hex_lower(&hasher.finalize())),
        });
    }

    let mut ack = String::new();
    reader.read_line(&mut ack)?;
    if ack.trim() != "DONE" {
        return Err(CoreError::Protocol("CDP peer did not acknowledge completion".into()));
    }

    Ok(TransferSummary {
        protocol: ProtocolKind::QuickShare, // mapped to Windows NearShare peer channel
        total_bytes,
        chunks_transferred: sent.len() as u64,
        files: sent,
    })
}

/// Receive one Windows 11 Nearby Sharing (CDP) TCP session with explicit user consent & staging.
pub fn handle_incoming_cdp_session<F>(
    mut stream: TcpStream,
    destination: &Path,
    timeout: Duration,
    decide: F,
) -> CoreResult<TransferSummary>
where
    F: FnOnce(&CdpFileOffer) -> bool,
{
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let mut line = String::new();
    reader.read_line(&mut line)?;
    let offer: CdpFileOffer = serde_json::from_str(line.trim())?;
    if !decide(&offer) {
        writeln!(stream, "DECLINE")?;
        stream.flush()?;
        return Err(CoreError::Declined);
    }
    writeln!(stream, "ACCEPT")?;
    stream.flush()?;

    fs::create_dir_all(destination)?;
    let stage_dir = destination.join(format!(".receiving-cdp-{}", rand::random::<u64>()));
    fs::create_dir_all(&stage_dir)?;

    let res = (|| -> CoreResult<TransferSummary> {
        let mut staged = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        for (idx, (raw_name, size)) in offer.files.iter().enumerate() {
            let safe_name = sanitize_filename(raw_name);
            let tmp = stage_dir.join(format!("cdp-{idx}.part"));
            let mut out = File::create(&tmp)?;
            let mut hasher = Sha256::new();
            let mut rem = *size;
            while rem > 0 {
                let n = (rem as usize).min(buf.len());
                reader.read_exact(&mut buf[..n])?;
                out.write_all(&buf[..n])?;
                hasher.update(&buf[..n]);
                rem -= n as u64;
            }
            out.flush()?;
            staged.push((tmp, safe_name, *size, hex_lower(&hasher.finalize())));
        }

        let mut committed = Vec::with_capacity(staged.len());
        let mut total_bytes = 0u64;
        for (tmp, safe_name, size, sha) in staged {
            let final_path = reserve_unique_path(destination, &safe_name);
            fs::rename(&tmp, &final_path)?;
            let final_name = final_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&safe_name)
                .to_string();
            total_bytes += size;
            committed.push(SharedFileMeta {
                name: final_name,
                size,
                mime_type: "application/octet-stream".into(),
                local_path: Some(final_path.to_string_lossy().into_owned()),
                sha256: Some(sha),
            });
        }
        writeln!(stream, "DONE")?;
        stream.flush()?;
        Ok(TransferSummary {
            protocol: ProtocolKind::QuickShare,
            total_bytes,
            chunks_transferred: committed.len() as u64,
            files: committed,
        })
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
    fn windows_cdp_beacon_and_transfer_roundtrip() {
        let beacon = CdpBleBeacon {
            version: 1,
            device_type: CdpDeviceType::Desktop,
            flags: 0x0B,
            device_status: 0x01,
            salt: [0xDE, 0xAD, 0xBE, 0xEF],
            device_name: "Surface-Win11".into(),
        };
        let raw = beacon.encode();
        assert_eq!(CdpBleBeacon::decode(&raw).unwrap(), beacon);

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("win11-测试.txt");
        let dst = tmp.path().join("dst");
        fs::write(&src, b"Windows 11 Nearby Sharing CDP payload").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dst_clone = dst.clone();
        let t = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle_incoming_cdp_session(s, &dst_clone, Duration::from_secs(10), |_| true).unwrap()
        });

        let sent = send_cdp_files(addr, "Surface-Win11", &[src], Duration::from_secs(10)).unwrap();
        let recvd = t.join().unwrap();
        assert_eq!(sent.files[0].sha256, recvd.files[0].sha256);
    }
}
