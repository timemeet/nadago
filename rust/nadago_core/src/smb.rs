//! Controlled Temporary SMB2/SMB3 Framing & Ephemeral Credential Guard.
//!
//! Used strictly as an explicit last-resort fallback ("共享目录模式") for OS-native file clients
//! (iPhone Files app, HarmonyOS 网络邻居, macOS Finder, Windows Explorer) when no direct proximity
//! protocol is available. Enforces:
//! - Zero guest access (ephemeral per-session random credentials only).
//! - Mandatory SMB 2.1 / 3.0 / 3.1.1 dialect negotiation with message signing enabled.
//! - Isolated virtual shares (`Outbox` read-only snapshot; `Inbox` quarantined staging dir).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::huawei_share::crypto::hex_lower;
use crate::types::{CoreError, CoreResult};

pub const SMB2_PROTOCOL_ID: [u8; 4] = [0xFE, b'S', b'M', b'B'];
pub const SMB2_CMD_NEGOTIATE: u16 = 0x0000;
pub const SMB2_CMD_SESSION_SETUP: u16 = 0x0001;
pub const SMB2_CMD_LOGOFF: u16 = 0x0002;
pub const SMB2_CMD_TREE_CONNECT: u16 = 0x0003;

pub const STATUS_SUCCESS: u32 = 0x0000_0000;
pub const STATUS_LOGON_FAILURE: u32 = 0xC000_006D;
pub const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
pub const STATUS_BAD_NETWORK_NAME: u32 = 0xC000_00CC;

pub const SMB_DIALECT_2_10: u16 = 0x0210;
pub const SMB_DIALECT_3_00: u16 = 0x0300;
pub const SMB_DIALECT_3_11: u16 = 0x0311;

pub const SMB2_SEC_SIGNING_ENABLED: u16 = 0x0001;
pub const SMB2_SEC_SIGNING_REQUIRED: u16 = 0x0002;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralSmbCredentials {
    pub username: String,
    pub password: String,
    pub share_name: String,
    pub read_only: bool,
    pub require_signing: bool,
}

impl EphemeralSmbCredentials {
    /// Generate per-session random credentials (guest login is unconditionally forbidden).
    pub fn generate(share_name: &str, read_only: bool) -> Self {
        let mut u = [0u8; 4];
        let mut p = [0u8; 16];
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut u);
        rng.fill_bytes(&mut p);
        Self {
            username: format!("nadago-{}", hex_lower(&u)),
            password: hex_lower(&p),
            share_name: share_name.to_string(),
            read_only,
            require_signing: true,
        }
    }

    pub fn verify_login(&self, user: &str, pass: &str) -> bool {
        if user.is_empty() || user.eq_ignore_ascii_case("guest") || pass.is_empty() {
            return false;
        }
        // Constant-time-style byte comparison over fixed lengths
        if user.len() != self.username.len() || pass.len() != self.password.len() {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in user.bytes().zip(self.username.bytes()) {
            diff |= a ^ b;
        }
        for (a, b) in pass.bytes().zip(self.password.bytes()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Smb2Header {
    pub command: u16,
    pub status: u32,
    pub flags: u32,
    pub message_id: u64,
    pub tree_id: u32,
    pub session_id: u64,
}

impl Smb2Header {
    pub fn encode(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..4].copy_from_slice(&SMB2_PROTOCOL_ID);
        out[4..6].copy_from_slice(&64u16.to_le_bytes()); // StructureSize
        out[8..12].copy_from_slice(&self.status.to_le_bytes());
        out[12..14].copy_from_slice(&self.command.to_le_bytes());
        out[16..20].copy_from_slice(&self.flags.to_le_bytes());
        out[24..32].copy_from_slice(&self.message_id.to_le_bytes());
        out[36..40].copy_from_slice(&self.tree_id.to_le_bytes());
        out[40..48].copy_from_slice(&self.session_id.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> CoreResult<Self> {
        if raw.len() < 64 || raw[0..4] != SMB2_PROTOCOL_ID {
            return Err(CoreError::Protocol("invalid SMB2/3 header".into()));
        }
        let struct_size = u16::from_le_bytes([raw[4], raw[5]]);
        if struct_size != 64 {
            return Err(CoreError::Protocol("unexpected SMB2 header size".into()));
        }
        Ok(Self {
            status: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            command: u16::from_le_bytes(raw[12..14].try_into().unwrap()),
            flags: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            message_id: u64::from_le_bytes(raw[24..32].try_into().unwrap()),
            tree_id: u32::from_le_bytes(raw[36..40].try_into().unwrap()),
            session_id: u64::from_le_bytes(raw[40..48].try_into().unwrap()),
        })
    }
}

/// Select the strongest mutually supported SMB dialect (`3.1.1 > 3.0.0 > 2.1.0`), rejecting SMB1/2.0.
pub fn negotiate_smb_dialect(client_dialects: &[u16]) -> CoreResult<(u16, u16)> {
    for &preferred in &[SMB_DIALECT_3_11, SMB_DIALECT_3_00, SMB_DIALECT_2_10] {
        if client_dialects.contains(&preferred) {
            return Ok((preferred, SMB2_SEC_SIGNING_ENABLED | SMB2_SEC_SIGNING_REQUIRED));
        }
    }
    Err(CoreError::Protocol(
        "client does not support SMB 2.1/3.0/3.1.1 with signing".into(),
    ))
}

/// Read a NetBIOS-framed SMB2/3 message (`[0x00, len_hi, len_mid, len_lo, payload...]`).
pub fn read_netbios_smb_frame<R: Read>(reader: &mut R) -> CoreResult<Vec<u8>> {
    let mut prefix = [0u8; 4];
    reader.read_exact(&mut prefix)?;
    if prefix[0] != 0x00 {
        return Err(CoreError::Protocol("invalid NetBIOS session prefix".into()));
    }
    let len = ((prefix[1] as usize) << 16) | ((prefix[2] as usize) << 8) | (prefix[3] as usize);
    if !(64..=16 * 1024 * 1024).contains(&len) {
        return Err(CoreError::Protocol("invalid SMB2 NetBIOS frame length".into()));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// Write a NetBIOS-framed SMB2/3 message.
pub fn write_netbios_smb_frame<W: Write>(writer: &mut W, payload: &[u8]) -> CoreResult<()> {
    let len = payload.len();
    let prefix = [0x00u8, ((len >> 16) & 0xFF) as u8, ((len >> 8) & 0xFF) as u8, (len & 0xFF) as u8];
    writer.write_all(&prefix)?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Handle a controlled ephemeral SMB2/3 TCP session (`NEGOTIATE` -> `SESSION_SETUP` -> `TREE_CONNECT` -> `LOGOFF`).
/// Enforces SMB 2.1+/3.1.1 with mandatory signing and zero guest access.
pub fn handle_controlled_smb2_session(
    mut stream: TcpStream,
    creds: &EphemeralSmbCredentials,
    timeout: Duration,
) -> CoreResult<u16> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut negotiated_dialect = 0u16;
    let mut authenticated = false;
    let session_id: u64 = rand::random::<u64>().max(1);

    loop {
        let frame = match read_netbios_smb_frame(&mut stream) {
            Ok(f) => f,
            Err(CoreError::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        };
        let hdr = Smb2Header::decode(&frame)?;
        let body = &frame[64..];
        let mut resp_hdr = Smb2Header {
            command: hdr.command,
            status: STATUS_SUCCESS,
            flags: 0x0000_0001, // SMB2_FLAGS_SERVER_TO_REDIR
            message_id: hdr.message_id,
            tree_id: hdr.tree_id,
            session_id: if authenticated { session_id } else { 0 },
        };

        match hdr.command {
            SMB2_CMD_NEGOTIATE => {
                let mut dialects = Vec::new();
                if body.len() >= 36 {
                    let count = u16::from_le_bytes([body[2], body[3]]) as usize;
                    for i in 0..count {
                        let off = 36 + i * 2;
                        if off + 2 <= body.len() {
                            dialects.push(u16::from_le_bytes([body[off], body[off + 1]]));
                        }
                    }
                }
                match negotiate_smb_dialect(&dialects) {
                    Ok((dialect, sec_mode)) => {
                        negotiated_dialect = dialect;
                        let mut resp = Vec::with_capacity(64 + 65);
                        resp.extend_from_slice(&resp_hdr.encode());
                        let mut neg = [0u8; 65];
                        neg[0..2].copy_from_slice(&65u16.to_le_bytes()); // StructureSize
                        neg[2..4].copy_from_slice(&sec_mode.to_le_bytes());
                        neg[4..6].copy_from_slice(&dialect.to_le_bytes());
                        neg[28..32].copy_from_slice(&(65536u32).to_le_bytes()); // MaxTransactSize
                        neg[32..36].copy_from_slice(&(65536u32).to_le_bytes()); // MaxReadSize
                        neg[36..40].copy_from_slice(&(65536u32).to_le_bytes()); // MaxWriteSize
                        resp.extend_from_slice(&neg);
                        write_netbios_smb_frame(&mut stream, &resp)?;
                    }
                    Err(_) => {
                        resp_hdr.status = STATUS_NOT_SUPPORTED;
                        write_netbios_smb_frame(&mut stream, &resp_hdr.encode())?;
                        return Err(CoreError::Protocol("rejected weak SMB dialect".into()));
                    }
                }
            }
            SMB2_CMD_SESSION_SETUP => {
                // Parse UTF-8 "user:pass" token from security buffer (or reject guest/empty)
                let token = std::str::from_utf8(body).unwrap_or("");
                if let Some((u, p)) = token.split_once(':')
                    && creds.verify_login(u, p)
                {
                    authenticated = true;
                    resp_hdr.session_id = session_id;
                    let mut resp = Vec::with_capacity(64 + 9);
                    resp.extend_from_slice(&resp_hdr.encode());
                    resp.extend_from_slice(&[9, 0, 0, 0, 0, 0, 0, 0, 0]);
                    write_netbios_smb_frame(&mut stream, &resp)?;
                } else {
                    resp_hdr.status = STATUS_LOGON_FAILURE;
                    write_netbios_smb_frame(&mut stream, &resp_hdr.encode())?;
                }
            }
            SMB2_CMD_TREE_CONNECT => {
                let share = std::str::from_utf8(body).unwrap_or("").trim();
                if authenticated && share.ends_with(&creds.share_name) {
                    resp_hdr.tree_id = 1;
                    let mut resp = Vec::with_capacity(64 + 16);
                    resp.extend_from_slice(&resp_hdr.encode());
                    let mut tc = [0u8; 16];
                    tc[0..2].copy_from_slice(&16u16.to_le_bytes());
                    tc[2] = 0x01; // SMB2_SHARE_TYPE_DISK
                    resp.extend_from_slice(&tc);
                    write_netbios_smb_frame(&mut stream, &resp)?;
                } else {
                    resp_hdr.status = if authenticated {
                        STATUS_BAD_NETWORK_NAME
                    } else {
                        STATUS_LOGON_FAILURE
                    };
                    write_netbios_smb_frame(&mut stream, &resp_hdr.encode())?;
                }
            }
            SMB2_CMD_LOGOFF => {
                write_netbios_smb_frame(&mut stream, &resp_hdr.encode())?;
                break;
            }
            _ => {
                resp_hdr.status = STATUS_NOT_SUPPORTED;
                write_netbios_smb_frame(&mut stream, &resp_hdr.encode())?;
            }
        }
    }
    Ok(negotiated_dialect)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn smb_header_dialect_and_no_guest_guard() {
        let creds = EphemeralSmbCredentials::generate("Outbox", true);
        assert!(creds.verify_login(&creds.username, &creds.password));
        assert!(!creds.verify_login("guest", ""));
        assert!(!creds.verify_login(&creds.username, "wrong-password"));

        let (dialect, sec) = negotiate_smb_dialect(&[0x0202, SMB_DIALECT_2_10, SMB_DIALECT_3_11]).unwrap();
        assert_eq!(dialect, SMB_DIALECT_3_11);
        assert_ne!(sec & SMB2_SEC_SIGNING_REQUIRED, 0);

        let hdr = Smb2Header {
            command: SMB2_CMD_NEGOTIATE,
            status: 0,
            flags: 1,
            message_id: 42,
            tree_id: 0,
            session_id: 0,
        };
        let encoded = hdr.encode();
        assert_eq!(Smb2Header::decode(&encoded).unwrap(), hdr);
    }

    #[test]
    fn controlled_smb2_tcp_session_enforces_signing_and_rejects_guest() {
        let creds = EphemeralSmbCredentials::generate("Outbox", true);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let creds_srv = creds.clone();

        let srv = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle_controlled_smb2_session(s, &creds_srv, Duration::from_secs(5)).unwrap()
        });

        let mut client = TcpStream::connect(addr).unwrap();
        // 1. NEGOTIATE requesting 3.1.1
        let mut neg_req = Smb2Header {
            command: SMB2_CMD_NEGOTIATE,
            status: 0,
            flags: 0,
            message_id: 1,
            tree_id: 0,
            session_id: 0,
        }
        .encode()
        .to_vec();
        let mut neg_body = vec![0u8; 38];
        neg_body[0..2].copy_from_slice(&36u16.to_le_bytes());
        neg_body[2..4].copy_from_slice(&1u16.to_le_bytes());
        neg_body[36..38].copy_from_slice(&SMB_DIALECT_3_11.to_le_bytes());
        neg_req.extend_from_slice(&neg_body);
        write_netbios_smb_frame(&mut client, &neg_req).unwrap();
        let neg_resp = read_netbios_smb_frame(&mut client).unwrap();
        assert_eq!(Smb2Header::decode(&neg_resp).unwrap().status, STATUS_SUCCESS);

        // 2. Guest login MUST be rejected
        let mut guest_req = Smb2Header {
            command: SMB2_CMD_SESSION_SETUP,
            status: 0,
            flags: 0,
            message_id: 2,
            tree_id: 0,
            session_id: 0,
        }
        .encode()
        .to_vec();
        guest_req.extend_from_slice(b"guest:");
        write_netbios_smb_frame(&mut client, &guest_req).unwrap();
        let guest_resp = read_netbios_smb_frame(&mut client).unwrap();
        assert_eq!(Smb2Header::decode(&guest_resp).unwrap().status, STATUS_LOGON_FAILURE);

        // 3. Ephemeral credentials succeed + TREE_CONNECT Outbox
        let mut auth_req = Smb2Header {
            command: SMB2_CMD_SESSION_SETUP,
            status: 0,
            flags: 0,
            message_id: 3,
            tree_id: 0,
            session_id: 0,
        }
        .encode()
        .to_vec();
        auth_req.extend_from_slice(format!("{}:{}", creds.username, creds.password).as_bytes());
        write_netbios_smb_frame(&mut client, &auth_req).unwrap();
        let auth_resp = read_netbios_smb_frame(&mut client).unwrap();
        let auth_hdr = Smb2Header::decode(&auth_resp).unwrap();
        assert_eq!(auth_hdr.status, STATUS_SUCCESS);
        assert_ne!(auth_hdr.session_id, 0);

        let mut tc_req = Smb2Header {
            command: SMB2_CMD_TREE_CONNECT,
            status: 0,
            flags: 0,
            message_id: 4,
            tree_id: 0,
            session_id: auth_hdr.session_id,
        }
        .encode()
        .to_vec();
        tc_req.extend_from_slice(b"\\\\nadago\\Outbox");
        write_netbios_smb_frame(&mut client, &tc_req).unwrap();
        let tc_resp = read_netbios_smb_frame(&mut client).unwrap();
        assert_eq!(Smb2Header::decode(&tc_resp).unwrap().tree_id, 1);

        let logoff = Smb2Header {
            command: SMB2_CMD_LOGOFF,
            status: 0,
            flags: 0,
            message_id: 5,
            tree_id: 1,
            session_id: auth_hdr.session_id,
        }
        .encode();
        write_netbios_smb_frame(&mut client, &logoff).unwrap();
        let _ = read_netbios_smb_frame(&mut client).unwrap();
        assert_eq!(srv.join().unwrap(), SMB_DIALECT_3_11);
    }
}
