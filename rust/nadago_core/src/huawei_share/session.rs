//! Full bidirectional Huawei Share TCP session engine (Sender & Receiver).
//!
//! Runs over any IPv4 TCP bearer (same-LAN Wi-Fi, iPhone/Android Personal Hotspot, or
//! BLE-provisioned HarmonyOS SoftAP). Supports arbitrary multi-file batches, empty files,
//! multi-block large files, Chinese UTF-8 filenames, user reject, and sender cancel.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::huawei_share::crypto::{
    aes256_gcm_decrypt_12, aes256_gcm_decrypt_var_nonce, aes256_gcm_encrypt_12_with_nonce,
    aes256_gcm_encrypt_16, aes256_gcm_encrypt_16_with_nonce, hex_lower, load_peer_rsa2048,
    rsa_oaep_decrypt, rsa_oaep_encrypt, HuaweiIdentity, OaepMgf,
};
use crate::huawei_share::dfile::{
    negotiate_dfile_receiver, negotiate_dfile_sender, receive_dfile_batch, send_dfile_batch,
    OutboundFile,
};
use crate::huawei_share::frame::{
    decode_envelope, encode_envelope, json_null_terminated, read_control_frame,
    unwrap_channel_metadata, wrap_channel_metadata, write_control_frame, ChannelMetaHeader,
    FRAME_MAGIC, META_KIND_CHANNEL_OPEN, META_KIND_DEVICE_INFO, META_KIND_DEVICE_INFO_ACK,
    MODULE_AUTH_ENVELOPE, MODULE_CHANNEL_META, MODULE_OPENING,
};
use crate::huawei_share::tlv::{decode_fields, encode_field};
use crate::types::{CoreError, CoreResult, ProtocolKind, TransferSummary};

const PUBLIC_BUS: &str = "ohos.InterConnection.iShare";

#[derive(Debug, Clone)]
pub struct HuaweiOfferSummary {
    pub sender_name: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub extensions_json: String,
}

fn send_encrypted_tlv<W: Write>(
    stream: &mut W,
    identity_hash: &[u8; 16],
    session_key: &[u8; 32],
    sequence: u64,
    body: &[u8],
) -> CoreResult<()> {
    let (nonce, sealed) = aes256_gcm_encrypt_16(session_key, body)?;
    let env = encode_envelope(identity_hash, 2, &encode_field(1, &nonce)?, &sealed)?;
    write_control_frame(stream, MODULE_AUTH_ENVELOPE, sequence, 0, &env)
}

fn decode_encrypted_tlv(session_key: &[u8; 32], payload: &[u8]) -> CoreResult<Vec<u8>> {
    let env = decode_envelope(payload)?;
    if env.mode != 2 {
        return Err(CoreError::Protocol(format!(
            "expected encrypted envelope mode 2, got {}",
            env.mode
        )));
    }
    let meta = decode_fields(&env.metadata)?;
    let nonce = meta
        .get(&1)
        .ok_or_else(|| CoreError::Protocol("missing GCM nonce in envelope metadata".into()))?;
    aes256_gcm_decrypt_var_nonce(session_key, nonce, &env.body)
}

fn send_channel_meta<W: Write>(
    stream: &mut W,
    session_key: &[u8; 32],
    sequence: u64,
    inner: ChannelMetaHeader,
    body: &[u8],
) -> CoreResult<()> {
    let wrapped = wrap_channel_metadata(session_key, inner, body)?;
    write_control_frame(stream, MODULE_CHANNEL_META, sequence, 0, &wrapped)
}

fn read_exact_bounded<R: Read>(reader: &mut R, len: usize, max: usize) -> CoreResult<Vec<u8>> {
    if len > max {
        return Err(CoreError::Protocol("oversized frame".into()));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

fn collect_outbound_files(paths: &[PathBuf]) -> CoreResult<Vec<OutboundFile>> {
    if paths.is_empty() || paths.len() > 4096 {
        return Err(CoreError::InvalidInput("provide 1..=4096 files to send".into()));
    }
    let mut out = Vec::with_capacity(paths.len());
    for (idx, path) in paths.iter().enumerate() {
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            return Err(CoreError::InvalidInput(format!(
                "path is not a regular file: {}",
                path.display()
            )));
        }
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CoreError::InvalidInput("invalid UTF-8 filename".into()))?
            .to_string();
        out.push(OutboundFile {
            file_id: (idx + 1) as u16,
            path: path.clone(),
            name,
            size: meta.len(),
        });
    }
    Ok(out)
}

/// Connect to a Huawei Share receiver (native HarmonyOS phone or Nadago receiver) and send files.
pub fn send_files_to_peer(
    target: SocketAddr,
    sender_name: &str,
    file_paths: &[PathBuf],
    timeout: Duration,
) -> CoreResult<TransferSummary> {
    eprintln!("[hw_send] step0 start target={target}");
    let files = collect_outbound_files(file_paths)?;
    let identity = HuaweiIdentity::generate()?;
    let mut control = TcpStream::connect_timeout(&target, timeout)?;
    control.set_read_timeout(Some(timeout))?;
    control.set_write_timeout(Some(timeout))?;
    eprintln!("[hw_send] step1 connected");

    let local_ip = match control.local_addr()?.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
    };
    let remote_ip = match control.peer_addr()?.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
    };

    // 1. Module 8: IShareEcologyAuthSession opening
    let opening = json!({
        "CODE": 4,
        "DEVICE_ID": identity.device_id,
        "PEER_NETWORK_ID": identity.device_id,
        "PKG_NAME": PUBLIC_BUS,
        "SRC_BUS_NAME": "IShareEcologyAuthSession",
        "DST_BUS_NAME": "IShareEcologyAuthSession",
        "REQ_ID": "0",
        "API_VERSION": 2,
        "MTU_SIZE": 39968,
        "ROUTE_TYPE": 2,
    });
    write_control_frame(&mut control, MODULE_OPENING, 1, 0, &json_null_terminated(&opening)?)?;
    eprintln!("[hw_send] step2 opening sent, waiting reply");
    let open_reply = read_control_frame(&mut control)?;
    eprintln!("[hw_send] step3 opening reply module={} flags={}", open_reply.module, open_reply.flags);
    if open_reply.module != MODULE_OPENING || open_reply.flags != 1 {
        return Err(CoreError::Protocol("Huawei Share opening rejected".into()));
    }

    // 2. Module 9: Capability negotiation -> OAEP MGF hash negotiation
    let mut cap_inner = encode_field(1, b"1")?;
    cap_inner.extend_from_slice(&encode_field(2, b"1.0.0")?);
    cap_inner.extend_from_slice(&encode_field(3, b"15.0")?);
    cap_inner.extend_from_slice(&encode_field(4, b"ARM64")?);
    let cap_env = encode_envelope(&identity.identity_hash, 0, &[], &encode_field(2, &cap_inner)?)?;
    write_control_frame(&mut control, MODULE_AUTH_ENVELOPE, 2, 0, &cap_env)?;
    eprintln!("[hw_send] step4 capability sent");

    let mut mgf = OaepMgf::Sha1;
    let frame = read_control_frame(&mut control)?;
    if frame.module != MODULE_AUTH_ENVELOPE {
        return Err(CoreError::Protocol("unexpected capability frame module".into()));
    }
    let env = decode_envelope(&frame.payload)?;
    if env.mode == 0 {
        let cap_fields = decode_fields(&env.body)?;
        if let Some(tag3) = cap_fields.get(&3) {
            let sub = decode_fields(tag3)?;
            let ver_bytes = sub.get(&1).map(Vec::as_slice).unwrap_or(b"0");
            let ver_str = std::str::from_utf8(ver_bytes).unwrap_or("0");
            let ver_num: u64 = ver_str.parse().unwrap_or(0);
            mgf = if (ver_num & 1) != 0 {
                OaepMgf::Sha1
            } else {
                OaepMgf::Sha256
            };
        } else if env.body.windows(9).any(|w| w == b"next_recv") {
            let next = read_control_frame(&mut control)?;
            let next_env = decode_envelope(&next.payload)?;
            if next_env.mode != 2 {
                return Err(CoreError::Protocol("expected public-key exchange readiness".into()));
            }
        } else {
            return Err(CoreError::Protocol("unexpected capability response".into()));
        }
    } else if env.mode != 2 {
        return Err(CoreError::Protocol("unexpected capability mode".into()));
    }

    eprintln!("[hw_send] step5 capability reply handled mgf={mgf:?}");
    // 3. Public key exchange
    let pub_body = encode_field(6, &encode_field(1, &identity.public_der)?)?;
    let pub_env = encode_envelope(&identity.identity_hash, 0, &[], &pub_body)?;
    write_control_frame(&mut control, MODULE_AUTH_ENVELOPE, 3, 0, &pub_env)?;

    let mut peer_pub_body = None;
    for _ in 0..8 {
        let f = read_control_frame(&mut control)?;
        if f.module != MODULE_AUTH_ENVELOPE {
            continue;
        }
        let e = decode_envelope(&f.payload)?;
        if e.mode != 2 {
            if e.mode != 0 {
                return Err(CoreError::Protocol("expected peer public key envelope".into()));
            }
            peer_pub_body = Some(e.body);
            break;
        }
    }
    let peer_pub_body =
        peer_pub_body.ok_or_else(|| CoreError::Protocol("missing peer public key".into()))?;
    let peer_der = decode_fields(
        decode_fields(&peer_pub_body)?
            .get(&6)
            .ok_or_else(|| CoreError::Protocol("missing tag 6 in peer key".into()))?,
    )?
    .remove(&2)
    .ok_or_else(|| CoreError::Protocol("missing tag 2 in peer key".into()))?;
    let peer_public = load_peer_rsa2048(&peer_der)?;

    eprintln!("[hw_send] step6 peer pubkey received");
    // 4. RSA-OAEP challenge + AES-GCM session key unwrap
    let mut rng = rand::thread_rng();
    let mut wrap_nonce = [0u8; 16];
    let mut wrap_key = [0u8; 32];
    let mut meta_rand = [0u8; 8];
    rng.fill_bytes(&mut wrap_nonce);
    rng.fill_bytes(&mut wrap_key);
    rng.fill_bytes(&mut meta_rand);

    let mut challenge_secret = Vec::with_capacity(48);
    challenge_secret.extend_from_slice(&wrap_nonce);
    challenge_secret.extend_from_slice(&wrap_key);
    let challenge_plain = encode_field(6, &encode_field(3, &challenge_secret)?)?;
    let challenge_ct = rsa_oaep_encrypt(&peer_public, mgf, &challenge_plain)?;
    let challenge_env = encode_envelope(
        &identity.identity_hash,
        3,
        &encode_field(1, &meta_rand)?,
        &challenge_ct,
    )?;
    write_control_frame(&mut control, MODULE_AUTH_ENVELOPE, 4, 0, &challenge_env)?;

    let resp_frame = read_control_frame(&mut control)?;
    let resp_env = decode_envelope(&resp_frame.payload)?;
    if resp_env.mode != 3 {
        return Err(CoreError::Protocol("expected RSA challenge response".into()));
    }
    let unwrapped = rsa_oaep_decrypt(&identity.private_key, mgf, &resp_env.body)?;
    let encrypted_key = decode_fields(
        decode_fields(&unwrapped)?
            .get(&6)
            .ok_or_else(|| CoreError::Protocol("missing tag 6 in challenge reply".into()))?,
    )?
    .remove(&4)
    .ok_or_else(|| CoreError::Protocol("missing tag 4 in challenge reply".into()))?;
    let session_key_vec = aes256_gcm_decrypt_var_nonce(&wrap_key, &wrap_nonce, &encrypted_key)?;
    if session_key_vec.len() != 32 {
        return Err(CoreError::Crypto("invalid 32-byte session key".into()));
    }
    let mut session_key = [0u8; 32];
    session_key.copy_from_slice(&session_key_vec);

    eprintln!("[hw_send] step7 session key verified");
    // 5. Offer metadata & wait for native decision
    let total_bytes: u64 = files.iter().map(|f| f.size).sum();
    let mut ext_counts: BTreeMap<String, u64> = BTreeMap::new();
    for f in &files {
        let ext = Path::new(&f.name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("bin")
            .to_ascii_lowercase();
        *ext_counts.entry(ext).or_insert(0) += 1;
    }
    let ext_json = serde_json::to_string(&ext_counts)?;
    let count_str = files.len().to_string();
    let total_str = total_bytes.to_string();
    let mut offer_inner = Vec::new();
    for (tag, val) in [
        (1usize, "3"),
        (2, sender_name),
        (3, count_str.as_str()),
        (4, total_str.as_str()),
        (5, "0"),
        (6, count_str.as_str()),
        (7, ext_json.as_str()),
        (16, "0"),
    ] {
        offer_inner.extend_from_slice(&encode_field(tag, val.as_bytes())?);
    }
    send_encrypted_tlv(
        &mut control,
        &identity.identity_hash,
        &session_key,
        5,
        &encode_field(7, &offer_inner)?,
    )?;

    eprintln!("[hw_send] step8 offer sent, waiting decision");
    let mut sequence = 6u64;
    let mut accepted = false;
    for _ in 0..32 {
        let f = read_control_frame(&mut control)?;
        if f.module != MODULE_AUTH_ENVELOPE {
            continue;
        }
        let plain = decode_encrypted_tlv(&session_key, &f.payload)?;
        let top = decode_fields(&plain)?;
        if let Some(cmds) = top.get(&1) {
            for val in decode_fields(cmds)?.values() {
                if val == b"user_reject" || val == b"receiverCancel" {
                    return Err(CoreError::Declined);
                }
                if val == b"user_confirm" {
                    accepted = true;
                    break;
                }
            }
        }
        if accepted {
            break;
        }
    }
    if !accepted {
        return Err(CoreError::Timeout("receiver did not confirm offer".into()));
    }

    eprintln!("[hw_send] step9 user confirmed");
    // 6. Exchange network & device metadata
    let local_ip_str = local_ip.to_string();
    let mut net_inner = Vec::new();
    for tag in [1usize, 2, 3] {
        net_inner.extend_from_slice(&encode_field(tag, &[])?);
    }
    net_inner.extend_from_slice(&encode_field(4, local_ip_str.as_bytes())?);
    send_encrypted_tlv(
        &mut control,
        &identity.identity_hash,
        &session_key,
        sequence,
        &encode_field(4, &net_inner)?,
    )?;
    sequence += 1;
    send_encrypted_tlv(
        &mut control,
        &identity.identity_hash,
        &session_key,
        sequence,
        &encode_field(10, &encode_field(1, local_ip_str.as_bytes())?)?,
    )?;
    sequence += 1;

    // Wait for META_DEVICE_INFO / META_DEVICE_INFO_ACK
    let mut meta_acked = false;
    for _ in 0..12 {
        let f = read_control_frame(&mut control)?;
        if f.module == MODULE_CHANNEL_META {
            let (inner, body) = unwrap_channel_metadata(&session_key, &f.payload)?;
            let trimmed = body.strip_suffix(b"\0").unwrap_or(&body);
            if inner.kind == META_KIND_DEVICE_INFO_ACK && trimmed == b"META_DEVICE_INFO_ACK" {
                meta_acked = true;
                break;
            }
            if inner.kind == META_KIND_DEVICE_INFO {
                let info = json!({
                    "DEVICE_NAME": sender_name,
                    "DEVICE_TYPE_ID": 12,
                    "META_NODE_ID": identity.meta_node_id()?,
                    "FLAG": 100,
                });
                send_channel_meta(&mut control, &session_key, sequence, inner, &serde_json::to_vec(&info)?)?;
                sequence += 1;
                send_channel_meta(
                    &mut control,
                    &session_key,
                    sequence,
                    ChannelMetaHeader {
                        kind: META_KIND_DEVICE_INFO_ACK,
                        module: 5,
                        sequence: inner.sequence,
                        flags: 0,
                    },
                    b"META_DEVICE_INFO_ACK\0",
                )?;
                sequence += 1;
            }
        }
    }
    if !meta_acked {
        return Err(CoreError::Protocol("missing META_DEVICE_INFO_ACK".into()));
    }

    eprintln!("[hw_send] step10 meta acked");
    // 7. Establish preview (module 16) and file (module 17) data channels
    let mut byte_key = [0u8; 32];
    let mut file_key = [0u8; 32];
    rng.fill_bytes(&mut byte_key);
    rng.fill_bytes(&mut file_key);

    let callback = TcpListener::bind((local_ip, 0))?;
    let callback_port = callback.local_addr()?.port();
    eprintln!("[hw_send] step11 callback listener on {local_ip}:{callback_port}");
    send_channel_meta(
        &mut control,
        &session_key,
        sequence,
        ChannelMetaHeader {
            kind: META_KIND_CHANNEL_OPEN,
            module: 16,
            sequence: rng.next_u64(),
            flags: 0,
        },
        &json_null_terminated(&json!({
            "CODE": 3,
            "P2P_IP": local_ip_str,
            "P2P_PORT": callback_port,
            "PROTOCOL_TYPE": 4,
        }))?,
    )?;
    sequence += 1;

    eprintln!("[hw_send] step12 channel-open(16) sent, waiting endpoint");
    let preview_addr = read_channel_endpoint(&mut control, &session_key, 16, remote_ip)?;
    eprintln!("[hw_send] step13 preview endpoint = {preview_addr}");
    let mut preview = TcpStream::connect_timeout(&preview_addr, timeout)?;
    preview.set_read_timeout(Some(timeout))?;
    preview.set_write_timeout(Some(timeout))?;

    eprintln!("[hw_send] step14 preview connected");
    let b64 = base64::engine::general_purpose::STANDARD;
    let hello = json!({
        "API_VERSION": 2,
        "PKG_NAME": PUBLIC_BUS,
        "DEVICE_ID": identity.device_id,
        "TRANS_CAPABILITY": 0,
        "CODE": 1,
        "BUS_NAME": "IShareReceiverBytesSession",
        "CLIENT_BUS_NAME": "IShareSenderBytesSession",
        "MTU_SIZE": 4_194_304,
        "ROUTE_TYPE": 2,
        "BUSINESS_TYPE": 1,
        "TRANS_FLAGS": 2,
        "SESSION_KEY": b64.encode(byte_key),
    });
    let wrapped_hello = wrap_channel_metadata(
        &session_key,
        ChannelMetaHeader {
            kind: FRAME_MAGIC,
            module: 6,
            sequence: rng.next_u64(),
            flags: 0x94,
        },
        &json_null_terminated(&hello)?,
    )?;
    preview.write_all(&wrapped_hello)?;
    preview.flush()?;

    let mut head = [0u8; 24];
    preview.read_exact(&mut head)?;
    let size = u32::from_le_bytes(head[20..24].try_into().unwrap()) as usize;
    if !(28..=65536).contains(&size) {
        return Err(CoreError::Protocol("invalid preview channel reply size".into()));
    }
    let mut rest = read_exact_bounded(&mut preview, size, 65536)?;
    let mut full = Vec::with_capacity(24 + size);
    full.extend_from_slice(&head);
    full.append(&mut rest);
    let (ack_hdr, ack_body) = unwrap_channel_metadata(&session_key, &full)?;
    let ack_json: serde_json::Value =
        serde_json::from_slice(ack_body.strip_suffix(b"\0").unwrap_or(&ack_body))?;
    if ack_hdr.module != 6
        || !matches!(ack_hdr.flags, 0x95 | 0x91)
        || ack_json.get("CODE").and_then(|v| v.as_u64()) != Some(1)
        || ack_json.get("ERR_CODE").is_some()
    {
        return Err(CoreError::Protocol("preview channel rejected".into()));
    }

    // Request file channel (module 17)
    send_channel_meta(
        &mut control,
        &session_key,
        sequence,
        ChannelMetaHeader {
            kind: META_KIND_CHANNEL_OPEN,
            module: 17,
            sequence: rng.next_u64(),
            flags: 0,
        },
        &json_null_terminated(&json!({
            "API_VERSION": 2,
            "PKG_NAME": PUBLIC_BUS,
            "DEVICE_ID": identity.device_id,
            "TRANS_CAPABILITY": 0,
            "MY_CHANNEL_ID": 1,
            "MY_IP": local_ip_str,
            "CODE": 1538,
            "BUSINESS_TYPE": 3,
            "STREAM_TYPE": 255,
            "CHANNEL_TYPE": 1,
            "UDP_CONN_TYPE": 1,
            "BUS_NAME": "IShareReceiverFileSession",
            "CLIENT_BUS_NAME": "IShareSenderFileSession",
            "SESSION_KEY": b64.encode(file_key),
        }))?,
    )?;
    eprintln!("[hw_send] step15 preview hello acked");
    let data_addr = read_channel_endpoint(&mut control, &session_key, 17, remote_ip)?;
    eprintln!("[hw_send] step16 data endpoint = {data_addr}");
    let mut data_stream = TcpStream::connect_timeout(&data_addr, timeout)?;
    data_stream.set_read_timeout(Some(timeout))?;
    data_stream.set_write_timeout(Some(timeout))?;

    // 8. Negotiate DFile, send preview, await previewOK, stream all files!
    eprintln!("[hw_send] step17 data channel connected");
    let cipher = negotiate_dfile_sender(&mut data_stream, &file_key)?;
    eprintln!("[hw_send] step18 dfile negotiated");

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let details = json!({
        "date_added": [now_ms],
        "date_taken": [now_ms],
        "detail_time": ["2026-11-25 00:00:00"],
    });
    let mut preview_inner = encode_field(11, files[0].name.as_bytes())?;
    preview_inner.extend_from_slice(&encode_field(13, &serde_json::to_vec(&details)?)?);
    let preview_tlv = encode_field(8, &preview_inner)?;
    let (inner_nonce, inner_ct) = aes256_gcm_encrypt_16(&session_key, &preview_tlv)?;
    let preview_env = encode_envelope(
        &identity.identity_hash,
        2,
        &encode_field(1, &inner_nonce)?,
        &inner_ct,
    )?;
    let mut p_nonce = [0u8; 12];
    rng.fill_bytes(&mut p_nonce[4..12]);
    let p_ct = aes256_gcm_encrypt_12_with_nonce(&byte_key, &p_nonce, &preview_env)?;
    let p_frame_len = 12 + p_ct.len();
    let mut p_hdr = [0u8; 16];
    p_hdr[0..4].copy_from_slice(&FRAME_MAGIC.to_le_bytes());
    p_hdr[12..16].copy_from_slice(&(p_frame_len as u32).to_le_bytes());
    preview.write_all(&p_hdr)?;
    preview.write_all(&p_nonce)?;
    preview.write_all(&p_ct)?;
    preview.flush()?;
    eprintln!("[hw_send] step19 preview payload sent");

    // The native receiver sends two channel-identity frames on the preview
    // byte channel (device-id prefixed, ~23KB thumbnail manifest + small
    // confirmation, verified against the reference probe: 23496B then 96B)
    // before it signals previewOK on the control channel. Drain both with a
    // generous per-frame timeout instead of a fixed window.
    {
        let mut drained = 0usize;
        let mut frames = 0usize;
        for _ in 0..4 {
            // Wait up to 3s for the initial preview identity frames, then only 300ms
            // after 2 frames so we don't stall 10s waiting for a non-existent 3rd frame.
            let slice_timeout = if frames >= 2 {
                Duration::from_millis(300)
            } else {
                Duration::from_secs(3)
            };
            preview.set_read_timeout(Some(slice_timeout))?;
            let mut p_head = [0u8; 16];
            match preview.read_exact(&mut p_head) {
                Ok(()) => {
                    let p_size =
                        u32::from_le_bytes(p_head[12..16].try_into().unwrap()) as usize;
                    if p_head[0..4] != FRAME_MAGIC.to_le_bytes() || !(28..=65536).contains(&p_size)
                    {
                        return Err(CoreError::Protocol("invalid preview channel frame".into()));
                    }
                    let mut p_body = vec![0u8; p_size];
                    preview.read_exact(&mut p_body)?;
                    drained += 16 + p_size;
                    frames += 1;
                }
                Err(_) => break,
            }
        }
        eprintln!("[hw_send] step19b drained {frames} frames ({drained} bytes) from preview channel");
    }
    preview.set_read_timeout(Some(timeout))?;
    // Explicitly restore blocking mode: the preview drain above leaves the
    // preview socket in a post-timeout state, and on macOS an EAGAIN observed
    // here on the control socket is consistent with non-blocking leakage from
    // sibling socket timeout handling. `set_nonblocking(false)` is idempotent
    // and re-asserts SO_RCVTIMEO-based blocking reads on both channels.
    let _ = control.set_nonblocking(false);
    let _ = preview.set_nonblocking(false);
    control.set_read_timeout(Some(timeout))?;
    control.set_write_timeout(Some(timeout))?;

    // Await previewOK briefly on control channel. Some receivers proceed directly
    // to DFile without an explicit previewOK, so bound this wait to <= 3s instead
    // of the full bulk-transfer timeout (which can be 60-300s for 200 MiB+ files).
    let mut preview_ok = false;
    let preview_wait = timeout.min(Duration::from_secs(3));
    control.set_read_timeout(Some(Duration::from_secs(1)))?;
    let wait_deadline = std::time::Instant::now() + preview_wait;
    'wait: while std::time::Instant::now() < wait_deadline {
        let f = match read_control_frame(&mut control) {
            Ok(f) => f,
            Err(ref e)
                if matches!(
                    e,
                    CoreError::Io(io)
                        if io.kind() == std::io::ErrorKind::WouldBlock
                            || io.kind() == std::io::ErrorKind::TimedOut
                ) =>
            {
                continue 'wait;
            }
            Err(e) => {
                eprintln!("[hw_send] step20x control read failed: {e}");
                return Err(e);
            }
        };
        eprintln!(
            "[hw_send] step20r module={} flags={} len={}",
            f.module,
            f.flags,
            f.payload.len()
        );
        if f.module != MODULE_AUTH_ENVELOPE {
            continue;
        }
        let plain = decode_encrypted_tlv(&session_key, &f.payload)?;
        if let Some(cmd) = decode_fields(&plain)?.get(&1)
            && decode_fields(cmd)?.get(&8).map(Vec::as_slice) == Some(b"previewOK".as_slice())
        {
            preview_ok = true;
            break 'wait;
        }
    }
    control.set_read_timeout(Some(timeout))?;
    if !preview_ok {
        // Some receivers proceed directly to the DFile exchange after the preview
        // handshake without an explicit previewOK on the control channel. Continue
        // streaming and let the DFile DONE exchange decide success or failure.
        eprintln!("[hw_send] step20 previewOK not observed, continuing to DFile");
    } else {
        eprintln!("[hw_send] step20 previewOK received");
    }

    let (metas, chunks) = send_dfile_batch(&mut data_stream, &cipher, &files)?;
    eprintln!("[hw_send] step21 dfile batch complete");
    Ok(TransferSummary {
        protocol: ProtocolKind::HuaweiShare,
        files: metas,
        total_bytes,
        chunks_transferred: chunks,
    })
}

fn read_channel_endpoint(
    control: &mut TcpStream,
    session_key: &[u8; 32],
    module: u32,
    expected_ip: Ipv4Addr,
) -> CoreResult<SocketAddr> {
    for _ in 0..12 {
        let frame = read_control_frame(control)?;
        if frame.module != MODULE_CHANNEL_META {
            continue;
        }
        let (inner, body) = unwrap_channel_metadata(session_key, &frame.payload)?;
        if inner.kind != META_KIND_CHANNEL_OPEN || inner.module != module || inner.flags != 1 {
            continue;
        }
        let reply: serde_json::Value =
            serde_json::from_slice(body.strip_suffix(b"\0").unwrap_or(&body))?;
        let ip_key = if module == 16 { "P2P_IP" } else { "MY_IP" };
        let ip: Ipv4Addr = reply
            .get(ip_key)
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoreError::Protocol("missing channel IP".into()))?
            .parse()
            .map_err(|_| CoreError::Protocol("invalid channel IP".into()))?;
        let port = reply
            .get("P2P_PORT")
            .and_then(|v| v.as_u64())
            .filter(|&p| p > 0 && p < 65536)
            .ok_or_else(|| CoreError::Protocol("invalid channel port".into()))? as u16;
        if ip != expected_ip {
            return Err(CoreError::Protocol("channel endpoint IP mismatch".into()));
        }
        return Ok(SocketAddr::new(IpAddr::V4(ip), port));
    }
    Err(CoreError::Protocol(format!("missing channel {module} endpoint reply")))
}

/// Handle one incoming Huawei Share TCP connection on a Nadago receiver.
/// Calls `decide(&offer)` before writing any byte to disk.
pub fn handle_incoming_session<F>(
    control: TcpStream,
    receiver_name: &str,
    destination: &Path,
    timeout: Duration,
    decide: F,
) -> CoreResult<TransferSummary>
where
    F: FnOnce(&HuaweiOfferSummary) -> bool,
{
    let identity = HuaweiIdentity::generate()?;
    receive_with_identity(control, receiver_name, destination, timeout, &identity, decide)
}

pub(crate) fn receive_with_identity<F>(
    mut control: TcpStream,
    receiver_name: &str,
    destination: &Path,
    timeout: Duration,
    identity: &HuaweiIdentity,
    decide: F,
) -> CoreResult<TransferSummary>
where
    F: FnOnce(&HuaweiOfferSummary) -> bool,
{
    control.set_read_timeout(Some(timeout))?;
    control.set_write_timeout(Some(timeout))?;
    let local_ip = match control.local_addr()?.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
    };

    let open = read_control_frame(&mut control)?;
    let open_json: serde_json::Value =
        serde_json::from_slice(open.payload.strip_suffix(b"\0").unwrap_or(&open.payload))?;
    if open.module != MODULE_OPENING
        || open.flags != 0
        || open_json.get("CODE").and_then(|v| v.as_u64()) != Some(4)
        || open_json.get("DST_BUS_NAME").and_then(|v| v.as_str()) != Some("IShareEcologyAuthSession")
    {
        return Err(CoreError::Protocol("invalid incoming Huawei Share opener".into()));
    }

    write_control_frame(
        &mut control,
        MODULE_OPENING,
        0,
        1,
        &json_null_terminated(&json!({
            "CODE": 4,
            "DEVICE_ID": identity.device_id.to_ascii_lowercase(),
            "PEER_NETWORK_ID": identity.device_id.to_ascii_lowercase(),
            "API_VERSION": 2,
            "PKG_NAME": PUBLIC_BUS,
            "SRC_BUS_NAME": PUBLIC_BUS,
            "DST_BUS_NAME": "IShareEcologyAuthSession",
            "REQ_ID": "0",
            "MTU_SIZE": 39968,
            "ROUTE_TYPE": 2,
        }))?,
    )?;

    // Capability exchange (advertise MGF1-SHA256 via empty tag 1 -> even -> SHA256)
    let cap_frame = read_control_frame(&mut control)?;
    let cap_env = decode_envelope(&cap_frame.payload)?;
    if cap_env.mode != 0 || !decode_fields(&cap_env.body)?.contains_key(&2) {
        return Err(CoreError::Protocol("missing incoming capability request".into()));
    }
    write_control_frame(
        &mut control,
        MODULE_AUTH_ENVELOPE,
        0,
        0,
        &encode_envelope(&identity.identity_hash, 0, &[], &encode_field(3, &encode_field(1, &[])?)?)?,
    )?;

    // Public key exchange
    let pk_frame = read_control_frame(&mut control)?;
    let pk_env = decode_envelope(&pk_frame.payload)?;
    let peer_der = decode_fields(
        decode_fields(&pk_env.body)?
            .get(&6)
            .ok_or_else(|| CoreError::Protocol("missing sender key tag 6".into()))?,
    )?
    .remove(&1)
    .ok_or_else(|| CoreError::Protocol("missing sender key tag 1".into()))?;
    let peer_public = load_peer_rsa2048(&peer_der)?;
    write_control_frame(
        &mut control,
        MODULE_AUTH_ENVELOPE,
        0,
        0,
        &encode_envelope(
            &identity.identity_hash,
            0,
            &[],
            &encode_field(6, &encode_field(2, &identity.public_der)?)?,
        )?,
    )?;

    // Challenge -> generate 32-byte session key & wrap back
    let ch_frame = read_control_frame(&mut control)?;
    let ch_env = decode_envelope(&ch_frame.payload)?;
    if ch_env.mode != 3 {
        return Err(CoreError::Protocol("expected incoming RSA challenge".into()));
    }
    let ch_plain = rsa_oaep_decrypt(&identity.private_key, OaepMgf::Sha256, &ch_env.body)?;
    let ch_secret = decode_fields(
        decode_fields(&ch_plain)?
            .get(&6)
            .ok_or_else(|| CoreError::Protocol("missing challenge tag 6".into()))?,
    )?
    .remove(&3)
    .ok_or_else(|| CoreError::Protocol("missing challenge tag 3".into()))?;
    if ch_secret.len() != 48 {
        return Err(CoreError::Protocol("invalid 48-byte challenge body".into()));
    }
    let wrap_nonce: [u8; 16] = ch_secret[0..16].try_into().unwrap();
    let wrap_key: [u8; 32] = ch_secret[16..48].try_into().unwrap();
    let mut session_key = [0u8; 32];
    let mut meta_rand = [0u8; 8];
    let mut rng = rand::thread_rng();
    rng.fill_bytes(&mut session_key);
    rng.fill_bytes(&mut meta_rand);

    let sealed_sk = aes256_gcm_encrypt_16_with_nonce(&wrap_key, &wrap_nonce, &session_key)?;
    let reply_ct = rsa_oaep_encrypt(
        &peer_public,
        OaepMgf::Sha256,
        &encode_field(6, &encode_field(4, &sealed_sk)?)?,
    )?;
    write_control_frame(
        &mut control,
        MODULE_AUTH_ENVELOPE,
        0,
        0,
        &encode_envelope(
            &identity.identity_hash,
            3,
            &encode_field(1, &meta_rand)?,
            &reply_ct,
        )?,
    )?;

    // Receive offer metadata
    let offer_frame = read_control_frame(&mut control)?;
    let offer_plain = decode_encrypted_tlv(&session_key, &offer_frame.payload)?;
    let desc = decode_fields(
        decode_fields(&offer_plain)?
            .get(&7)
            .ok_or_else(|| CoreError::Protocol("missing offer tag 7".into()))?,
    )?;
    let parse_u64 = |tag: usize| -> u64 {
        desc.get(&tag)
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let file_count = parse_u64(3).max(parse_u64(6)) as usize;
    let total_bytes = parse_u64(4);
    if file_count == 0 || file_count > 4096 {
        return Err(CoreError::Protocol("invalid incoming file count".into()));
    }
    let sender_name = desc
        .get(&2)
        .and_then(|v| std::str::from_utf8(v).ok())
        .unwrap_or("Huawei Share sender")
        .to_string();
    let extensions_json = desc
        .get(&7)
        .and_then(|v| std::str::from_utf8(v).ok())
        .unwrap_or("{}")
        .to_string();
    let offer = HuaweiOfferSummary {
        sender_name,
        file_count,
        total_bytes,
        extensions_json,
    };

    if !decide(&offer) {
        send_encrypted_tlv(
            &mut control,
            &identity.identity_hash,
            &session_key,
            6,
            &encode_field(1, &encode_field(1, b"user_reject")?)?,
        )?;
        return Err(CoreError::Declined);
    }

    // Accepted -> send user_confirm & drive metadata + preview + data channels
    send_encrypted_tlv(
        &mut control,
        &identity.identity_hash,
        &session_key,
        6,
        &encode_field(1, &encode_field(1, b"user_confirm")?)?,
    )?;

    let local_ip_str = local_ip.to_string();
    let node_id = hex_lower(&Sha256::digest(identity.identity_hash));

    // Read sender's network & logical address messages (tags 4 and 10), then push device info + ACK
    for _ in 0..2 {
        let f = read_control_frame(&mut control)?;
        if f.module != MODULE_AUTH_ENVELOPE {
            continue;
        }
        let plain = decode_encrypted_tlv(&session_key, &f.payload)?;
        for (tag, val) in decode_fields(&plain)? {
            if tag == 4 {
                let mut reply = encode_field(1, &[])?;
                reply.extend_from_slice(&encode_field(2, &[])?);
                reply.extend_from_slice(&encode_field(3, b"true")?);
                reply.extend_from_slice(&encode_field(4, local_ip_str.as_bytes())?);
                send_encrypted_tlv(
                    &mut control,
                    &identity.identity_hash,
                    &session_key,
                    0,
                    &encode_field(5, &reply)?,
                )?;
            } else if tag == 10 {
                send_encrypted_tlv(
                    &mut control,
                    &identity.identity_hash,
                    &session_key,
                    0,
                    &encode_field(10, &val)?,
                )?;
            } else if tag == 1 && decode_fields(&val)?.values().any(|v| v == b"senderCancel") {
                return Err(CoreError::Cancelled);
            }
        }
    }

    // Proactively send receiver device info + ACK (matches HarmonyOS receiver flow)
    let resp_id = rng.next_u64();
    send_channel_meta(
        &mut control,
        &session_key,
        0,
        ChannelMetaHeader {
            kind: META_KIND_DEVICE_INFO,
            module: 5,
            sequence: resp_id,
            flags: 0,
        },
        &json_null_terminated(&json!({
            "DEVICE_NAME": receiver_name,
            "DEVICE_TYPE_ID": 12,
            "FLAG": 100,
            "META_AUTH_CAPA": 1,
            "META_NODE_ID": node_id,
            "TOKEN_ID": format!("{}1", "0".repeat(63)),
        }))?,
    )?;
    send_channel_meta(
        &mut control,
        &session_key,
        0,
        ChannelMetaHeader {
            kind: META_KIND_DEVICE_INFO_ACK,
            module: 5,
            sequence: resp_id,
            flags: 0,
        },
        b"META_DEVICE_INFO_ACK\0",
    )?;

    // Channel 16 (preview) setup
    let preview_listener = loop {
        let f = read_control_frame(&mut control)?;
        if f.module != MODULE_CHANNEL_META {
            continue;
        }
        let (inner, _body) = unwrap_channel_metadata(&session_key, &f.payload)?;
        if inner.kind == META_KIND_CHANNEL_OPEN && inner.module == 16 && inner.flags == 0 {
            let listener = TcpListener::bind((local_ip, 0))?;
            let port = listener.local_addr()?.port();
            send_channel_meta(
                &mut control,
                &session_key,
                0,
                ChannelMetaHeader {
                    kind: META_KIND_CHANNEL_OPEN,
                    module: 16,
                    sequence: inner.sequence,
                    flags: 1,
                },
                &json_null_terminated(&json!({
                    "CODE": 3,
                    "P2P_IP": local_ip_str,
                    "P2P_PORT": port,
                    "PROTOCOL_TYPE": 4,
                }))?,
            )?;
            break listener;
        }
    };

    let (mut preview_stream, _) = preview_listener.accept()?;
    preview_stream.set_read_timeout(Some(timeout))?;
    preview_stream.set_write_timeout(Some(timeout))?;

    let mut head = [0u8; 24];
    preview_stream.read_exact(&mut head)?;
    let psize = u32::from_le_bytes(head[20..24].try_into().unwrap()) as usize;
    let mut prest = read_exact_bounded(&mut preview_stream, psize, 65536)?;
    let mut pfull = Vec::with_capacity(24 + psize);
    pfull.extend_from_slice(&head);
    pfull.append(&mut prest);
    let (p_inner, p_body) = unwrap_channel_metadata(&session_key, &pfull)?;
    let p_msg: serde_json::Value =
        serde_json::from_slice(p_body.strip_suffix(b"\0").unwrap_or(&p_body))?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let byte_key_vec = b64
        .decode(
            p_msg
                .get("SESSION_KEY")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CoreError::Protocol("missing preview SESSION_KEY".into()))?,
        )
        .map_err(|_| CoreError::Protocol("invalid base64 byte_key".into()))?;
    if byte_key_vec.len() != 32 {
        return Err(CoreError::Protocol("invalid 32-byte preview key".into()));
    }
    let byte_key: [u8; 32] = byte_key_vec.try_into().unwrap();
    let preview_reply = json_null_terminated(&json!({
        "CODE": 1,
        "API_VERSION": 2,
        "MTU_SIZE": 1_048_576,
        "DEVICE_ID": node_id,
        "PKG_NAME": PUBLIC_BUS,
        "TRANS_CAPABILITY": 0,
        "AUTH_STATE": "",
    }))?;
    preview_stream.write_all(&wrap_channel_metadata(
        &session_key,
        ChannelMetaHeader {
            kind: p_inner.kind,
            module: 6,
            sequence: p_inner.sequence,
            flags: p_inner.flags | 1,
        },
        &preview_reply,
    )?)?;
    preview_stream.flush()?;

    // Wait for channel 17 (file) open request
    let (data_listener, file_key) = loop {
        let f = read_control_frame(&mut control)?;
        if f.module != MODULE_CHANNEL_META {
            continue;
        }
        let (inner, body) = unwrap_channel_metadata(&session_key, &f.payload)?;
        if inner.kind == META_KIND_CHANNEL_OPEN && inner.module == 17 && inner.flags == 0 {
            let msg: serde_json::Value =
                serde_json::from_slice(body.strip_suffix(b"\0").unwrap_or(&body))?;
            let fk_vec = b64
                .decode(
                    msg.get("SESSION_KEY")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| CoreError::Protocol("missing file SESSION_KEY".into()))?,
                )
                .map_err(|_| CoreError::Protocol("invalid base64 file_key".into()))?;
            if fk_vec.len() != 32 {
                return Err(CoreError::Protocol("invalid 32-byte file key".into()));
            }
            let fk: [u8; 32] = fk_vec.try_into().unwrap();
            let listener = TcpListener::bind((local_ip, 0))?;
            let port = listener.local_addr()?.port();
            send_channel_meta(
                &mut control,
                &session_key,
                0,
                ChannelMetaHeader {
                    kind: META_KIND_CHANNEL_OPEN,
                    module: 17,
                    sequence: inner.sequence,
                    flags: 1,
                },
                &json_null_terminated(&json!({
                    "MY_CHANNEL_ID": 1,
                    "P2P_PORT": port,
                    "MY_IP": local_ip_str,
                    "CODE": 1538,
                    "STREAM_TYPE": 255,
                    "PKG_NAME": PUBLIC_BUS,
                    "BUSINESS_TYPE": 3,
                    "API_VERSION": 0,
                    "TRANS_CAPABILITY": 0,
                    "UDP_CHANNEL_CAPABILITY": 0,
                }))?,
            )?;
            break (listener, fk);
        }
    };

    let (mut data_stream, _) = data_listener.accept()?;
    data_stream.set_read_timeout(Some(timeout))?;
    data_stream.set_write_timeout(Some(timeout))?;
    let cipher = negotiate_dfile_receiver(&mut data_stream, &file_key)?;

    // Receive preview frame on preview_stream and confirm previewOK on control
    let mut ph = [0u8; 16];
    preview_stream.read_exact(&mut ph)?;
    if u32::from_le_bytes(ph[0..4].try_into().unwrap()) != FRAME_MAGIC {
        return Err(CoreError::Protocol("invalid preview frame magic".into()));
    }
    let plen = u32::from_le_bytes(ph[12..16].try_into().unwrap()) as usize;
    let pbody = read_exact_bounded(&mut preview_stream, plen, 65536)?;
    let pnonce: [u8; 12] = pbody[0..12].try_into().unwrap();
    let sealed_env = aes256_gcm_decrypt_12(&byte_key, &pnonce, &pbody[12..])?;
    let _preview_tlv = decode_encrypted_tlv(&session_key, &sealed_env)?;
    send_encrypted_tlv(
        &mut control,
        &identity.identity_hash,
        &session_key,
        0,
        &encode_field(1, &encode_field(8, b"previewOK")?)?,
    )?;

    let (files, chunks) = receive_dfile_batch(&mut data_stream, &cipher, destination)?;
    Ok(TransferSummary {
        protocol: ProtocolKind::HuaweiShare,
        total_bytes: files.iter().map(|f| f.size).sum(),
        files,
        chunks_transferred: chunks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn huawei_share_bidirectional_multifile_multiblock_cjk_and_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let dst_dir = tmp.path().join("dst");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        // 192 KiB multi-block + Chinese filename + empty 0-byte file
        let large_data: Vec<u8> = (0..(192 * 1024)).map(|i| (i % 251) as u8).collect();
        let f1 = src_dir.join("鸿蒙跨端测试_192KiB.bin");
        let f2 = src_dir.join("空文件.txt");
        let f3 = src_dir.join("hello.txt");
        fs::write(&f1, &large_data).unwrap();
        fs::write(&f2, b"").unwrap();
        fs::write(&f3, b"Nadago Huawei Share Rust Core!").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dst_clone = dst_dir.clone();

        let receiver_thread = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_incoming_session(
                stream,
                "Nadago iPhone",
                &dst_clone,
                Duration::from_secs(15),
                |offer| {
                    assert_eq!(offer.sender_name, "Nadago Test Sender");
                    assert_eq!(offer.file_count, 3);
                    true
                },
            )
            .unwrap()
        });

        let send_summary = send_files_to_peer(
            addr,
            "Nadago Test Sender",
            &[f1.clone(), f2.clone(), f3.clone()],
            Duration::from_secs(15),
        )
        .unwrap();
        let recv_summary = receiver_thread.join().unwrap();

        assert_eq!(send_summary.files.len(), 3);
        assert_eq!(recv_summary.files.len(), 3);
        assert!(recv_summary.chunks_transferred >= 6); // 4 chunks for 192 KiB + 1 empty + 1 small
        for (s, r) in send_summary.files.iter().zip(recv_summary.files.iter()) {
            assert_eq!(s.name, r.name);
            assert_eq!(s.size, r.size);
            assert_eq!(s.sha256, r.sha256);
            assert_eq!(
                fs::read(s.local_path.as_ref().unwrap()).unwrap(),
                fs::read(r.local_path.as_ref().unwrap()).unwrap()
            );
        }
    }

    #[test]
    fn huawei_share_rejection_writes_zero_files() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("secret.txt");
        let dst = tmp.path().join("dst");
        fs::write(&src, b"do not write").unwrap();
        fs::create_dir_all(&dst).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dst_clone = dst.clone();

        let receiver_thread = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_incoming_session(
                stream,
                "Nadago iPhone",
                &dst_clone,
                Duration::from_secs(10),
                |_offer| false,
            )
        });

        let send_err = send_files_to_peer(addr, "Sender", &[src], Duration::from_secs(10)).unwrap_err();
        assert!(matches!(send_err, CoreError::Declined));
        let recv_err = receiver_thread.join().unwrap().unwrap_err();
        assert!(matches!(recv_err, CoreError::Declined));
        assert_eq!(fs::read_dir(&dst).unwrap().count(), 0);
    }
}
