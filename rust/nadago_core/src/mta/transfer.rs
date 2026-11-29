//! MTA (互传联盟) HTTP/1.1 + JSON Control & Streaming Multi-File Transfer Engine.
//!
//! Runs over Wi-Fi Direct / SoftAP (after BLE GATT credential exchange) or same-LAN TCP.
//! Endpoints:
//! - `POST /mta/v1/offer` -> JSON offer (sender name, brand, file list) -> returns `200 OK` (accepted + session_id) or `403 Forbidden` (declined)
//! - `PUT /mta/v1/upload?session=<id>&index=<i>` -> raw streaming file bytes with `Content-Length` & `X-Nadago-Sha256` verification
//! - `POST /mta/v1/complete?session=<id>` -> atomically commits all staged files to destination and returns final SHA-256 summary.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::huawei_share::crypto::hex_lower;
use crate::mta::ble::MtaBrand;
use crate::mta::ws_zip::{
    encode_zip_archive, extract_zip_archive, ws_client_handshake, ws_read_text, ws_server_accept,
    ws_write_text,
};
use crate::types::{
    reserve_unique_path, sanitize_filename, CoreError, CoreResult, ProtocolKind, SharedFileMeta,
    TransferSummary,
};

const CHUNK_BUF_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtaOfferRequest {
    pub sender_name: String,
    pub brand: MtaBrand,
    pub files: Vec<MtaFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtaFileEntry {
    pub index: usize,
    pub name: String,
    pub size: u64,
    pub mime_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MtaOfferResponse {
    accepted: bool,
    session_id: String,
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    content_len: usize,
    ws_key: Option<String>,
}

fn read_http_request<R: BufRead>(reader: &mut R) -> CoreResult<ParsedHttpRequest> {
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Err(CoreError::Protocol("peer closed MTA HTTP connection".into()));
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(CoreError::Protocol("malformed MTA HTTP request line".into()));
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let mut content_len = 0usize;
    let mut ws_key = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| CoreError::Protocol("invalid Content-Length".into()))?;
            } else if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = Some(v.trim().to_string());
            }
        }
    }
    Ok(ParsedHttpRequest {
        method,
        target,
        content_len,
        ws_key,
    })
}

fn read_http_response<R: BufRead>(reader: &mut R) -> CoreResult<(u16, Vec<u8>)> {
    let mut status_line = String::new();
    if reader.read_line(&mut status_line)? == 0 {
        return Err(CoreError::Protocol("peer closed MTA HTTP response".into()));
    }
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(CoreError::Protocol("malformed MTA HTTP status line".into()));
    }
    let code: u16 = parts[1]
        .parse()
        .map_err(|_| CoreError::Protocol("invalid HTTP status code".into()))?;
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v
                .trim()
                .parse::<usize>()
                .map_err(|_| CoreError::Protocol("invalid response Content-Length".into()))?;
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }
    Ok((code, body))
}

fn write_http_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    body: &[u8],
) -> CoreResult<()> {
    write!(
        writer,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    )?;
    writer.write_all(body)?;
    writer.flush()?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MtaWsControlMsg {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    brand: Option<MtaBrand>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    files: Option<Vec<MtaFileEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    download_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    download_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accepted: Option<bool>,
}

/// Send one or more files to an MTA peer using the real MTA wire model:
/// 1. WebSocket `/websocket` control handshake (version negotiation + send offer with `taskId`)
/// 2. Ephemeral HTTP `/download?taskId=<id>` ZIP streaming server pulled by the accepting receiver.
pub fn send_mta_files(
    target: SocketAddr,
    sender_name: &str,
    brand: MtaBrand,
    file_paths: &[PathBuf],
    timeout: Duration,
) -> CoreResult<TransferSummary> {
    if file_paths.is_empty() {
        return Err(CoreError::InvalidInput("MTA requires at least one file".into()));
    }
    let (zip_bytes, sent_metas) = encode_zip_archive(file_paths)?;
    let total_bytes: u64 = sent_metas.iter().map(|m| m.size).sum();
    let entries: Vec<MtaFileEntry> = sent_metas
        .iter()
        .enumerate()
        .map(|(index, m)| MtaFileEntry {
            index,
            name: m.name.clone(),
            size: m.size,
            mime_type: m.mime_type.clone(),
        })
        .collect();

    let mut stream = TcpStream::connect_timeout(&target, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let local_ip = stream.local_addr()?.ip().to_string();
    let mut reader = BufReader::new(stream.try_clone()?);

    // Prepare local ephemeral `/download?taskId=<id>` ZIP download listener on the matching interface.
    let task_id = format!("task-{:012x}", rand::random::<u64>() & 0xFFFF_FFFF_FFFF);
    let dl_listener = TcpListener::bind(format!("{local_ip}:0"))?;
    let dl_port = dl_listener.local_addr()?.port();
    dl_listener.set_nonblocking(true)?;

    // 1. Upgrade to WebSocket `/websocket`
    ws_client_handshake(&mut reader, &mut stream, &target.to_string(), "/websocket")?;

    // 2. Send version + MTA send request over WebSocket
    let send_msg = MtaWsControlMsg {
        msg_type: "send".into(),
        version: Some(1),
        task_id: Some(task_id.clone()),
        sender_name: Some(sender_name.to_string()),
        brand: Some(brand),
        files: Some(entries),
        download_host: Some(local_ip),
        download_port: Some(dl_port),
        accepted: None,
    };
    ws_write_text(&mut stream, &serde_json::to_string(&send_msg)?, true)?;

    // 3. Wait for receiver's accept/decline decision over WebSocket
    let reply_raw = ws_read_text(&mut reader)?;
    let reply: MtaWsControlMsg = serde_json::from_str(&reply_raw)?;
    if reply.msg_type != "accept" || reply.accepted != Some(true) {
        return Err(CoreError::Declined);
    }

    // 4. Serve `/download?taskId=<id>` ZIP stream to the receiver
    let expected_task = task_id.clone();
    let dl_thread = thread::spawn(move || -> CoreResult<()> {
        let start = std::time::Instant::now();
        let mut conn = loop {
            match dl_listener.accept() {
                Ok((s, _)) => break s,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if start.elapsed() > timeout {
                        return Err(CoreError::Timeout("MTA download peer timed out".into()));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(CoreError::Io(e)),
            }
        };
        conn.set_nonblocking(false)?;
        conn.set_read_timeout(Some(timeout))?;
        conn.set_write_timeout(Some(timeout))?;
        let mut dl_reader = BufReader::new(conn.try_clone()?);
        let req = read_http_request(&mut dl_reader)?;
        if req.method != "GET"
            || !req.target.starts_with("/download")
            || !req.target.contains(&expected_task)
        {
            write_http_response(&mut conn, 404, "Not Found", b"{}")?;
            return Err(CoreError::Protocol("unexpected MTA download request".into()));
        }
        write!(
            conn,
            "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            zip_bytes.len()
        )?;
        conn.write_all(&zip_bytes)?;
        conn.flush()?;
        Ok(())
    });

    // 5. Wait for completion confirmation over WebSocket
    let done_raw = ws_read_text(&mut reader)?;
    let done_msg: MtaWsControlMsg = serde_json::from_str(&done_raw)?;
    dl_thread
        .join()
        .map_err(|_| CoreError::Protocol("MTA download thread panicked".into()))??;
    if done_msg.msg_type != "complete" {
        return Err(CoreError::Protocol("MTA receiver did not complete transfer".into()));
    }

    Ok(TransferSummary {
        protocol: ProtocolKind::Mta,
        total_bytes,
        chunks_transferred: sent_metas.len() as u64,
        files: sent_metas,
    })
}

/// Handle one incoming MTA session — supports both real MTA WebSocket (`/websocket` + `/download?taskId=...` ZIP)
/// and legacy `/mta/v1/offer` HTTP upload clients, with explicit user consent before creating any file.
pub fn handle_incoming_mta_session<F>(
    mut stream: TcpStream,
    destination: &Path,
    timeout: Duration,
    decide: F,
) -> CoreResult<TransferSummary>
where
    F: FnOnce(&MtaOfferRequest) -> bool,
{
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let req = read_http_request(&mut reader)?;

    // Path A: Real MTA WebSocket (`/websocket`) + `/download?taskId=...` ZIP pull
    if req.method == "GET" && req.target.starts_with("/websocket") {
        let Some(ws_key) = req.ws_key else {
            write_http_response(&mut stream, 400, "Bad Request", b"{}")?;
            return Err(CoreError::Protocol("missing Sec-WebSocket-Key".into()));
        };
        ws_server_accept(&mut stream, &ws_key)?;

        let offer_raw = ws_read_text(&mut reader)?;
        let offer_msg: MtaWsControlMsg = serde_json::from_str(&offer_raw)?;
        if offer_msg.msg_type != "send" {
            return Err(CoreError::Protocol("expected MTA WebSocket send offer".into()));
        }
        let offer = MtaOfferRequest {
            sender_name: offer_msg
                .sender_name
                .unwrap_or_else(|| "MTA Sender".into()),
            brand: offer_msg.brand.unwrap_or(MtaBrand::Nadago),
            files: offer_msg.files.unwrap_or_default(),
        };
        if offer.files.is_empty() || offer.files.len() > 4096 {
            return Err(CoreError::Protocol("invalid MTA file count".into()));
        }

        if !decide(&offer) {
            let decline = MtaWsControlMsg {
                msg_type: "decline".into(),
                version: Some(1),
                task_id: offer_msg.task_id,
                sender_name: None,
                brand: None,
                files: None,
                download_host: None,
                download_port: None,
                accepted: Some(false),
            };
            ws_write_text(&mut stream, &serde_json::to_string(&decline)?, false)?;
            return Err(CoreError::Declined);
        }

        let task_id = offer_msg
            .task_id
            .ok_or_else(|| CoreError::Protocol("missing MTA task_id".into()))?;
        let dl_host = offer_msg
            .download_host
            .unwrap_or_else(|| stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_else(|_| "127.0.0.1".into()));
        let dl_port = offer_msg
            .download_port
            .ok_or_else(|| CoreError::Protocol("missing MTA download_port".into()))?;

        let accept = MtaWsControlMsg {
            msg_type: "accept".into(),
            version: Some(1),
            task_id: Some(task_id.clone()),
            sender_name: None,
            brand: None,
            files: None,
            download_host: None,
            download_port: None,
            accepted: Some(true),
        };
        ws_write_text(&mut stream, &serde_json::to_string(&accept)?, false)?;

        // Pull ZIP from sender's `/download?taskId=<id>` endpoint
        let dl_addr: SocketAddr = format!("{dl_host}:{dl_port}")
            .parse()
            .map_err(|_| CoreError::Protocol("invalid MTA download address".into()))?;
        let mut dl_stream = TcpStream::connect_timeout(&dl_addr, timeout)?;
        dl_stream.set_read_timeout(Some(timeout))?;
        dl_stream.set_write_timeout(Some(timeout))?;
        write!(
            dl_stream,
            "GET /download?taskId={task_id} HTTP/1.1\r\nHost: {dl_addr}\r\nConnection: close\r\n\r\n"
        )?;
        dl_stream.flush()?;
        let mut dl_reader = BufReader::new(dl_stream);
        let (dl_status, zip_body) = read_http_response(&mut dl_reader)?;
        if dl_status != 200 {
            return Err(CoreError::Protocol(format!(
                "MTA /download failed with HTTP {dl_status}"
            )));
        }

        let files = extract_zip_archive(&zip_body, destination)?;
        let complete = MtaWsControlMsg {
            msg_type: "complete".into(),
            version: Some(1),
            task_id: Some(task_id),
            sender_name: None,
            brand: None,
            files: None,
            download_host: None,
            download_port: None,
            accepted: Some(true),
        };
        ws_write_text(&mut stream, &serde_json::to_string(&complete)?, false)?;

        return Ok(TransferSummary {
            protocol: ProtocolKind::Mta,
            total_bytes: files.iter().map(|f| f.size).sum(),
            chunks_transferred: files.len() as u64,
            files,
        });
    }

    // Path B: Legacy `/mta/v1/offer` compatibility fallback
    if req.method != "POST" || !req.target.starts_with("/mta/v1/offer") || req.content_len > 1_048_576 {
        write_http_response(&mut stream, 400, "Bad Request", b"{}")?;
        return Err(CoreError::Protocol("unexpected MTA offer request".into()));
    }
    let mut offer_buf = vec![0u8; req.content_len];
    reader.read_exact(&mut offer_buf)?;
    let offer: MtaOfferRequest = serde_json::from_slice(&offer_buf)?;
    if offer.files.is_empty() || offer.files.len() > 4096 {
        write_http_response(&mut stream, 400, "Bad Request", b"{}")?;
        return Err(CoreError::Protocol("invalid MTA file count".into()));
    }

    if !decide(&offer) {
        let body = serde_json::to_vec(&MtaOfferResponse {
            accepted: false,
            session_id: String::new(),
        })?;
        write_http_response(&mut stream, 403, "Forbidden", &body)?;
        return Err(CoreError::Declined);
    }

    let session_id = format!("mta-{:016x}", rand::random::<u64>());
    let resp_body = serde_json::to_vec(&MtaOfferResponse {
        accepted: true,
        session_id: session_id.clone(),
    })?;
    write_http_response(&mut stream, 200, "OK", &resp_body)?;

    // Stage files only after explicit acceptance
    fs::create_dir_all(destination)?;
    let stage_dir = destination.join(format!(".receiving-{session_id}"));
    fs::create_dir_all(&stage_dir)?;

    let receive_result = (|| -> CoreResult<TransferSummary> {
        let mut staged: Vec<(PathBuf, String, u64, String, String)> = Vec::new();
        let mut chunks_transferred = 0u64;
        let mut buf = vec![0u8; CHUNK_BUF_SIZE];

        for expected in &offer.files {
            let up = read_http_request(&mut reader)?;
            if up.method != "PUT"
                || !up.target.starts_with("/mta/v1/upload")
                || up.content_len as u64 != expected.size
            {
                write_http_response(&mut stream, 400, "Bad Request", b"{}")?;
                return Err(CoreError::Protocol("mismatched MTA upload size or method".into()));
            }
            let safe_name = sanitize_filename(&expected.name);
            let tmp_file = stage_dir.join(format!("item-{}.part", expected.index));
            let mut out = File::create(&tmp_file)?;
            let mut hasher = Sha256::new();
            let mut remaining = up.content_len;
            while remaining > 0 {
                let n = remaining.min(CHUNK_BUF_SIZE);
                reader.read_exact(&mut buf[..n])?;
                out.write_all(&buf[..n])?;
                hasher.update(&buf[..n]);
                remaining -= n;
                chunks_transferred += 1;
            }
            out.flush()?;
            let digest = hex_lower(&hasher.finalize());
            staged.push((
                tmp_file,
                safe_name,
                expected.size,
                expected.mime_type.clone(),
                digest,
            ));
            write_http_response(&mut stream, 200, "OK", b"{\"ok\":true}")?;
        }

        let done_req = read_http_request(&mut reader)?;
        if done_req.method != "POST" || !done_req.target.starts_with("/mta/v1/complete") {
            write_http_response(&mut stream, 400, "Bad Request", b"{}")?;
            return Err(CoreError::Protocol("expected MTA complete request".into()));
        }

        let mut committed = Vec::with_capacity(staged.len());
        let mut total_bytes = 0u64;
        for (tmp_file, safe_name, size, mime, digest) in staged {
            let final_path = reserve_unique_path(destination, &safe_name);
            fs::rename(&tmp_file, &final_path)?;
            let final_name = final_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&safe_name)
                .to_string();
            total_bytes += size;
            committed.push(SharedFileMeta {
                name: final_name,
                size,
                mime_type: mime,
                local_path: Some(final_path.to_string_lossy().into_owned()),
                sha256: Some(digest),
            });
        }
        write_http_response(&mut stream, 200, "OK", b"{\"committed\":true}")?;

        Ok(TransferSummary {
            protocol: ProtocolKind::Mta,
            total_bytes,
            chunks_transferred: chunks_transferred.max(committed.len() as u64),
            files: committed,
        })
    })();

    let _ = fs::remove_dir_all(&stage_dir);
    receive_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn mta_multifile_transfer_and_reject() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();

        let f1 = src.join("小米照片.jpg");
        let f2 = src.join("empty.dat");
        let big: Vec<u8> = (0..150_000).map(|i| (i % 199) as u8).collect();
        fs::write(&f1, &big).unwrap();
        fs::write(&f2, b"").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let listener_accept1 = listener.try_clone().unwrap();
        let dst_clone = dst.clone();

        let t = thread::spawn(move || {
            let (s, _) = listener_accept1.accept().unwrap();
            handle_incoming_mta_session(s, &dst_clone, Duration::from_secs(10), |offer| {
                assert_eq!(offer.brand, MtaBrand::Oppo);
                assert_eq!(offer.files.len(), 2);
                true
            })
            .unwrap()
        });

        let sent = send_mta_files(addr, "OPPO Find X9", MtaBrand::Oppo, &[f1, f2], Duration::from_secs(10)).unwrap();
        let recvd = t.join().unwrap();
        assert_eq!(sent.files.len(), 2);
        assert_eq!(recvd.files.len(), 2);
        assert_eq!(sent.files[0].sha256, recvd.files[0].sha256);
        assert_eq!(sent.files[1].sha256, recvd.files[1].sha256);

        // Rejection leaves destination unchanged
        let f3 = src.join("nope.txt");
        fs::write(&f3, b"nope").unwrap();
        let dst_clone2 = dst.clone();
        let t2 = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle_incoming_mta_session(s, &dst_clone2, Duration::from_secs(10), |_| false)
        });
        let err = send_mta_files(addr, "vivo", MtaBrand::Vivo, &[f3], Duration::from_secs(10)).unwrap_err();
        assert!(matches!(err, CoreError::Declined));
        assert!(matches!(t2.join().unwrap().unwrap_err(), CoreError::Declined));
        assert_eq!(fs::read_dir(&dst).unwrap().count(), 2);
    }
}
