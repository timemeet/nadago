//! AirDrop Upper-Layer Transfer Protocol (`/Discover`, `/Ask`, `/Upload`) + POSIX Newc CPIO/Gzip.
//!
//! Runs over AWDL IPv6 sockets (`awdl0` / `nl80211`), Wi-Fi Aware NDP, or LAN TCP.
//! Supports multi-file batches, empty files, CJK UTF-8 filenames, iOS 26.2+ AirDrop Code verification,
//! user rejection before any file creation, and streaming SHA-256 verification.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::airdrop::bplist::{decode_bplist, encode_bplist, PlistValue};
use crate::airdrop::tls::{build_airdrop_client_config, build_airdrop_server_config};
use crate::huawei_share::crypto::hex_lower;
use crate::types::{
    reserve_unique_path, sanitize_filename, CoreError, CoreResult, ProtocolKind, SharedFileMeta,
    TransferSummary,
};

const CPIO_NEWC_MAGIC: &[u8; 6] = b"070701";
const CPIO_TRAILER: &str = "TRAILER!!!";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AirDropDiscoverResponse {
    pub receiver_computer_name: String,
    pub receiver_model_name: String,
    pub supports_airdrop_code: bool,
    pub capabilities: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AirDropFileDescriptor {
    pub file_name: String,
    pub file_type: String,
    pub file_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AirDropAskRequest {
    pub sender_computer_name: String,
    pub sender_model_name: String,
    pub files: Vec<AirDropFileDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub airdrop_code: Option<String>,
}

/// Stream files into any `Write` sink as a gzip-compressed POSIX Newc (`070701`) CPIO archive
/// using 64 KiB fixed buffers so 200 MB+ transfers stay O(1) RAM on mobile devices.
pub fn encode_cpio_gzip_to_writer<W: Write>(
    paths: &[PathBuf],
    sink: W,
) -> CoreResult<(W, Vec<SharedFileMeta>)> {
    let mut encoder = GzEncoder::new(sink, Compression::fast());
    let mut metas = Vec::with_capacity(paths.len());
    let mut buf = [0u8; 64 * 1024];

    for (idx, path) in paths.iter().enumerate() {
        let meta = fs::metadata(path)?;
        let filesize = meta.len() as usize;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CoreError::InvalidInput("invalid filename".into()))?
            .to_string();
        let entry_name = format!("./{name}");
        let name_bytes = entry_name.as_bytes();
        let namesize = name_bytes.len() + 1;

        let header = format!(
            "{}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
            std::str::from_utf8(CPIO_NEWC_MAGIC).unwrap(),
            idx + 1,      // ino
            0o100644u32,  // mode (regular file)
            0u32,         // uid
            0u32,         // gid
            1u32,         // nlink
            0u32,         // mtime
            filesize,     // filesize
            0u32,         // devmajor
            0u32,         // devminor
            0u32,         // rdevmajor
            0u32,         // rdevminor
            namesize,     // namesize
            0u32          // check
        );
        encoder.write_all(header.as_bytes())?;
        encoder.write_all(name_bytes)?;
        encoder.write_all(&[0])?;
        let pad_hdr = (4 - ((110 + namesize) % 4)) % 4;
        if pad_hdr > 0 {
            encoder.write_all(&vec![0u8; pad_hdr])?;
        }

        let mut f = File::open(path)?;
        let mut hasher = Sha256::new();
        let mut rem = filesize;
        while rem > 0 {
            let to_read = rem.min(buf.len());
            f.read_exact(&mut buf[..to_read])?;
            hasher.update(&buf[..to_read]);
            encoder.write_all(&buf[..to_read])?;
            rem -= to_read;
        }
        let pad_data = (4 - (filesize % 4)) % 4;
        if pad_data > 0 {
            encoder.write_all(&vec![0u8; pad_data])?;
        }

        metas.push(SharedFileMeta {
            name,
            size: filesize as u64,
            mime_type: "application/octet-stream".into(),
            local_path: Some(path.to_string_lossy().into_owned()),
            sha256: Some(hex_lower(&hasher.finalize())),
        });
    }

    // Write CPIO trailer
    let trailer_size = CPIO_TRAILER.len() + 1;
    let trailer_hdr = format!(
        "{}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
        std::str::from_utf8(CPIO_NEWC_MAGIC).unwrap(),
        0u32, 0u32, 0u32, 0u32, 1u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, trailer_size, 0u32
    );
    encoder.write_all(trailer_hdr.as_bytes())?;
    encoder.write_all(CPIO_TRAILER.as_bytes())?;
    encoder.write_all(&[0])?;
    let pad = (4 - ((110 + trailer_size) % 4)) % 4;
    if pad > 0 {
        encoder.write_all(&vec![0u8; pad])?;
    }

    let sink = encoder.finish()?;
    Ok((sink, metas))
}

/// Encode files into a gzip-compressed POSIX Newc (`070701`) CPIO archive (the standard AirDrop archive format).
pub fn encode_cpio_gzip(paths: &[PathBuf]) -> CoreResult<(Vec<u8>, Vec<SharedFileMeta>)> {
    encode_cpio_gzip_to_writer(paths, Vec::new())
}

/// Stream-extract a gzip-compressed POSIX Newc CPIO archive from any `Read` source
/// using 64 KiB fixed buffers so 200 MiB+ AirDrop transfers stay O(1) RAM.
pub fn extract_cpio_gzip_from_reader<R: Read>(
    source: R,
    destination: &Path,
) -> CoreResult<Vec<SharedFileMeta>> {
    fs::create_dir_all(destination)?;
    let stage_dir = destination.join(format!(".receiving-ad-{}", rand::random::<u64>()));
    fs::create_dir_all(&stage_dir)?;

    let res = (|| -> CoreResult<Vec<SharedFileMeta>> {
        let mut decoder = GzDecoder::new(source);
        let mut staged: Vec<(PathBuf, String, u64, String)> = Vec::new();
        let mut buf = [0u8; 64 * 1024];

        loop {
            let mut hdr = [0u8; 110];
            if let Err(e) = decoder.read_exact(&mut hdr) {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    break;
                }
                return Err(CoreError::Io(e));
            }
            if &hdr[0..6] != CPIO_NEWC_MAGIC {
                return Err(CoreError::Protocol("invalid CPIO magic".into()));
            }
            let parse_hex = |start: usize| -> CoreResult<u64> {
                let s = std::str::from_utf8(&hdr[start..start + 8])
                    .map_err(|_| CoreError::Protocol("non-ASCII CPIO header".into()))?;
                u64::from_str_radix(s, 16)
                    .map_err(|_| CoreError::Protocol("invalid CPIO hex field".into()))
            };
            let filesize = parse_hex(54)?;
            let namesize = parse_hex(94)? as usize;
            if namesize == 0 || namesize > 4096 {
                return Err(CoreError::Protocol("invalid CPIO filename size".into()));
            }
            let mut name_buf = vec![0u8; namesize];
            decoder.read_exact(&mut name_buf)?;
            let pad_hdr = (4 - ((110 + namesize) % 4)) % 4;
            if pad_hdr > 0 {
                let mut skip = [0u8; 4];
                decoder.read_exact(&mut skip[..pad_hdr])?;
            }
            let raw_name = std::str::from_utf8(&name_buf[..namesize - 1])
                .map_err(|_| CoreError::Protocol("non-UTF8 CPIO filename".into()))?;
            if raw_name == CPIO_TRAILER {
                break;
            }

            let safe_name = sanitize_filename(raw_name.trim_start_matches("./"));
            let tmp_path = stage_dir.join(format!("item-{}.part", staged.len()));
            let mut f = File::create(&tmp_path)?;
            let mut hasher = Sha256::new();
            let mut rem = filesize;
            while rem > 0 {
                let n = (rem as usize).min(buf.len());
                decoder.read_exact(&mut buf[..n])?;
                hasher.update(&buf[..n]);
                f.write_all(&buf[..n])?;
                rem -= n as u64;
            }
            f.flush()?;
            let pad_data = (4 - ((filesize as usize) % 4)) % 4;
            if pad_data > 0 {
                let mut skip = [0u8; 4];
                decoder.read_exact(&mut skip[..pad_data])?;
            }
            staged.push((tmp_path, safe_name, filesize, hex_lower(&hasher.finalize())));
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

/// Extract a gzip-compressed POSIX Newc CPIO archive safely into `destination` (staged + atomic rename).
pub fn extract_cpio_gzip(compressed: &[u8], destination: &Path) -> CoreResult<Vec<SharedFileMeta>> {
    extract_cpio_gzip_from_reader(compressed, destination)
}

struct ChunkedWriter<W: Write> {
    inner: W,
}

impl<W: Write> ChunkedWriter<W> {
    fn new(inner: W) -> Self {
        Self { inner }
    }

    fn finish(mut self) -> std::io::Result<W> {
        self.inner.write_all(b"0\r\n\r\n")?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for ChunkedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        write!(self.inner, "{:X}\r\n", buf.len())?;
        self.inner.write_all(buf)?;
        self.inner.write_all(b"\r\n")?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct ChunkedReader<'a, R: BufRead> {
    reader: &'a mut R,
    remaining: usize,
    eof: bool,
}

impl<'a, R: BufRead> ChunkedReader<'a, R> {
    fn new(reader: &'a mut R) -> Self {
        Self {
            reader,
            remaining: 0,
            eof: false,
        }
    }
}

impl<R: BufRead> Read for ChunkedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.eof || buf.is_empty() {
            return Ok(0);
        }
        while self.remaining == 0 {
            let mut sz_line = String::new();
            if self.reader.read_line(&mut sz_line)? == 0 {
                self.eof = true;
                return Ok(0);
            }
            let hex = sz_line.trim().split(';').next().unwrap_or("");
            let chunk_len = usize::from_str_radix(hex, 16).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunked size")
            })?;
            if chunk_len == 0 {
                loop {
                    let mut tr = String::new();
                    if self.reader.read_line(&mut tr)? == 0 || tr.trim().is_empty() {
                        break;
                    }
                }
                self.eof = true;
                return Ok(0);
            }
            self.remaining = chunk_len;
        }
        let to_read = buf.len().min(self.remaining);
        let n = self.reader.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated chunked body",
            ));
        }
        self.remaining -= n;
        if self.remaining == 0 {
            let mut crlf = [0u8; 2];
            self.reader.read_exact(&mut crlf)?;
        }
        Ok(n)
    }
}

fn read_http_req_headers<R: BufRead>(reader: &mut R) -> CoreResult<(String, String, usize, bool)> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Err(CoreError::Protocol("AirDrop peer closed connection".into()));
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(CoreError::Protocol("malformed AirDrop HTTP request".into()));
    }
    let mut len = 0usize;
    let mut chunked = false;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h)?;
        let t = h.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().unwrap_or(0);
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    Ok((parts[0].to_string(), parts[1].to_string(), len, chunked))
}

fn read_http_req<R: BufRead>(reader: &mut R) -> CoreResult<(String, String, Vec<u8>)> {
    let (method, path, len, chunked) = read_http_req_headers(reader)?;
    if chunked {
        let mut body = Vec::new();
        ChunkedReader::new(reader).read_to_end(&mut body)?;
        return Ok((method, path, body));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body)?;
    }
    Ok((method, path, body))
}

fn read_http_resp<R: BufRead>(reader: &mut R) -> CoreResult<(u16, Vec<u8>)> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Err(CoreError::Protocol("AirDrop peer closed response".into()));
    }
    let code: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| CoreError::Protocol("invalid AirDrop HTTP status".into()))?;
    let mut len = 0usize;
    let mut chunked = false;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h)?;
        let t = h.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().unwrap_or(0);
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    if chunked {
        let mut body = Vec::new();
        loop {
            let mut sz_line = String::new();
            reader.read_line(&mut sz_line)?;
            let hex = sz_line.trim().split(';').next().unwrap_or("");
            let chunk_len = usize::from_str_radix(hex, 16)
                .map_err(|_| CoreError::Protocol("invalid AirDrop chunked size".into()))?;
            if chunk_len == 0 {
                // Consume trailing CRLF/trailers until blank line.
                loop {
                    let mut tr = String::new();
                    if reader.read_line(&mut tr)? == 0 || tr.trim().is_empty() {
                        break;
                    }
                }
                break;
            }
            let start = body.len();
            body.resize(start + chunk_len, 0);
            reader.read_exact(&mut body[start..])?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf)?;
        }
        return Ok((code, body));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body)?;
    }
    Ok((code, body))
}

fn write_http_resp<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> CoreResult<()> {
    write!(
        writer,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    )?;
    writer.write_all(body)?;
    writer.flush()?;
    Ok(())
}

fn plist_get_str(map: &BTreeMap<String, PlistValue>, key: &str) -> Option<String> {
    match map.get(key) {
        Some(PlistValue::String(s)) => Some(s.clone()),
        _ => None,
    }
}

fn plist_get_int(map: &BTreeMap<String, PlistValue>, key: &str) -> Option<i64> {
    match map.get(key) {
        Some(PlistValue::Int(n)) => Some(*n),
        _ => None,
    }
}

fn plist_get_bool(map: &BTreeMap<String, PlistValue>, key: &str) -> Option<bool> {
    match map.get(key) {
        Some(PlistValue::Bool(b)) => Some(*b),
        _ => None,
    }
}

impl AirDropDiscoverResponse {
    pub fn to_bplist(&self) -> CoreResult<Vec<u8>> {
        let mut dict = BTreeMap::new();
        dict.insert(
            "ReceiverComputerName".into(),
            PlistValue::String(self.receiver_computer_name.clone()),
        );
        dict.insert(
            "ReceiverModelName".into(),
            PlistValue::String(self.receiver_model_name.clone()),
        );
        dict.insert(
            "SupportsAirDropCode".into(),
            PlistValue::Bool(self.supports_airdrop_code),
        );
        dict.insert(
            "ReceiverCapabilities".into(),
            PlistValue::Int(self.capabilities as i64),
        );
        encode_bplist(&PlistValue::Dict(dict))
    }

    pub fn decode_auto(body: &[u8]) -> CoreResult<Self> {
        if body.starts_with(b"bplist00") {
            let PlistValue::Dict(dict) = decode_bplist(body)? else {
                return Err(CoreError::Protocol("AirDrop /Discover bplist root not dict".into()));
            };
            Ok(Self {
                receiver_computer_name: plist_get_str(&dict, "ReceiverComputerName")
                    .unwrap_or_else(|| "Apple Device".into()),
                receiver_model_name: plist_get_str(&dict, "ReceiverModelName")
                    .unwrap_or_else(|| "Apple".into()),
                supports_airdrop_code: plist_get_bool(&dict, "SupportsAirDropCode").unwrap_or(false),
                capabilities: plist_get_int(&dict, "ReceiverCapabilities").unwrap_or(1) as u32,
            })
        } else {
            Ok(serde_json::from_slice(body)?)
        }
    }
}

impl AirDropAskRequest {
    pub fn to_bplist(&self) -> CoreResult<Vec<u8>> {
        let mut dict = BTreeMap::new();
        dict.insert(
            "SenderComputerName".into(),
            PlistValue::String(self.sender_computer_name.clone()),
        );
        dict.insert(
            "SenderModelName".into(),
            PlistValue::String(self.sender_model_name.clone()),
        );
        dict.insert("BundleID".into(), PlistValue::String("app.nadago.nadago".into()));
        let mut total_size = 0i64;
        let files_arr = self
            .files
            .iter()
            .map(|f| {
                total_size += f.file_size as i64;
                let mut fd = BTreeMap::new();
                fd.insert("FileName".into(), PlistValue::String(f.file_name.clone()));
                fd.insert("FileType".into(), PlistValue::String(f.file_type.clone()));
                fd.insert(
                    "FileBomPath".into(),
                    PlistValue::String(format!("./{}", f.file_name)),
                );
                fd.insert("FileSize".into(), PlistValue::Int(f.file_size as i64));
                fd.insert("ConvertMediaFormats".into(), PlistValue::Bool(false));
                PlistValue::Dict(fd)
            })
            .collect();
        dict.insert("Files".into(), PlistValue::Array(files_arr));
        dict.insert("TotalSize".into(), PlistValue::Int(total_size));
        if let Some(code) = &self.airdrop_code {
            dict.insert("AirDropCode".into(), PlistValue::String(code.clone()));
        }
        encode_bplist(&PlistValue::Dict(dict))
    }

    pub fn decode_auto(body: &[u8]) -> CoreResult<Self> {
        if body.starts_with(b"bplist00") {
            let PlistValue::Dict(dict) = decode_bplist(body)? else {
                return Err(CoreError::Protocol("AirDrop /Ask bplist root not dict".into()));
            };
            let mut files = Vec::new();
            if let Some(PlistValue::Array(items)) = dict.get("Files") {
                for item in items {
                    if let PlistValue::Dict(fd) = item {
                        files.push(AirDropFileDescriptor {
                            file_name: plist_get_str(fd, "FileName").unwrap_or_else(|| "file".into()),
                            file_type: plist_get_str(fd, "FileType")
                                .unwrap_or_else(|| "public.data".into()),
                            file_size: plist_get_int(fd, "FileSize").unwrap_or(0).max(0) as u64,
                        });
                    }
                }
            }
            Ok(Self {
                sender_computer_name: plist_get_str(&dict, "SenderComputerName")
                    .unwrap_or_else(|| "AirDrop Sender".into()),
                sender_model_name: plist_get_str(&dict, "SenderModelName")
                    .unwrap_or_else(|| "Apple".into()),
                files,
                airdrop_code: plist_get_str(&dict, "AirDropCode"),
            })
        } else {
            Ok(serde_json::from_slice(body)?)
        }
    }
}

/// Run an AirDrop `/Discover` -> `/Ask` -> `/Upload` sender transfer over **HTTPS TLS 1.2/1.3**
/// carrying Apple `bplist00` payloads and POSIX Newc CPIO/Gzip streams.
pub fn send_airdrop_files(
    target: SocketAddr,
    sender_name: &str,
    model_name: &str,
    file_paths: &[PathBuf],
    airdrop_code: Option<String>,
    timeout: Duration,
) -> CoreResult<TransferSummary> {
    if file_paths.is_empty() {
        return Err(CoreError::InvalidInput("AirDrop requires at least one file".into()));
    }
    let mut descriptors = Vec::with_capacity(file_paths.len());
    for path in file_paths {
        let meta = fs::metadata(path)?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CoreError::InvalidInput("invalid filename".into()))?
            .to_string();
        descriptors.push(AirDropFileDescriptor {
            file_name: name,
            file_type: "public.data".into(),
            file_size: meta.len(),
        });
    }

    let tcp = TcpStream::connect_timeout(&target, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;

    let client_cfg = build_airdrop_client_config()?;
    let server_name = ServerName::try_from("airdrop.local".to_string())
        .map_err(|_| CoreError::Crypto("invalid AirDrop SNI".into()))?;
    let tls_conn = ClientConnection::new(client_cfg, server_name)
        .map_err(|e| CoreError::Crypto(format!("AirDrop TLS client init failed: {e}")))?;
    let tls_stream = StreamOwned::new(tls_conn, tcp);
    let mut io_buf = BufReader::new(tls_stream);

    // 1. POST /Discover (Apple bplist00 over HTTPS TLS)
    let disc_req = encode_bplist(&PlistValue::Dict(BTreeMap::new()))?;
    write!(
        io_buf.get_mut(),
        "POST /Discover HTTP/1.1\r\nHost: {target}\r\nUser-Agent: AirDrop/1.0\r\nAccept: */*\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        disc_req.len()
    )?;
    io_buf.get_mut().write_all(&disc_req)?;
    io_buf.get_mut().flush()?;
    let (code, disc_body) = read_http_resp(&mut io_buf)?;
    if code != 200 {
        return Err(CoreError::Protocol(format!("AirDrop /Discover failed: HTTP {code}")));
    }
    let _disc = AirDropDiscoverResponse::decode_auto(&disc_body)?;

    // 2. POST /Ask (Apple bplist00 over HTTPS TLS; zero payload read until approved)
    let ask = AirDropAskRequest {
        sender_computer_name: sender_name.to_string(),
        sender_model_name: model_name.to_string(),
        files: descriptors,
        airdrop_code,
    };
    let ask_body = ask.to_bplist()?;
    write!(
        io_buf.get_mut(),
        "POST /Ask HTTP/1.1\r\nHost: {target}\r\nUser-Agent: AirDrop/1.0\r\nAccept: */*\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        ask_body.len()
    )?;
    io_buf.get_mut().write_all(&ask_body)?;
    io_buf.get_mut().flush()?;
    let (ask_code, _) = read_http_resp(&mut io_buf)?;
    if ask_code == 401 || ask_code == 403 {
        return Err(CoreError::Declined);
    }
    if ask_code != 200 {
        return Err(CoreError::Protocol(format!("AirDrop /Ask failed: HTTP {ask_code}")));
    }

    // 3. POST /Upload (O(1) RAM 64 KiB chunked CPIO+Gzip stream over HTTPS TLS)
    write!(
        io_buf.get_mut(),
        "POST /Upload HTTP/1.1\r\nHost: {target}\r\nUser-Agent: AirDrop/1.0\r\nAccept: */*\r\nContent-Type: application/x-cpio\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )?;
    let (chunked_writer, metas) =
        encode_cpio_gzip_to_writer(file_paths, ChunkedWriter::new(io_buf.get_mut()))?;
    chunked_writer.finish()?;
    let (up_code, _) = read_http_resp(&mut io_buf)?;
    if up_code != 200 {
        return Err(CoreError::Protocol(format!("AirDrop /Upload failed: HTTP {up_code}")));
    }

    Ok(TransferSummary {
        protocol: ProtocolKind::AirDrop,
        total_bytes: metas.iter().map(|m| m.size).sum(),
        chunks_transferred: 1,
        files: metas,
    })
}

fn handle_airdrop_io<S: Read + Write, F>(
    stream: S,
    receiver_name: &str,
    model_name: &str,
    destination: &Path,
    decide: F,
) -> CoreResult<TransferSummary>
where
    F: FnOnce(&AirDropAskRequest) -> bool,
{
    let mut io_buf = BufReader::new(stream);

    // 1. /Discover
    let (_, path1, disc_req_body) = read_http_req(&mut io_buf)?;
    let use_bplist = disc_req_body.starts_with(b"bplist00");
    if path1 != "/Discover" {
        write_http_resp(io_buf.get_mut(), 400, "Bad Request", "application/json", b"{}")?;
        return Err(CoreError::Protocol("expected /Discover".into()));
    }
    let disc_resp = AirDropDiscoverResponse {
        receiver_computer_name: receiver_name.to_string(),
        receiver_model_name: model_name.to_string(),
        supports_airdrop_code: true,
        capabilities: 0x01,
    };
    if use_bplist {
        let body = disc_resp.to_bplist()?;
        write_http_resp(io_buf.get_mut(), 200, "OK", "application/octet-stream", &body)?;
    } else {
        let body = serde_json::to_vec(&disc_resp)?;
        write_http_resp(io_buf.get_mut(), 200, "OK", "application/json", &body)?;
    }

    // 2. /Ask
    let (_, path2, ask_body) = read_http_req(&mut io_buf)?;
    if path2 != "/Ask" {
        write_http_resp(io_buf.get_mut(), 400, "Bad Request", "application/json", b"{}")?;
        return Err(CoreError::Protocol("expected /Ask".into()));
    }
    let ask = AirDropAskRequest::decode_auto(&ask_body)?;
    let ask_is_bplist = ask_body.starts_with(b"bplist00");
    if !decide(&ask) {
        write_http_resp(io_buf.get_mut(), 401, "Unauthorized", "application/json", b"{}")?;
        return Err(CoreError::Declined);
    }
    if ask_is_bplist {
        let mut ok_map = BTreeMap::new();
        ok_map.insert("ReceiverModelName".into(), PlistValue::String(model_name.to_string()));
        ok_map.insert("ReceiverComputerName".into(), PlistValue::String(receiver_name.to_string()));
        let ok_body = encode_bplist(&PlistValue::Dict(ok_map))?;
        write_http_resp(io_buf.get_mut(), 200, "OK", "application/octet-stream", &ok_body)?;
    } else {
        write_http_resp(io_buf.get_mut(), 200, "OK", "application/json", b"{\"accepted\":true}")?;
    }

    // 3. /Upload (O(1) RAM streaming decode for both chunked and Content-Length uploads)
    let (_, path3, up_len, up_chunked) = read_http_req_headers(&mut io_buf)?;
    if path3 != "/Upload" {
        write_http_resp(io_buf.get_mut(), 400, "Bad Request", "application/json", b"{}")?;
        return Err(CoreError::Protocol("expected /Upload".into()));
    }
    let files = if up_chunked {
        extract_cpio_gzip_from_reader(ChunkedReader::new(&mut io_buf), destination)?
    } else {
        extract_cpio_gzip_from_reader((&mut io_buf).take(up_len as u64), destination)?
    };
    write_http_resp(io_buf.get_mut(), 200, "OK", "application/json", b"{\"uploaded\":true}")?;

    Ok(TransferSummary {
        protocol: ProtocolKind::AirDrop,
        total_bytes: files.iter().map(|f| f.size).sum(),
        chunks_transferred: 1,
        files,
    })
}

/// Handle one incoming AirDrop `/Discover` -> `/Ask` -> `/Upload` session.
/// Auto-detects TLS 1.2/1.3 HTTPS (`0x16` ClientHello) vs plaintext HTTP, and `bplist00` vs JSON.
pub fn handle_incoming_airdrop_session<F>(
    stream: TcpStream,
    receiver_name: &str,
    model_name: &str,
    destination: &Path,
    timeout: Duration,
    decide: F,
) -> CoreResult<TransferSummary>
where
    F: FnOnce(&AirDropAskRequest) -> bool,
{
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut peek = [0u8; 1];
    let n = stream.peek(&mut peek)?;
    if n == 1 && peek[0] == 0x16 {
        let srv_cfg = build_airdrop_server_config(receiver_name)?;
        let tls_conn = ServerConnection::new(srv_cfg)
            .map_err(|e| CoreError::Crypto(format!("AirDrop TLS server init failed: {e}")))?;
        let tls_stream = StreamOwned::new(tls_conn, stream);
        handle_airdrop_io(tls_stream, receiver_name, model_name, destination, decide)
    } else {
        handle_airdrop_io(stream, receiver_name, model_name, destination, decide)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn airdrop_discover_ask_upload_cpio_gzip_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();

        let f1 = src.join("隔空投送测试.txt");
        let f2 = src.join("binary.bin");
        fs::write(&f1, b"Hello AirDrop AWDL + CPIO!").unwrap();
        fs::write(&f2, (0..80_000).map(|i| (i % 253) as u8).collect::<Vec<u8>>()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dst_clone = dst.clone();

        let t = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle_incoming_airdrop_session(
                s,
                "Nadago Desktop",
                "PeerDesktop",
                &dst_clone,
                Duration::from_secs(10),
                |ask| ask.airdrop_code.as_deref() == Some("842916"),
            )
            .unwrap()
        });

        let sent = send_airdrop_files(
            addr,
            "Nadago Phone",
            "PeerPhone",
            &[f1, f2],
            Some("842916".into()),
            Duration::from_secs(10),
        )
        .unwrap();
        let recvd = t.join().unwrap();
        assert_eq!(sent.files.len(), 2);
        assert_eq!(recvd.files.len(), 2);
        assert_eq!(sent.files[0].sha256, recvd.files[0].sha256);
        assert_eq!(sent.files[1].sha256, recvd.files[1].sha256);
    }

    #[test]
    fn airdrop_http_resp_parses_chunked_transfer_encoding() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut cursor = BufReader::new(&raw[..]);
        let (code, body) = read_http_resp(&mut cursor).unwrap();
        assert_eq!(code, 200);
        assert_eq!(body, b"hello world");
    }
}
