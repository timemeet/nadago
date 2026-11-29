//! Stable C-ABI FFI surface for Flutter (`dart:ffi`) across iOS, Android, macOS, Windows, and HarmonyOS.
//!
//! All functions return heap-allocated UTF-8 JSON strings that must be freed via `nadago_string_free`.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, CString};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, ToSocketAddrs};
use std::os::raw::c_char;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::airdrop::awdl::AwdlElectionState;
use crate::airdrop::protocol::{handle_incoming_airdrop_session, send_airdrop_files};
use crate::airdrop::wifi_aware::{handle_incoming_wifi_aware_session, send_wifi_aware_files};
use crate::bearer::{
    select_best_route, BleBootstrapPayload, HostCapabilities, PeerTargetProfile,
};
use crate::cdp::{handle_incoming_cdp_session, send_cdp_files, CdpBleBeacon};
use crate::huawei_share::ble::parse_huawei_softap_handoff;
use crate::huawei_share::coap::{decode_discovery_packet, encode_discovery_packet};
use crate::huawei_share::session::{handle_incoming_session, send_files_to_peer};
use crate::mta::ble::{MtaBleAdvertisement, MtaBrand};
use crate::mta::transfer::{handle_incoming_mta_session, send_mta_files};
use crate::quick_share_ble::{QuickShareBandwidthUpgrade, QuickShareBleFastInit};
use crate::receiver_hub::{
    poll_receiver_events, respond_receiver_offer, start_receiver, stop_receiver,
    StartReceiverConfig,
};
use crate::smb::EphemeralSmbCredentials;
use crate::CORE_VERSION;

#[derive(Serialize)]
struct FfiEnvelope<T: Serialize> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn to_c_json<T: Serialize>(res: Result<T, String>) -> *mut c_char {
    let payload = match res {
        Ok(data) => FfiEnvelope {
            ok: true,
            data: Some(data),
            error: None,
        },
        Err(err) => FfiEnvelope {
            ok: false,
            data: None,
            error: Some(err),
        },
    };
    let json = serde_json::to_string(&payload)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"serialization failed"}"#.to_string());
    CString::new(json)
        .unwrap_or_else(|_| CString::new(r#"{"ok":false,"error":"nul byte"}"#).unwrap())
        .into_raw()
}

unsafe fn read_c_str(ptr: *const c_char) -> Result<String, String> {
    if ptr.is_null() {
        return Err("null C string pointer".into());
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(|s| s.to_owned())
        .map_err(|e| format!("invalid UTF-8: {e}"))
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_alloc(len: usize) -> *mut u8 {
    let mut buf = vec![0u8; len.max(1)];
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        let cap = len.max(1);
        unsafe {
            let _ = Vec::from_raw_parts(ptr, cap, cap);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_core_version() -> *mut c_char {
    to_c_json(Ok(serde_json::json!({
        "version": CORE_VERSION,
        "protocols": ["quick_share", "huawei_share", "mta", "airdrop_awdl", "wifi_aware_nan", "windows_cdp"],
        "memorySafeRustCore": true,
    })))
}

#[derive(Deserialize)]
struct RouteInput {
    local: HostCapabilities,
    peer: PeerTargetProfile,
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_select_best_route(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: RouteInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        Ok(select_best_route(&req.local, &req.peer))
    })();
    to_c_json(res)
}

#[derive(Deserialize)]
struct CoapEncodeReq {
    local_ip: String,
    identity_hex: String,
    device_name: String,
    tcp_port: u16,
    mode: u32,
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_huawei_encode_coap(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: CoapEncodeReq = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let ip: Ipv4Addr = req.local_ip.parse().map_err(|_| "invalid IPv4".to_string())?;
        let bytes = encode_discovery_packet(ip, &req.identity_hex, &req.device_name, req.tcp_port, req.mode)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "bytes": bytes }))
    })();
    to_c_json(res)
}

#[derive(Deserialize)]
struct BytesInput {
    bytes: Vec<u8>,
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_huawei_decode_coap(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: BytesInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        decode_discovery_packet(&req.bytes).map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_ble_bootstrap_encode(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let payload: BleBootstrapPayload = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "bytes": payload.encode() }))
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_ble_bootstrap_decode(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: BytesInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        BleBootstrapPayload::decode(&req.bytes).map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_mta_ble_encode(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let adv: MtaBleAdvertisement = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "bytes": adv.encode() }))
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_mta_ble_decode(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: BytesInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        MtaBleAdvertisement::decode(&req.bytes).map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

#[derive(Deserialize)]
struct AwdlPsfReq {
    mac: [u8; 6],
    metric: u32,
    channel: u8,
    tx_counter: u16,
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_awdl_build_psf(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: AwdlPsfReq = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let state = AwdlElectionState::new(req.mac, req.metric, req.channel);
        let frame = state.build_psf(req.tx_counter, 0);
        let ipv6 = AwdlElectionState::mac_to_link_local_ipv6(req.mac);
        Ok(serde_json::json!({
            "frameBytes": frame.encode(),
            "linkLocalIpv6": ipv6.to_string(),
            "channelSequence": frame.channel_sequence,
        }))
    })();
    to_c_json(res)
}

#[derive(Deserialize)]
struct SendReq {
    target_addr: String,
    sender_name: String,
    file_paths: Vec<String>,
    #[serde(default)]
    brand: Option<MtaBrand>,
    #[serde(default)]
    model_name: Option<String>,
    #[serde(default)]
    airdrop_code: Option<String>,
    #[serde(default)]
    pairing_secret: Option<String>,
    #[serde(default = "default_timeout_secs")]
    timeout_secs: u64,
}

fn default_timeout_secs() -> u64 {
    25
}

#[cfg(unix)]
unsafe extern "C" {
    fn if_nametoindex(ifname: *const c_char) -> u32;
}

fn parse_scope_id(scope: &str) -> Result<u32, String> {
    if let Ok(id) = scope.parse::<u32>() {
        return Ok(id);
    }
    #[cfg(unix)]
    {
        let c_name = CString::new(scope).map_err(|_| "invalid interface name".to_string())?;
        let idx = unsafe { if_nametoindex(c_name.as_ptr()) };
        if idx != 0 {
            return Ok(idx);
        }
    }
    Err(format!("unknown network interface scope: {scope}"))
}

/// Resolve a target endpoint string supporting:
/// - Standard `IPv4:port` and `[IPv6]:port`
/// - Scoped link-local IPv6 `[fe80::...%<scope_id_or_ifname>]:port` (e.g. `awdl0`)
/// - Hostname resolution (`host.local:port`) via `ToSocketAddrs`
pub(crate) fn resolve_target_addr(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((inside, port_part)) = rest.split_once("]:")
        && let Some((ip_str, scope_str)) = inside.split_once('%')
    {
        let ip: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| format!("invalid IPv6 address: {ip_str}"))?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| format!("invalid port: {port_part}"))?;
        let scope_id = parse_scope_id(scope_str)?;
        return Ok(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id)));
    }
    let mut resolved = trimmed
        .to_socket_addrs()
        .map_err(|e| format!("unable to resolve target address '{trimmed}': {e}"))?;
    let addrs: Vec<SocketAddr> = resolved.by_ref().collect();
    if let Some(v4) = addrs.iter().find(|a| a.is_ipv4()) {
        return Ok(*v4);
    }
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| format!("no socket address resolved for '{trimmed}'"))
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_huawei_send(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: SendReq = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let addr = resolve_target_addr(&req.target_addr)?;
        let paths: Vec<PathBuf> = req.file_paths.into_iter().map(PathBuf::from).collect();
        send_files_to_peer(addr, &req.sender_name, &paths, Duration::from_secs(req.timeout_secs))
            .map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_mta_send(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: SendReq = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let addr = resolve_target_addr(&req.target_addr)?;
        let paths: Vec<PathBuf> = req.file_paths.into_iter().map(PathBuf::from).collect();
        send_mta_files(
            addr,
            &req.sender_name,
            req.brand.unwrap_or(MtaBrand::Nadago),
            &paths,
            Duration::from_secs(req.timeout_secs),
        )
        .map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_airdrop_send(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: SendReq = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let addr = resolve_target_addr(&req.target_addr)?;
        let paths: Vec<PathBuf> = req.file_paths.into_iter().map(PathBuf::from).collect();
        send_airdrop_files(
            addr,
            &req.sender_name,
            req.model_name.as_deref().unwrap_or("Nadago"),
            &paths,
            req.airdrop_code,
            Duration::from_secs(req.timeout_secs),
        )
        .map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_wifi_aware_send(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: SendReq = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let addr = resolve_target_addr(&req.target_addr)?;
        let paths: Vec<PathBuf> = req.file_paths.into_iter().map(PathBuf::from).collect();
        let secret = req.pairing_secret.unwrap_or_else(|| "nadago-nan-default".into());
        let (summary, pin) = send_wifi_aware_files(
            addr,
            secret.as_bytes(),
            &req.sender_name,
            &paths,
            Duration::from_secs(req.timeout_secs),
        )
        .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "summary": summary, "pin": pin }))
    })();
    to_c_json(res)
}

#[derive(Deserialize)]
struct LoopbackSelftestReq {
    protocol: String,
    source_paths: Vec<String>,
    destination_dir: String,
    #[serde(default = "default_accept")]
    accept: bool,
}

fn default_accept() -> bool {
    true
}

/// Self-contained one-shot loopback end-to-end verification entry point callable over Dart FFI.
#[unsafe(no_mangle)]
pub extern "C" fn nadago_run_loopback_transfer(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: LoopbackSelftestReq = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let paths: Vec<PathBuf> = req.source_paths.into_iter().map(PathBuf::from).collect();
        let dst = PathBuf::from(&req.destination_dir);
        let accept = req.accept;

        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let timeout = Duration::from_secs(15);

        match req.protocol.as_str() {
            "huawei_share" => {
                let dst_c = dst.clone();
                let t = std::thread::spawn(move || {
                    let (s, _) = listener.accept().map_err(|e| e.to_string())?;
                    handle_incoming_session(s, "Nadago Receiver", &dst_c, timeout, |_| accept)
                        .map_err(|e| e.to_string())
                });
                let sent = send_files_to_peer(addr, "Nadago Sender", &paths, timeout)
                    .map_err(|e| e.to_string())?;
                let recvd = t.join().map_err(|_| "receiver thread panicked".to_string())??;
                Ok(serde_json::json!({ "sent": sent, "received": recvd }))
            }
            "mta" => {
                let dst_c = dst.clone();
                let t = std::thread::spawn(move || {
                    let (s, _) = listener.accept().map_err(|e| e.to_string())?;
                    handle_incoming_mta_session(s, &dst_c, timeout, |_| accept)
                        .map_err(|e| e.to_string())
                });
                let sent = send_mta_files(addr, "Nadago Sender", MtaBrand::Xiaomi, &paths, timeout)
                    .map_err(|e| e.to_string())?;
                let recvd = t.join().map_err(|_| "receiver thread panicked".to_string())??;
                Ok(serde_json::json!({ "sent": sent, "received": recvd }))
            }
            "airdrop" => {
                let dst_c = dst.clone();
                let t = std::thread::spawn(move || {
                    let (s, _) = listener.accept().map_err(|e| e.to_string())?;
                    handle_incoming_airdrop_session(s, "Nadago Desktop", "PeerDesktop", &dst_c, timeout, |_| accept)
                        .map_err(|e| e.to_string())
                });
                let sent = send_airdrop_files(addr, "Nadago Phone", "PeerPhone", &paths, Some("123456".into()), timeout)
                    .map_err(|e| e.to_string())?;
                let recvd = t.join().map_err(|_| "receiver thread panicked".to_string())??;
                Ok(serde_json::json!({ "sent": sent, "received": recvd }))
            }
            "wifi_aware" => {
                let dst_c = dst.clone();
                let t = std::thread::spawn(move || {
                    let (s, _) = listener.accept().map_err(|e| e.to_string())?;
                    handle_incoming_wifi_aware_session(s, b"nadago-ffi-nan", &dst_c, timeout, |_, _| accept)
                        .map_err(|e| e.to_string())
                });
                let (sent, pin_s) = send_wifi_aware_files(addr, b"nadago-ffi-nan", "Nadago iPhone", &paths, timeout)
                    .map_err(|e| e.to_string())?;
                let (recvd, pin_r) = t.join().map_err(|_| "receiver thread panicked".to_string())??;
                Ok(serde_json::json!({ "sent": sent, "received": recvd, "senderPin": pin_s, "receiverPin": pin_r }))
            }
            "cdp" => {
                let dst_c = dst.clone();
                let t = std::thread::spawn(move || {
                    let (s, _) = listener.accept().map_err(|e| e.to_string())?;
                    handle_incoming_cdp_session(s, &dst_c, timeout, |_| accept)
                        .map_err(|e| e.to_string())
                });
                let sent = send_cdp_files(addr, "Nadago Win11", &paths, timeout)
                    .map_err(|e| e.to_string())?;
                let recvd = t.join().map_err(|_| "receiver thread panicked".to_string())??;
                Ok(serde_json::json!({ "sent": sent, "received": recvd }))
            }
            other => Err(format!("unknown protocol: {other}")),
        }
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_receiver_start(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let cfg: StartReceiverConfig = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        start_receiver(cfg).map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_receiver_poll_events(handle: u64) -> *mut c_char {
    let events = poll_receiver_events(handle);
    to_c_json(Ok(serde_json::json!({ "events": events })))
}

#[derive(Deserialize)]
struct ReceiverRespondReq {
    handle: u64,
    transfer_id: String,
    accept: bool,
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_receiver_respond(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: ReceiverRespondReq = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "accepted": respond_receiver_offer(req.handle, &req.transfer_id, req.accept)
        }))
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_receiver_stop(handle: u64) -> *mut c_char {
    to_c_json(Ok(serde_json::json!({ "stopped": stop_receiver(handle) })))
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_quick_share_ble_encode(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let init: QuickShareBleFastInit = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "bytes": init.encode() }))
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_quick_share_ble_decode(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: BytesInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        QuickShareBleFastInit::decode(&req.bytes).map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_huawei_softap_handoff_parse(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: BytesInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        parse_huawei_softap_handoff(&req.bytes).map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_quick_share_upgrade_encode(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let up: QuickShareBandwidthUpgrade =
            serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "bytes": up.encode_protobuf() }))
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_quick_share_upgrade_decode(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: BytesInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        QuickShareBandwidthUpgrade::decode_protobuf(&req.bytes).map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_cdp_ble_encode(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let beacon: CdpBleBeacon = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "bytes": beacon.encode() }))
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_cdp_send(input_json: *const c_char) -> *mut c_char {
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: SendReq = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let addr = resolve_target_addr(&req.target_addr)?;
        let paths: Vec<PathBuf> = req.file_paths.into_iter().map(PathBuf::from).collect();
        send_cdp_files(addr, &req.sender_name, &paths, Duration::from_secs(req.timeout_secs))
            .map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn nadago_smb_ephemeral_credentials(input_json: *const c_char) -> *mut c_char {
    #[derive(Deserialize)]
    struct SmbReq {
        share_name: String,
        #[serde(default = "default_accept")]
        read_only: bool,
    }
    let res = (|| -> Result<_, String> {
        let raw = unsafe { read_c_str(input_json)? };
        let req: SmbReq = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        Ok(EphemeralSmbCredentials::generate(&req.share_name, req.read_only))
    })();
    to_c_json(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_version_and_route_json_roundtrip() {
        let ptr = nadago_core_version();
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
        nadago_string_free(ptr);
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["data"]["memorySafeRustCore"], true);
    }

    #[test]
    fn resolve_target_addr_supports_ipv4_scoped_ipv6_and_localhost() {
        assert_eq!(
            resolve_target_addr("127.0.0.1:5684").unwrap(),
            "127.0.0.1:5684".parse().unwrap()
        );
        let numeric = resolve_target_addr("[fe80::1%12]:8770").unwrap();
        match numeric {
            SocketAddr::V6(v6) => {
                assert_eq!(v6.port(), 8770);
                assert_eq!(v6.scope_id(), 12);
            }
            _ => panic!("expected IPv6"),
        }
        #[cfg(target_os = "macos")]
        {
            let named = resolve_target_addr("[fe80::1%lo0]:8770").unwrap();
            match named {
                SocketAddr::V6(v6) => assert!(v6.scope_id() > 0),
                _ => panic!("expected IPv6"),
            }
        }
        let resolved = resolve_target_addr("localhost:8770").unwrap();
        assert_eq!(resolved.port(), 8770);
        assert!(resolve_target_addr("[fe80::1%no_such_iface_999]:8770").is_err());
    }

    #[test]
    fn ffi_quick_share_ble_decode_and_huawei_softap_handoff() {
        let enc_in = CString::new(
            r#"{"version":0,"init_type":"notify","adjusted_tx_power":-10,"endpoint_token":[1,2,3,4]}"#,
        )
        .unwrap();
        let enc_ptr = nadago_quick_share_ble_encode(enc_in.as_ptr());
        let enc_json: serde_json::Value =
            serde_json::from_str(unsafe { CStr::from_ptr(enc_ptr) }.to_str().unwrap()).unwrap();
        nadago_string_free(enc_ptr);
        assert_eq!(enc_json["ok"], true);

        let dec_in = CString::new(serde_json::json!({ "bytes": enc_json["data"]["bytes"] }).to_string()).unwrap();
        let dec_ptr = nadago_quick_share_ble_decode(dec_in.as_ptr());
        let dec_json: serde_json::Value =
            serde_json::from_str(unsafe { CStr::from_ptr(dec_ptr) }.to_str().unwrap()).unwrap();
        nadago_string_free(dec_ptr);
        assert_eq!(dec_json["ok"], true);
        assert_eq!(dec_json["data"]["endpoint_token"], serde_json::json!([1, 2, 3, 4]));

        let handoff = br#"{"ssid":"DIRECT-HW-TEST","psk":"NadagoPass123","ip":"192.168.49.1","port":5684,"freq":5180}"#;
        let h_in = CString::new(serde_json::json!({ "bytes": handoff.to_vec() }).to_string()).unwrap();
        let h_ptr = nadago_huawei_softap_handoff_parse(h_in.as_ptr());
        let h_json: serde_json::Value =
            serde_json::from_str(unsafe { CStr::from_ptr(h_ptr) }.to_str().unwrap()).unwrap();
        nadago_string_free(h_ptr);
        assert_eq!(h_json["ok"], true);
        assert_eq!(h_json["data"]["ssid"], "DIRECT-HW-TEST");
        assert_eq!(h_json["data"]["gateway_ip"], "192.168.49.1");
    }
}
