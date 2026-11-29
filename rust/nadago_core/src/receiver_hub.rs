//! Stateful Live Receiver Hub for all Nadago Rust protocols.
//!
//! Spawns real TCP listeners for `huawei_share`, `mta`, `airdrop`, and `wifi_aware`,
//! emits structured `IncomingOffer` / `TransferFinished` events to Dart FFI, and parks each
//! inbound session on a condition variable until the user explicitly approves or rejects it.

use std::collections::{HashMap, VecDeque};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::airdrop::protocol::handle_incoming_airdrop_session;
use crate::airdrop::wifi_aware::handle_incoming_wifi_aware_session;
use crate::cdp::handle_incoming_cdp_session;
use crate::huawei_share::crypto::HuaweiIdentity;
use crate::huawei_share::session::receive_with_identity as handle_incoming_huawei_session;
use crate::mta::transfer::handle_incoming_mta_session;
use crate::types::{CoreError, CoreResult, SharedFileMeta};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReceiverEvent {
    IncomingOffer {
        transfer_id: String,
        peer_id: String,
        peer_name: String,
        files: Vec<SharedFileMeta>,
        pin: String,
    },
    TransferFinished {
        transfer_id: String,
        outcome: String,
        files: Vec<SharedFileMeta>,
    },
    ReceivingStopped {
        reason: String,
    },
}

struct PendingDecision {
    state: Mutex<Option<bool>>,
    signal: Condvar,
}

impl PendingDecision {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            signal: Condvar::new(),
        }
    }

    fn resolve(&self, accept: bool) -> bool {
        let mut guard = self.state.lock().unwrap();
        if guard.is_some() {
            return false;
        }
        *guard = Some(accept);
        self.signal.notify_all();
        true
    }

    fn wait(&self, timeout: Duration) -> bool {
        let guard = self.state.lock().unwrap();
        if let Some(val) = *guard {
            return val;
        }
        let (guard, _) = self.signal.wait_timeout_while(guard, timeout, |v| v.is_none()).unwrap();
        guard.unwrap_or(false)
    }
}

struct LiveReceiver {
    stop: Arc<AtomicBool>,
    events: Arc<Mutex<VecDeque<ReceiverEvent>>>,
    pending: Arc<Mutex<HashMap<String, Arc<PendingDecision>>>>,
}

static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
static NEXT_TRANSFER: AtomicU64 = AtomicU64::new(1);

fn registry() -> &'static Mutex<HashMap<u64, Arc<LiveReceiver>>> {
    static REG: OnceLock<Mutex<HashMap<u64, Arc<LiveReceiver>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Clone, Deserialize)]
pub struct StartReceiverConfig {
    pub protocol: String,
    pub bind_ip: Option<String>,
    pub device_name: String,
    pub destination_dir: String,
    #[serde(default)]
    pub model_name: Option<String>,
    #[serde(default)]
    pub pairing_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StartedReceiver {
    pub discovery_identity: Option<String>,
    pub handle: u64,
    pub port: u16,
    pub protocol: String,
}

pub fn start_receiver(cfg: StartReceiverConfig) -> CoreResult<StartedReceiver> {
    let bind_ip = cfg.bind_ip.as_deref().unwrap_or("0.0.0.0");
    let listener = TcpListener::bind(format!("{bind_ip}:0"))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();

    // Native senders bind discovery to the public key used during authentication.
    let identity = (cfg.protocol == "huawei_share").then(HuaweiIdentity::generate).transpose()?.map(Arc::new);
    let discovery_identity = identity.as_ref().map(|key| key.device_id.clone());
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let stop = Arc::new(AtomicBool::new(false));
    let events = Arc::new(Mutex::new(VecDeque::new()));
    let pending: Arc<Mutex<HashMap<String, Arc<PendingDecision>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let receiver = Arc::new(LiveReceiver {
        stop: stop.clone(),
        events: events.clone(),
        pending: pending.clone(),
    });
    registry().lock().unwrap().insert(handle, receiver);

    let proto = cfg.protocol.clone();
    let dest = PathBuf::from(cfg.destination_dir);
    let device_name = cfg.device_name;
    let model_name = cfg.model_name.unwrap_or_else(|| "Nadago".into());
    let pairing_secret = cfg
        .pairing_secret
        .unwrap_or_else(|| "nadago-nan-4.0".into())
        .into_bytes();

    thread::spawn(move || {
        let timeout = Duration::from_secs(60);
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, peer_addr)) => {
                    let _ = stream.set_nonblocking(false);
                    let transfer_id =
                        format!("rx-{}", NEXT_TRANSFER.fetch_add(1, Ordering::Relaxed));
                    let peer_id = peer_addr.ip().to_string();
                    let ev = events.clone();
                    let pend = pending.clone();
                    let p = proto.clone();
                    let d = dest.clone();
                    let name = device_name.clone();
                    let model = model_name.clone();
                    let secret = pairing_secret.clone();
                    let identity = identity.clone();

                    thread::spawn(move || {
                        let decision_gate = Arc::new(PendingDecision::new());
                        let push_offer = |sender: String, files: Vec<SharedFileMeta>, pin: String| {
                            pend.lock()
                                .unwrap()
                                .insert(transfer_id.clone(), decision_gate.clone());
                            ev.lock().unwrap().push_back(ReceiverEvent::IncomingOffer {
                                transfer_id: transfer_id.clone(),
                                peer_id: peer_id.clone(),
                                peer_name: sender,
                                files,
                                pin,
                            });
                            let accepted = decision_gate.wait(Duration::from_secs(65));
                            pend.lock().unwrap().remove(&transfer_id);
                            accepted
                        };

                        let outcome_res = match p.as_str() {
                            "huawei_share" => handle_incoming_huawei_session(
                                stream,
                                &name,
                                &d,
                                timeout,
                                identity.as_deref().expect("Huawei receiver identity"),
                                |offer| {
                                    let files = vec![SharedFileMeta {
                                        name: format!("{} 个文件", offer.file_count),
                                        size: offer.total_bytes,
                                        mime_type: "application/octet-stream".into(),
                                        local_path: None,
                                        sha256: None,
                                    }];
                                    push_offer(offer.sender_name.clone(), files, "HWSH".into())
                                },
                            ),
                            "mta" => handle_incoming_mta_session(stream, &d, timeout, |offer| {
                                let files = offer
                                    .files
                                    .iter()
                                    .map(|f| SharedFileMeta {
                                        name: f.name.clone(),
                                        size: f.size,
                                        mime_type: f.mime_type.clone(),
                                        local_path: None,
                                        sha256: None,
                                    })
                                    .collect();
                                push_offer(offer.sender_name.clone(), files, "MTA".into())
                            }),
                            "airdrop" => handle_incoming_airdrop_session(
                                stream,
                                &name,
                                &model,
                                &d,
                                timeout,
                                |ask| {
                                    let files = ask
                                        .files
                                        .iter()
                                        .map(|f| SharedFileMeta {
                                            name: f.file_name.clone(),
                                            size: f.file_size,
                                            mime_type: f.file_type.clone(),
                                            local_path: None,
                                            sha256: None,
                                        })
                                        .collect();
                                    push_offer(
                                        ask.sender_computer_name.clone(),
                                        files,
                                        ask.airdrop_code
                                            .clone()
                                            .unwrap_or_else(|| "AWDL".into()),
                                    )
                                },
                            ),
                            "wifi_aware" => handle_incoming_wifi_aware_session(
                                stream,
                                &secret,
                                &d,
                                timeout,
                                |offer, pin| {
                                    let files = offer
                                        .files
                                        .iter()
                                        .map(|(fname, fsize)| SharedFileMeta {
                                            name: fname.clone(),
                                            size: *fsize,
                                            mime_type: "application/octet-stream".into(),
                                            local_path: None,
                                            sha256: None,
                                        })
                                        .collect();
                                    push_offer(offer.sender_name.clone(), files, pin.to_string())
                                },
                            )
                            .map(|(summary, _)| summary),
                            "cdp" => handle_incoming_cdp_session(stream, &d, timeout, |offer| {
                                let files = offer
                                    .files
                                    .iter()
                                    .map(|(fname, fsize)| SharedFileMeta {
                                        name: fname.clone(),
                                        size: *fsize,
                                        mime_type: "application/octet-stream".into(),
                                        local_path: None,
                                        sha256: None,
                                    })
                                    .collect();
                                push_offer(offer.sender_name.clone(), files, "WIN11".into())
                            }),
                            other => Err(CoreError::InvalidInput(format!(
                                "unsupported receiver protocol: {other}"
                            ))),
                        };

                        pend.lock().unwrap().remove(&transfer_id);
                        match outcome_res {
                            Ok(summary) => {
                                ev.lock().unwrap().push_back(ReceiverEvent::TransferFinished {
                                    transfer_id,
                                    outcome: "complete".into(),
                                    files: summary.files,
                                });
                            }
                            Err(err) => {
                                let outcome = match err {
                                    CoreError::Declined => "declined",
                                    CoreError::Cancelled => "cancelled",
                                    CoreError::Timeout(_) => "timed_out",
                                    CoreError::Io(_) => "disconnected",
                                    _ => "failed",
                                };
                                ev.lock().unwrap().push_back(ReceiverEvent::TransferFinished {
                                    transfer_id,
                                    outcome: outcome.into(),
                                    files: Vec::new(),
                                });
                            }
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    events.lock().unwrap().push_back(ReceiverEvent::ReceivingStopped {
                        reason: e.to_string(),
                    });
                    break;
                }
            }
        }
    });

    Ok(StartedReceiver {
        discovery_identity,
        handle,
        port,
        protocol: cfg.protocol,
    })
}

pub fn poll_receiver_events(handle: u64) -> Vec<ReceiverEvent> {
    let maybe = registry().lock().unwrap().get(&handle).cloned();
    match maybe {
        Some(rx) => rx.events.lock().unwrap().drain(..).collect(),
        None => Vec::new(),
    }
}

pub fn respond_receiver_offer(handle: u64, transfer_id: &str, accept: bool) -> bool {
    let maybe = registry().lock().unwrap().get(&handle).cloned();
    let Some(rx) = maybe else {
        return false;
    };
    let gate = rx.pending.lock().unwrap().get(transfer_id).cloned();
    match gate {
        Some(g) => g.resolve(accept),
        None => false,
    }
}

pub fn stop_receiver(handle: u64) -> bool {
    let maybe = registry().lock().unwrap().remove(&handle);
    let Some(rx) = maybe else {
        return false;
    };
    rx.stop.store(true, Ordering::Release);
    for gate in rx.pending.lock().unwrap().values() {
        gate.resolve(false);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::SocketAddr;

    use crate::huawei_share::session::send_files_to_peer;

    #[test]
    fn huawei_opening_matches_advertised_identity() {
        use crate::huawei_share::frame::{MODULE_OPENING, read_control_frame, write_control_frame};
        let dir = tempfile::tempdir().unwrap();
        let receiver = start_receiver(StartReceiverConfig {
            protocol: "huawei_share".into(),
            bind_ip: Some("127.0.0.1".into()),
            device_name: "Test".into(),
            destination_dir: dir.path().display().to_string(),
            model_name: None,
            pairing_secret: None,
        }).unwrap();
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", receiver.port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let opening = br#"{"CODE":4,"DST_BUS_NAME":"IShareEcologyAuthSession"}"#;
        write_control_frame(&mut stream, MODULE_OPENING, 1, 0, opening).unwrap();
        let reply = read_control_frame(&mut stream).unwrap();
        let json: serde_json::Value = serde_json::from_slice(reply.payload.strip_suffix(&[0]).unwrap_or(&reply.payload)).unwrap();
        assert_eq!(json["DEVICE_ID"], receiver.discovery_identity.unwrap().to_lowercase());
        stop_receiver(receiver.handle);
    }

    #[test]
    fn live_interactive_receiver_accepts_and_delivers_files() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("hello-live.txt");
        let dst = tmp.path().join("received");
        fs::write(&src, b"Live interactive Rust receiver hub!").unwrap();

        let started = start_receiver(StartReceiverConfig {
            protocol: "huawei_share".into(),
            bind_ip: Some("127.0.0.1".into()),
            device_name: "Nadago Live Receiver".into(),
            destination_dir: dst.to_string_lossy().into_owned(),
            model_name: None,
            pairing_secret: None,
        })
        .unwrap();

        let addr: SocketAddr = format!("127.0.0.1:{}", started.port).parse().unwrap();
        let src_clone = src.clone();
        let sender = thread::spawn(move || {
            send_files_to_peer(addr, "HarmonyOS Sender", &[src_clone], Duration::from_secs(15))
                .unwrap()
        });

        let mut offer_id = None;
        for _ in 0..800 {
            for ev in poll_receiver_events(started.handle) {
                if let ReceiverEvent::IncomingOffer { transfer_id, .. } = ev {
                    offer_id = Some(transfer_id);
                }
            }
            if offer_id.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let id = offer_id.expect("expected incoming offer");
        assert!(respond_receiver_offer(started.handle, &id, true));

        let sent = sender.join().unwrap();
        let mut finished_files = Vec::new();
        for _ in 0..400 {
            for ev in poll_receiver_events(started.handle) {
                if let ReceiverEvent::TransferFinished {
                    outcome, files, ..
                } = ev
                {
                    assert_eq!(outcome, "complete");
                    finished_files = files;
                }
            }
            if !finished_files.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }

        assert_eq!(finished_files.len(), 1);
        assert_eq!(finished_files[0].sha256, sent.files[0].sha256);
        assert!(stop_receiver(started.handle));
    }
}
