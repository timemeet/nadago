use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Supported native and Nadago protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    QuickShare,
    HuaweiShare,
    Mta,
    AirDrop,
    WifiAwareNadago,
    NadagoLan,
    SmbFallback,
}

impl ProtocolKind {
    pub fn prefix(self) -> &'static str {
        match self {
            ProtocolKind::QuickShare => "qs",
            ProtocolKind::HuaweiShare => "hw",
            ProtocolKind::Mta => "mta",
            ProtocolKind::AirDrop => "ad",
            ProtocolKind::WifiAwareNadago => "nan",
            ProtocolKind::NadagoLan => "nd",
            ProtocolKind::SmbFallback => "smb",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            ProtocolKind::QuickShare => "Quick Share",
            ProtocolKind::HuaweiShare => "华为分享",
            ProtocolKind::Mta => "互传联盟",
            ProtocolKind::AirDrop => "AirDrop / AWDL",
            ProtocolKind::WifiAwareNadago => "Wi-Fi Aware 直连",
            ProtocolKind::NadagoLan => "Nadago 局域网",
            ProtocolKind::SmbFallback => "共享目录 (SMB)",
        }
    }
}

/// Physical/link-layer radio bearers ordered in the Tiered Radio Bearer Ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BearerTier {
    /// Tier 1: Dual-network concurrent Wi-Fi Aware (iOS 26+ WiFiAware <-> Android NAN 4.0)
    WifiAwareNan,
    /// Tier 2A: Native AWDL link (macOS/iOS awdl0 or Linux nl80211 vendor frames)
    Awdl,
    /// Tier 2B: BLE discovery/signaling upgrading to SoftAP / Wi-Fi Direct GO
    BleSoftApUpgrade,
    /// Tier 3: Shared infrastructure Wi-Fi LAN (mDNS / CoAP unicast / TCP)
    WifiLan,
    /// Tier 4: OS-delegated native bridge (e.g. Android 2026 Quick Share <-> AirDrop)
    SystemNativeBridge,
    /// Tier 5: Controlled temporary SMB3 directory fallback
    SmbDirectory,
}

/// Host operating system classification for routing decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPlatform {
    Ios,
    Android,
    HuaweiDualFramework,
    HarmonyOs,
    MacOs,
    Windows,
    Linux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceType {
    Unknown,
    Phone,
    Tablet,
    Computer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub name: String,
    pub device_type: DeviceType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFileMeta {
    pub name: String,
    pub size: u64,
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub id: String,
    pub protocol: ProtocolKind,
    pub bearer: BearerTier,
    pub identity: DeviceIdentity,
    pub address: String,
    pub port: u16,
    pub accepts_sharing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferSummary {
    pub protocol: ProtocolKind,
    pub files: Vec<SharedFileMeta>,
    pub total_bytes: u64,
    pub chunks_transferred: u64,
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid protocol input: {0}")]
    InvalidInput(String),
    #[error("protocol framing or wire error: {0}")]
    Protocol(String),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    #[error("transfer declined by peer")]
    Declined,
    #[error("transfer cancelled")]
    Cancelled,
    #[error("operation timed out: {0}")]
    Timeout(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type CoreResult<T> = Result<T, CoreError>;

/// Sanitize an untrusted remote filename to prevent path traversal while preserving UTF-8 (including CJK).
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("received-file")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|&c| !c.is_control() && c != '/' && c != '\\' && c != '\0')
        .take(180)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "received-file".to_string()
    } else {
        cleaned
    }
}

/// Reserve a unique path in `dir`, appending `(1)`, `(2)`, ... on duplicate names.
pub fn reserve_unique_path(dir: &std::path::Path, filename: &str) -> std::path::PathBuf {
    let safe = sanitize_filename(filename);
    let candidate = dir.join(&safe);
    if !candidate.exists() {
        return candidate;
    }
    let path = std::path::Path::new(&safe);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&safe);
    let ext = path.extension().and_then(|s| s.to_str());
    for index in 1..=9999u32 {
        let next_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem}({index}).{e}"),
            _ => format!("{stem}({index})"),
        };
        let next = dir.join(next_name);
        if !next.exists() {
            return next;
        }
    }
    dir.join(format!("{safe}.copy"))
}
