//! Nadago Core — Independent Memory-Safe Cross-Ecosystem Protocol Kernel.
//!
//! Provides unified, platform-independent implementations of:
//! - Tiered Radio Bearer Ladder (BLE bootstrap -> Wi-Fi Aware NAN 4.0 / SoftAP / Wi-Fi Direct / LAN / AWDL)
//! - Huawei Share compatible protocol (CoAP 5684, 24B framing, custom TLV, RSA-2048 OAEP, AES-GCM, DFile v2)
//! - Mutual Transmission Alliance (MTA: Xiaomi / OPPO / vivo / Honor / Samsung / Meizu) compatible protocol
//! - AirDrop / AWDL link-layer frame & master election + HTTPS/CPIO transfer + iOS 26 Wi-Fi Aware NAN 4.0 bridge
//! - Stable C-ABI FFI for Flutter/Dart (`dart:ffi`) across iOS, Android, macOS, Windows, and HarmonyOS (OHOS).

pub mod airdrop;
pub mod bearer;
pub mod cdp;
pub mod ffi;
pub mod huawei_share;
pub mod mta;
pub mod quick_share_ble;
pub mod receiver_hub;
pub mod smb;
pub mod types;

pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");
