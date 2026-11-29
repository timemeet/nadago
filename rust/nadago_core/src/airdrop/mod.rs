//! Dual-track AirDrop / AWDL + iOS 26 Wi-Fi Aware (NAN 4.0) Engine.
//!
//! Combines:
//! 1. Hardcore AWDL IEEE 802.11 vendor-specific action frame codec, master election & radio backend trait.
//! 2. Apple Continuity AirDrop BLE beacon codec (Company ID 0x004C, Type 0x05).
//! 3. AirDrop `/Discover`, `/Ask` (including iOS 26.2+ AirDrop Code), `/Upload` with streaming POSIX CPIO+Gzip.
//! 4. iOS 26+ `WiFiAware` <-> Android `WifiAwareManager` (NAN 4.0) dual-network concurrent transfer protocol.

pub mod awdl;
pub mod ble;
pub mod bplist;
pub mod protocol;
pub mod tls;
pub mod wifi_aware;
