//! Mutual Transmission Alliance (互传联盟 / MTA) independent protocol engine.
//!
//! Interoperates with Xiaomi, OPPO, vivo, Honor, Samsung, Meizu, OnePlus, realme, and Lenovo
//! native cross-brand sharing over BLE discovery/GATT + Wi-Fi Direct / SoftAP + HTTP streaming.

pub mod ble;
pub mod transfer;
pub mod ws_zip;
