//! Independent Huawei Share compatible protocol engine.
//!
//! Wire-compatible with HarmonyOS 5/6/7 native Huawei Share (`IShareEcologyAuthSession`,
//! CoAP UDP 5684 `device_discover`, 24B `0xBABEFACE` framing, high-bit-final varint TLV,
//! RSA-2048 OAEP + AES-256-GCM key exchange, preview byte channel, and DFile v2 encrypted
//! multi-block streaming file channel).

pub mod ble;
pub mod coap;
pub mod crypto;
pub mod dfile;
pub mod frame;
pub mod session;
pub mod tlv;
