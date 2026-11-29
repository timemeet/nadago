//! MTA (互传联盟) BLE Advertisement, Scan Response, and GATT P2P Credential Exchange Codec.

use serde::{Deserialize, Serialize};

use crate::bearer::HotspotUpgradeOffer;
use crate::types::{CoreError, CoreResult, ProtocolKind};

/// Standard MTA 16-bit BLE Service UUIDs (0x3331 discovery, 0x01FF/0x9955 GATT).
pub const MTA_ADV_SERVICE_UUID: u16 = 0x3331;
pub const MTA_GATT_PRIMARY_16BIT: u16 = 0x01FF;
pub const MTA_GATT_ALT_16BIT: u16 = 0x9955;
pub const MTA_GATT_SERVICE_UUID: &str = "000001ff-0000-1000-8000-00805f9b34fb";
pub const MTA_GATT_ALT_SERVICE_UUID: &str = "00009955-0000-1000-8000-00805f9b34fb";
pub const MTA_GATT_STATUS_CHAR_UUID: &str = "00003332-0000-1000-8000-00805f9b34fb";
pub const MTA_GATT_P2P_CHAR_UUID: &str = "00003333-0000-1000-8000-00805f9b34fb";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MtaBrand {
    Xiaomi,
    Oppo,
    Vivo,
    Honor,
    Samsung,
    Meizu,
    Lenovo,
    OnePlus,
    Realme,
    Nadago,
    Unknown(u8),
}

impl MtaBrand {
    pub fn brand_id(self) -> u8 {
        match self {
            MtaBrand::Xiaomi => 0x01,
            MtaBrand::Oppo => 0x02,
            MtaBrand::Vivo => 0x03,
            MtaBrand::Realme => 0x04,
            MtaBrand::OnePlus => 0x05,
            MtaBrand::Meizu => 0x06,
            MtaBrand::Samsung => 0x07,
            MtaBrand::Lenovo => 0x08,
            MtaBrand::Honor => 0x09,
            MtaBrand::Nadago => 0x7E,
            MtaBrand::Unknown(id) => id,
        }
    }

    pub fn from_brand_id(id: u8) -> Self {
        match id {
            0x01 => MtaBrand::Xiaomi,
            0x02 => MtaBrand::Oppo,
            0x03 => MtaBrand::Vivo,
            0x04 => MtaBrand::Realme,
            0x05 => MtaBrand::OnePlus,
            0x06 => MtaBrand::Meizu,
            0x07 => MtaBrand::Samsung,
            0x08 => MtaBrand::Lenovo,
            0x09 => MtaBrand::Honor,
            0x7E => MtaBrand::Nadago,
            other => MtaBrand::Unknown(other),
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            MtaBrand::Xiaomi => "小米互传",
            MtaBrand::Oppo => "OPPO 互传",
            MtaBrand::Vivo => "vivo 互传",
            MtaBrand::Honor => "荣耀分享",
            MtaBrand::Samsung => "三星互传",
            MtaBrand::Meizu => "魅族互传",
            MtaBrand::Lenovo => "联想互传",
            MtaBrand::OnePlus => "一加互传",
            MtaBrand::Realme => "真我互传",
            MtaBrand::Nadago => "Nadago MTA",
            MtaBrand::Unknown(_) => "互传联盟设备",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtaBleAdvertisement {
    pub brand: MtaBrand,
    pub device_id: [u8; 2],
    pub supports_5ghz: bool,
    pub sender_mode: bool,
    pub device_name: String,
}

impl MtaBleAdvertisement {
    /// Encode MTA BLE service data payload (`[ver, brand, flags, id_hi, id_lo, name_len, name...]`).
    pub fn encode(&self) -> Vec<u8> {
        let mut flags = 0u8;
        if self.supports_5ghz {
            flags |= 1 << 0;
        }
        if self.sender_mode {
            flags |= 1 << 1;
        }
        let mut name_bytes = self.device_name.as_bytes();
        if name_bytes.len() > 16 {
            // Respect UTF-8 char boundaries when truncating to 16 bytes for BLE scan response.
            let mut end = 16;
            while end > 0 && !self.device_name.is_char_boundary(end) {
                end -= 1;
            }
            name_bytes = &self.device_name.as_bytes()[..end];
        }
        let mut out = Vec::with_capacity(6 + name_bytes.len());
        out.push(0x01); // MTA BLE payload v1
        out.push(self.brand.brand_id());
        out.push(flags);
        out.extend_from_slice(&self.device_id);
        out.push(name_bytes.len() as u8);
        out.extend_from_slice(name_bytes);
        out
    }

    pub fn decode(data: &[u8]) -> CoreResult<Self> {
        if data.len() < 6 || data[0] != 0x01 {
            return Err(CoreError::Protocol("invalid MTA BLE service data".into()));
        }
        let brand = MtaBrand::from_brand_id(data[1]);
        let flags = data[2];
        let device_id = [data[3], data[4]];
        let name_len = data[5] as usize;
        if 6 + name_len > data.len() {
            return Err(CoreError::Protocol("truncated MTA BLE device name".into()));
        }
        let device_name = String::from_utf8_lossy(&data[6..6 + name_len]).into_owned();
        Ok(Self {
            brand,
            device_id,
            supports_5ghz: (flags & (1 << 0)) != 0,
            sender_mode: (flags & (1 << 1)) != 0,
            device_name,
        })
    }
}

/// GATT P2P credential exchange frame used by MTA before switching to Wi-Fi Direct / SoftAP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtaP2pCredentials {
    pub ssid: String,
    pub psk: String,
    pub mac: String,
    pub go_ip: String,
    pub port: u16,
    pub frequency_mhz: u16,
}

impl MtaP2pCredentials {
    pub fn to_hotspot_offer(&self) -> CoreResult<HotspotUpgradeOffer> {
        let offer = HotspotUpgradeOffer {
            protocol: ProtocolKind::Mta,
            ssid: self.ssid.clone(),
            passphrase: self.psk.clone(),
            gateway_ip: self.go_ip.clone(),
            control_port: self.port,
            frequency_mhz: self.frequency_mhz,
            join_once: true,
        };
        offer.validate()?;
        Ok(offer)
    }

    /// Encode P2P credentials for MTA GATT characteristic (`0x3333` / `0x01FF`) exchange.
    pub fn encode_gatt_json(&self) -> CoreResult<Vec<u8>> {
        self.to_hotspot_offer()?;
        Ok(serde_json::to_vec(self)?)
    }

    pub fn decode_gatt_json(data: &[u8]) -> CoreResult<Self> {
        let creds: Self = serde_json::from_slice(data)?;
        creds.to_hotspot_offer()?;
        Ok(creds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mta_ble_advertisement_handles_cjk_truncation() {
        let adv = MtaBleAdvertisement {
            brand: MtaBrand::Xiaomi,
            device_id: [0x12, 0x34],
            supports_5ghz: true,
            sender_mode: false,
            device_name: "互传演示设备名称超长截断".into(),
        };
        let encoded = adv.encode();
        let decoded = MtaBleAdvertisement::decode(&encoded).unwrap();
        assert_eq!(decoded.brand, MtaBrand::Xiaomi);
        assert_eq!(decoded.device_id, [0x12, 0x34]);
        assert!(decoded.supports_5ghz);
        assert!(!decoded.device_name.is_empty());
        assert!(decoded.device_name.len() <= 16);
    }
}
