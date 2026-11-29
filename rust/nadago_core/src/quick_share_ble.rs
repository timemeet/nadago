//! Quick Share v2 Off-Router BLE Fast Initiation (`0xFEF3`) & Bandwidth Upgrade Framing.
//!
//! Enables non-GMS Android (Huawei dual-framework), iOS, HarmonyOS, and desktop Nadago hosts
//! to discover native Quick Share peers over BLE without a shared Wi-Fi router and negotiate
//! `WIFI_HOTSPOT` / `WIFI_DIRECT` / `WIFI_AWARE` data-path upgrades.

use serde::{Deserialize, Serialize};

use crate::bearer::HotspotUpgradeOffer;
use crate::types::{CoreError, CoreResult, ProtocolKind};

/// Google Nearby / Quick Share 16-bit BLE Service UUID (`0xFEF3`).
pub const QUICK_SHARE_BLE_SERVICE_UUID: u16 = 0xFEF3;
pub const QUICK_SHARE_FAST_INIT_UUID: &str = "0000FEF3-0000-1000-8000-00805F9B34FB";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FastInitiationType {
    Notify = 0,
    Silent = 1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickShareBleFastInit {
    pub version: u8,
    pub init_type: FastInitiationType,
    pub adjusted_tx_power: i8,
    pub endpoint_token: [u8; 4],
}

impl QuickShareBleFastInit {
    /// Encode a compact Quick Share Fast Initiation BLE service-data payload.
    pub fn encode(&self) -> Vec<u8> {
        let header = ((self.version & 0x07) << 5) | (((self.init_type as u8) & 0x07) << 2);
        let mut out = Vec::with_capacity(8);
        out.extend_from_slice(&[0xFC, 0x12, 0x8E]); // Nearby Fast Initiation model prefix
        out.push(header);
        out.push(self.adjusted_tx_power as u8);
        out.extend_from_slice(&self.endpoint_token);
        out
    }

    pub fn decode(data: &[u8]) -> CoreResult<Self> {
        if data.len() < 9 || data[0..3] != [0xFC, 0x12, 0x8E] {
            return Err(CoreError::Protocol("invalid Quick Share BLE Fast Initiation frame".into()));
        }
        let header = data[3];
        let version = (header >> 5) & 0x07;
        let init_type = match (header >> 2) & 0x07 {
            0 => FastInitiationType::Notify,
            _ => FastInitiationType::Silent,
        };
        let adjusted_tx_power = data[4] as i8;
        let mut endpoint_token = [0u8; 4];
        endpoint_token.copy_from_slice(&data[5..9]);
        Ok(Self {
            version,
            init_type,
            adjusted_tx_power,
            endpoint_token,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickShareUpgradeMedium {
    WifiHotspot,
    WifiDirect,
    WifiLan,
    WifiAware,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickShareBandwidthUpgrade {
    pub medium: QuickShareUpgradeMedium,
    pub ssid: Option<String>,
    pub password: Option<String>,
    pub gateway_ip: String,
    pub port: u16,
    pub frequency_mhz: u16,
}

impl QuickShareBandwidthUpgrade {
    pub fn to_hotspot_offer(&self) -> CoreResult<HotspotUpgradeOffer> {
        let ssid = self
            .ssid
            .clone()
            .ok_or_else(|| CoreError::InvalidInput("missing SSID for hotspot upgrade".into()))?;
        let passphrase = self
            .password
            .clone()
            .ok_or_else(|| CoreError::InvalidInput("missing passphrase for hotspot upgrade".into()))?;
        let offer = HotspotUpgradeOffer {
            protocol: ProtocolKind::QuickShare,
            ssid,
            passphrase,
            gateway_ip: self.gateway_ip.clone(),
            control_port: self.port,
            frequency_mhz: self.frequency_mhz,
            join_once: true,
        };
        offer.validate()?;
        Ok(offer)
    }

    /// Encode a independent Nearby Connections `BandwidthUpgradeNegotiationFrame` Protobuf wire payload
    /// (field 1=medium varint, 2=ssid, 3=password, 4=gateway_ip, 5=port varint, 6=frequency_mhz varint).
    pub fn encode_protobuf(&self) -> Vec<u8> {
        fn push_varint(buf: &mut Vec<u8>, mut v: u64) {
            loop {
                let mut byte = (v & 0x7F) as u8;
                v >>= 7;
                if v != 0 {
                    byte |= 0x80;
                }
                buf.push(byte);
                if v == 0 {
                    break;
                }
            }
        }
        fn push_str(buf: &mut Vec<u8>, field: u32, s: &str) {
            push_varint(buf, ((field as u64) << 3) | 2);
            push_varint(buf, s.len() as u64);
            buf.extend_from_slice(s.as_bytes());
        }
        let mut out = Vec::new();
        let med_id: u64 = match self.medium {
            QuickShareUpgradeMedium::WifiHotspot => 4,
            QuickShareUpgradeMedium::WifiLan => 5,
            QuickShareUpgradeMedium::WifiAware => 6,
            QuickShareUpgradeMedium::WifiDirect => 8,
        };
        push_varint(&mut out, 1 << 3);
        push_varint(&mut out, med_id);
        if let Some(ssid) = &self.ssid {
            push_str(&mut out, 2, ssid);
        }
        if let Some(pw) = &self.password {
            push_str(&mut out, 3, pw);
        }
        push_str(&mut out, 4, &self.gateway_ip);
        push_varint(&mut out, 5 << 3);
        push_varint(&mut out, self.port as u64);
        push_varint(&mut out, 6 << 3);
        push_varint(&mut out, self.frequency_mhz as u64);
        out
    }

    pub fn decode_protobuf(raw: &[u8]) -> CoreResult<Self> {
        fn read_varint(data: &[u8], cursor: &mut usize) -> CoreResult<u64> {
            let mut shift = 0u32;
            let mut out = 0u64;
            while *cursor < data.len() && shift < 64 {
                let b = data[*cursor];
                *cursor += 1;
                out |= ((b & 0x7F) as u64) << shift;
                if (b & 0x80) == 0 {
                    return Ok(out);
                }
                shift += 7;
            }
            Err(CoreError::Protocol("truncated Quick Share protobuf varint".into()))
        }
        let mut cursor = 0usize;
        let mut medium = QuickShareUpgradeMedium::WifiLan;
        let mut ssid = None;
        let mut password = None;
        let mut gateway_ip = String::new();
        let mut port = 0u16;
        let mut frequency_mhz = 0u16;

        while cursor < raw.len() {
            let tag = read_varint(raw, &mut cursor)?;
            let field = (tag >> 3) as u32;
            let wire = (tag & 0x07) as u8;
            match (field, wire) {
                (1, 0) => {
                    medium = match read_varint(raw, &mut cursor)? {
                        4 => QuickShareUpgradeMedium::WifiHotspot,
                        6 => QuickShareUpgradeMedium::WifiAware,
                        8 => QuickShareUpgradeMedium::WifiDirect,
                        _ => QuickShareUpgradeMedium::WifiLan,
                    };
                }
                (2, 2) | (3, 2) | (4, 2) => {
                    let len = read_varint(raw, &mut cursor)? as usize;
                    if cursor + len > raw.len() {
                        return Err(CoreError::Protocol("truncated Quick Share protobuf string".into()));
                    }
                    let s = std::str::from_utf8(&raw[cursor..cursor + len])
                        .map_err(|_| CoreError::Protocol("invalid UTF-8 in Quick Share upgrade".into()))?
                        .to_string();
                    cursor += len;
                    match field {
                        2 => ssid = Some(s),
                        3 => password = Some(s),
                        _ => gateway_ip = s,
                    }
                }
                (5, 0) => port = read_varint(raw, &mut cursor)? as u16,
                (6, 0) => frequency_mhz = read_varint(raw, &mut cursor)? as u16,
                (_, 0) => {
                    let _ = read_varint(raw, &mut cursor)?;
                }
                (_, 2) => {
                    let len = read_varint(raw, &mut cursor)? as usize;
                    if cursor + len > raw.len() {
                        return Err(CoreError::Protocol("truncated unknown protobuf field".into()));
                    }
                    cursor += len;
                }
                _ => return Err(CoreError::Protocol("unsupported Quick Share protobuf wire type".into())),
            }
        }
        Ok(Self {
            medium,
            ssid,
            password,
            gateway_ip,
            port,
            frequency_mhz,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_share_ble_fast_init_and_upgrade_roundtrip() {
        let init = QuickShareBleFastInit {
            version: 0,
            init_type: FastInitiationType::Notify,
            adjusted_tx_power: -59,
            endpoint_token: [0x11, 0x22, 0x33, 0x44],
        };
        let raw = init.encode();
        let decoded = QuickShareBleFastInit::decode(&raw).unwrap();
        assert_eq!(decoded, init);

        let upgrade = QuickShareBandwidthUpgrade {
            medium: QuickShareUpgradeMedium::WifiHotspot,
            ssid: Some("DIRECT-QS-AB12".into()),
            password: Some("QuickShare2026".into()),
            gateway_ip: "192.168.49.1".into(),
            port: 37412,
            frequency_mhz: 5180,
        };
        let offer = upgrade.to_hotspot_offer().unwrap();
        assert_eq!(offer.protocol, ProtocolKind::QuickShare);
        assert!(offer.join_once);

        let pb = upgrade.encode_protobuf();
        let decoded_pb = QuickShareBandwidthUpgrade::decode_protobuf(&pb).unwrap();
        assert_eq!(decoded_pb, upgrade);
    }
}
