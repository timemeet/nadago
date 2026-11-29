//! Huawei Share BLE Discovery & SoftAP Wakeup Codec (HarmonyOS / Petal Interconnect compatible).
//!
//! Enables iPhone Nadago to discover nearby HarmonyOS devices and exchange either:
//! - Same-LAN IPv4 + CoAP port (bypassing Apple's restricted multicast entitlement), OR
//! - Off-router SoftAP credentials (`NEHotspotConfiguration(joinOnce: true)`).

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::bearer::HotspotUpgradeOffer;
use crate::types::{CoreError, CoreResult, ProtocolKind};

/// Huawei BLE Company Identifier (0x027D) & standard Huawei Share / DSoftBus service UUIDs.
pub const HUAWEI_BLE_COMPANY_ID: u16 = 0x027D;
pub const HUAWEI_SHARE_BLE_SERVICE_UUID: &str = "0000FDCE-0000-1000-8000-00805F9B34FB";
pub const HUAWEI_SHARE_GATT_CTRL_UUID: &str = "0000FDCF-0000-1000-8000-00805F9B34FB";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HuaweiBleBeacon {
    pub version: u8,
    pub device_type_id: u8,
    pub accepts_sharing: bool,
    pub softap_ready: bool,
    pub identity_prefix: [u8; 6],
    pub lan_ipv4: Option<Ipv4Addr>,
    pub coap_or_tcp_port: u16,
}

impl HuaweiBleBeacon {
    /// Encode compact BLE manufacturer data (17 bytes, fits within legacy 31-byte ADV_IND).
    pub fn encode(&self) -> Vec<u8> {
        let mut flags = 0u8;
        if self.accepts_sharing {
            flags |= 1 << 0;
        }
        if self.softap_ready {
            flags |= 1 << 1;
        }
        if self.lan_ipv4.is_some() {
            flags |= 1 << 2;
        }
        let mut out = Vec::with_capacity(17);
        out.extend_from_slice(&HUAWEI_BLE_COMPANY_ID.to_le_bytes());
        out.push(self.version);
        out.push(self.device_type_id);
        out.push(flags);
        out.extend_from_slice(&self.identity_prefix);
        out.extend_from_slice(&self.lan_ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED).octets());
        out.extend_from_slice(&self.coap_or_tcp_port.to_be_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> CoreResult<Self> {
        if data.len() < 17 {
            return Err(CoreError::Protocol("truncated Huawei BLE beacon".into()));
        }
        let company = u16::from_le_bytes([data[0], data[1]]);
        if company != HUAWEI_BLE_COMPANY_ID {
            return Err(CoreError::Protocol("non-Huawei BLE company ID".into()));
        }
        let flags = data[4];
        let mut identity_prefix = [0u8; 6];
        identity_prefix.copy_from_slice(&data[5..11]);
        let ip = Ipv4Addr::new(data[11], data[12], data[13], data[14]);
        let lan_ipv4 = if (flags & (1 << 2)) != 0 && !ip.is_unspecified() {
            Some(ip)
        } else {
            None
        };
        Ok(Self {
            version: data[2],
            device_type_id: data[3],
            accepts_sharing: (flags & (1 << 0)) != 0,
            softap_ready: (flags & (1 << 1)) != 0,
            identity_prefix,
            lan_ipv4,
            coap_or_tcp_port: u16::from_be_bytes([data[15], data[16]]),
        })
    }
}

/// Parse a GATT SoftAP handoff message received after waking a HarmonyOS peer over BLE.
pub fn parse_huawei_softap_handoff(json_bytes: &[u8]) -> CoreResult<HotspotUpgradeOffer> {
    #[derive(Deserialize)]
    struct WireSoftAp {
        ssid: String,
        psk: String,
        #[serde(default = "default_go_ip")]
        ip: String,
        #[serde(default = "default_coap_port")]
        port: u16,
        #[serde(default = "default_freq")]
        freq: u16,
    }
    fn default_go_ip() -> String {
        "192.168.49.1".into()
    }
    fn default_coap_port() -> u16 {
        5684
    }
    fn default_freq() -> u16 {
        5180
    }
    let parsed: WireSoftAp = serde_json::from_slice(json_bytes)?;
    let offer = HotspotUpgradeOffer {
        protocol: ProtocolKind::HuaweiShare,
        ssid: parsed.ssid,
        passphrase: parsed.psk,
        gateway_ip: parsed.ip,
        control_port: parsed.port,
        frequency_mhz: parsed.freq,
        join_once: true,
    };
    offer.validate()?;
    Ok(offer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huawei_ble_beacon_and_softap_handoff_roundtrip() {
        let beacon = HuaweiBleBeacon {
            version: 2,
            device_type_id: 14,
            accepts_sharing: true,
            softap_ready: true,
            identity_prefix: [1, 2, 3, 4, 5, 6],
            lan_ipv4: Some(Ipv4Addr::new(192, 168, 49, 1)),
            coap_or_tcp_port: 5684,
        };
        let encoded = beacon.encode();
        let decoded = HuaweiBleBeacon::decode(&encoded).unwrap();
        assert_eq!(decoded, beacon);

        let handoff = br#"{"ssid":"DIRECT-HW-9A2B","psk":"Nadago2026!","ip":"192.168.49.1","port":5684,"freq":5745}"#;
        let offer = parse_huawei_softap_handoff(handoff).unwrap();
        assert_eq!(offer.protocol, ProtocolKind::HuaweiShare);
        assert!(offer.join_once);
        assert_eq!(offer.ssid, "DIRECT-HW-9A2B");
    }
}
