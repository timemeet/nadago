//! RFC 7252 CoAP UDP 5684 `device_discover` packet encoder/decoder for Huawei Share.
//!
//! Supports directed unicast queries (iOS without multicast entitlement, paired with BLE IP bootstrap)
//! as well as receiver advertisements (`mode = 10`).

use std::net::Ipv4Addr;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::types::{CoreError, CoreResult, DeviceType};

pub const HUAWEI_COAP_PORT: u16 = 5684;
pub const CAPABILITY_ACCEPT_SHARING: u64 = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HuaweiCoapPeer {
    pub device_name: String,
    pub device_type: DeviceType,
    pub wlan_ip: Ipv4Addr,
    pub port: u16,
    pub accepts_sharing: bool,
    pub mode: u32,
}

fn encode_coap_option(delta: u8, value: &[u8]) -> CoreResult<Vec<u8>> {
    if delta >= 13 || value.len() > 268 {
        return Err(CoreError::InvalidInput("unsupported CoAP option".into()));
    }
    let mut out = Vec::with_capacity(2 + value.len());
    if value.len() < 13 {
        out.push((delta << 4) | (value.len() as u8));
    } else {
        out.push((delta << 4) | 13);
        out.push((value.len() - 13) as u8);
    }
    out.extend_from_slice(value);
    Ok(out)
}

/// Build a CoAP CON POST `/device_discover` packet (mode=1 for active query, mode=10 for advertisement).
pub fn encode_discovery_packet(
    local_ip: Ipv4Addr,
    identity_hex: &str,
    device_name: &str,
    tcp_port: u16,
    mode: u32,
) -> CoreResult<Vec<u8>> {
    let mut rng = rand::thread_rng();
    let msg_id = (rng.next_u32() & 0xFFFF) as u16;
    let seq_no = (rng.next_u32() & 0xFFFF) as u16;
    let mut token = [0u8; 4];
    rng.fill_bytes(&mut token);

    let udid_json = serde_json::to_string(&json!({ "UDID": identity_hex }))?;
    let payload = json!({
        "deviceId": udid_json,
        "devicename": device_name,
        "type": 12,
        "hicomversion": "",
        "mode": mode,
        "deviceHash": "",
        "serviceData": format!("port:{tcp_port},"),
        "extendServiceData": "osType:2,nbVer:9,abl:8",
        "wlanIp": local_ip.to_string(),
        "capabilityBitmap": [CAPABILITY_ACCEPT_SHARING],
        "bType": 5,
        "seqNo": seq_no,
        "coapUri": format!("coap://{local_ip}/device_discover"),
    });
    let body = serde_json::to_vec(&payload)?;

    let mut packet = Vec::with_capacity(32 + body.len());
    packet.push(0x44); // Ver=1, CON=0, TKL=4
    packet.push(0x02); // Code=POST
    packet.extend_from_slice(&msg_id.to_be_bytes());
    packet.extend_from_slice(&token);
    packet.extend_from_slice(&encode_coap_option(11, b"device_discover")?);
    packet.extend_from_slice(&encode_coap_option(1, &[0x32])?); // Content-Format JSON (50)
    packet.push(0xFF);
    packet.extend_from_slice(&body);
    Ok(packet)
}

/// Build an empty CoAP ACK packet (`0x60 0x00 <msg_id>`) for a confirmable message.
pub fn build_coap_ack(packet: &[u8]) -> Option<[u8; 4]> {
    if packet.len() >= 4 && (packet[0] >> 6) == 1 && ((packet[0] >> 4) & 0x03) == 0 {
        Some([0x60, 0x00, packet[2], packet[3]])
    } else {
        None
    }
}

fn read_extended_nibble(nibble: u8, packet: &[u8], offset: &mut usize) -> CoreResult<usize> {
    match nibble {
        0..=12 => Ok(nibble as usize),
        13 => {
            if *offset >= packet.len() {
                return Err(CoreError::Protocol("truncated CoAP 1-byte ext".into()));
            }
            let val = packet[*offset] as usize + 13;
            *offset += 1;
            Ok(val)
        }
        14 => {
            if *offset + 2 > packet.len() {
                return Err(CoreError::Protocol("truncated CoAP 2-byte ext".into()));
            }
            let val = u16::from_be_bytes([packet[*offset], packet[*offset + 1]]) as usize + 269;
            *offset += 2;
            Ok(val)
        }
        _ => Err(CoreError::Protocol("invalid CoAP option nibble".into())),
    }
}

/// Decode a Huawei Share CoAP `device_discover` packet.
pub fn decode_discovery_packet(packet: &[u8]) -> CoreResult<HuaweiCoapPeer> {
    if packet.len() < 5 || packet.len() > 16384 || (packet[0] >> 6) != 1 {
        return Err(CoreError::Protocol("invalid CoAP header".into()));
    }
    let tkl = (packet[0] & 0x0F) as usize;
    if tkl > 8 || 4 + tkl > packet.len() {
        return Err(CoreError::Protocol("invalid CoAP token length".into()));
    }
    let mut offset = 4 + tkl;
    let mut option_number = 0usize;
    let mut found_path = false;
    while offset < packet.len() && packet[offset] != 0xFF {
        let header = packet[offset];
        offset += 1;
        let delta = read_extended_nibble(header >> 4, packet, &mut offset)?;
        let len = read_extended_nibble(header & 0x0F, packet, &mut offset)?;
        option_number += delta;
        if offset + len > packet.len() {
            return Err(CoreError::Protocol("truncated CoAP option value".into()));
        }
        if option_number == 11 {
            if found_path || &packet[offset..offset + len] != b"device_discover" {
                return Err(CoreError::Protocol("unexpected CoAP Uri-Path".into()));
            }
            found_path = true;
        }
        offset += len;
    }
    if !found_path || offset + 1 >= packet.len() {
        return Err(CoreError::Protocol("missing CoAP discovery payload".into()));
    }
    let mut end = packet.len();
    while end > offset + 1 && packet[end - 1] == 0 {
        end -= 1;
    }
    let json: serde_json::Value = serde_json::from_slice(&packet[offset + 1..end])?;
    if json.get("bType").and_then(|v| v.as_u64()) != Some(5) {
        return Err(CoreError::Protocol("non-Huawei-Share bType".into()));
    }
    let wlan_ip: Ipv4Addr = json
        .get("wlanIp")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::Protocol("missing wlanIp".into()))?
        .parse()
        .map_err(|_| CoreError::Protocol("invalid wlanIp".into()))?;
    let service_data = json
        .get("serviceData")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let port = service_data
        .split(',')
        .find_map(|item| item.strip_prefix("port:").and_then(|p| p.parse::<u16>().ok()))
        .unwrap_or(0);
    let accepts_sharing = json
        .get("capabilityBitmap")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|v| v.as_u64())
        .map(|bits| (bits & CAPABILITY_ACCEPT_SHARING) != 0)
        .unwrap_or(false);
    let device_name = json
        .get("devicename")
        .and_then(|v| v.as_str())
        .unwrap_or("Huawei device")
        .to_string();
    let raw_type = json.get("type").and_then(|v| v.as_u64()).unwrap_or(0);
    let device_type = match raw_type {
        14 => DeviceType::Phone,
        17 => DeviceType::Tablet,
        11 | 12 => DeviceType::Computer,
        _ => DeviceType::Phone,
    };
    let mode = json.get("mode").and_then(|v| v.as_u64()).unwrap_or(1) as u32;
    Ok(HuaweiCoapPeer {
        device_name,
        device_type,
        wlan_ip,
        port,
        accepts_sharing,
        mode,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coap_discovery_roundtrip_and_ack() {
        let ip = Ipv4Addr::new(192, 168, 43, 12);
        let pkt = encode_discovery_packet(ip, "ABCDEF123456", "Nadago iPhone", 45678, 10).unwrap();
        let ack = build_coap_ack(&pkt).unwrap();
        assert_eq!(ack[0], 0x60);
        assert_eq!(ack[2..4], pkt[2..4]);

        let decoded = decode_discovery_packet(&pkt).unwrap();
        assert_eq!(decoded.wlan_ip, ip);
        assert_eq!(decoded.port, 45678);
        assert_eq!(decoded.device_name, "Nadago iPhone");
        assert!(decoded.accepts_sharing);
        assert_eq!(decoded.mode, 10);
    }
}
