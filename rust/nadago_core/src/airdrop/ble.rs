//! Apple Continuity / AirDrop BLE Advertisement Codec (Company ID `0x004C`, Type `0x05`).

use sha2::{Digest, Sha256};

use crate::types::{CoreError, CoreResult};

pub const APPLE_BLE_COMPANY_ID: u16 = 0x004C;
pub const CONTINUITY_TYPE_AIRDROP: u8 = 0x05;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AirDropBleBeacon {
    pub version: u8,
    pub apple_id_hash: [u8; 2],
    pub phone_hash: [u8; 2],
    pub email_hash: [u8; 2],
    pub secondary_email_hash: [u8; 2],
}

impl AirDropBleBeacon {
    /// Compute the 2-byte truncated SHA-256 contact hash used in Continuity AirDrop beacons.
    pub fn short_contact_hash(identifier: &str) -> [u8; 2] {
        let digest = Sha256::digest(identifier.trim().to_ascii_lowercase().as_bytes());
        [digest[0], digest[1]]
    }

    /// Construct an "Everyone" discoverable AirDrop Continuity BLE beacon (all-zero contact hashes).
    pub fn everyone() -> Self {
        Self {
            version: 0x01,
            apple_id_hash: [0, 0],
            phone_hash: [0, 0],
            email_hash: [0, 0],
            secondary_email_hash: [0, 0],
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(22);
        out.extend_from_slice(&APPLE_BLE_COMPANY_ID.to_le_bytes());
        out.push(CONTINUITY_TYPE_AIRDROP);
        out.push(18); // Continuity AirDrop payload length
        out.extend_from_slice(&[0u8; 8]); // zeros padding
        out.push(self.version);
        out.extend_from_slice(&self.apple_id_hash);
        out.extend_from_slice(&self.phone_hash);
        out.extend_from_slice(&self.email_hash);
        out.extend_from_slice(&self.secondary_email_hash);
        out.push(0x00); // trailing zero
        out
    }

    pub fn decode(data: &[u8]) -> CoreResult<Self> {
        if data.len() < 22 {
            return Err(CoreError::Protocol("truncated AirDrop BLE beacon".into()));
        }
        let company = u16::from_le_bytes([data[0], data[1]]);
        if company != APPLE_BLE_COMPANY_ID || data[2] != CONTINUITY_TYPE_AIRDROP || data[3] < 18 {
            return Err(CoreError::Protocol("not an AirDrop Continuity BLE packet".into()));
        }
        Ok(Self {
            version: data[12],
            apple_id_hash: [data[13], data[14]],
            phone_hash: [data[15], data[16]],
            email_hash: [data[17], data[18]],
            secondary_email_hash: [data[19], data[20]],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn airdrop_ble_beacon_roundtrip() {
        let beacon = AirDropBleBeacon {
            version: 1,
            apple_id_hash: AirDropBleBeacon::short_contact_hash("user@example.com"),
            phone_hash: AirDropBleBeacon::short_contact_hash("+8613800138000"),
            email_hash: [0, 0],
            secondary_email_hash: [0, 0],
        };
        let encoded = beacon.encode();
        assert_eq!(encoded.len(), 22);
        let decoded = AirDropBleBeacon::decode(&encoded).unwrap();
        assert_eq!(decoded, beacon);
    }
}
