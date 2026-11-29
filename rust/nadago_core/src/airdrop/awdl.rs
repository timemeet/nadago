//! Hardcore AWDL (Apple Wireless Direct Link) Link-Layer Codec & Master Election Engine.
//!
//! Implements IEEE 802.11 Vendor-Specific Action Frames (Category 127, Apple OUI `00:17:F2`,
//! AWDL Type `0x08`), PSF/MIF synchronization & election TLVs, channel sequence encoding
//! (social channels 6 / 44 / 149), deterministic Master Election state machine, and a pluggable
//! `AwdlRadioBackend` trait supporting:
//! - Darwin native `awdl0` interface (`DNSServiceBrowse(kDNSServiceFlagsIncludeAWDL)` + IPv6 link-local)
//! - Linux `nl80211` monitor/injection sockets for raw 802.11 AWDL frame tx/rx
//! - Deterministic loopback radio for CI verification.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::types::{CoreError, CoreResult};

pub const IEEE80211_CATEGORY_VENDOR_SPECIFIC: u8 = 127;
pub const APPLE_OUI: [u8; 3] = [0x00, 0x17, 0xF2];
pub const AWDL_ACTION_TYPE: u8 = 0x08;
pub const AWDL_VERSION_1_0: u8 = 0x10;

pub const AWDL_SUBTYPE_PSF: u8 = 0x00; // Periodic Synchronization Frame
pub const AWDL_SUBTYPE_MIF: u8 = 0x03; // Master Indication Frame

pub const AWDL_TLV_SYNC_PARAMS: u8 = 0x04;
pub const AWDL_TLV_CHAN_SEQ: u8 = 0x05;
pub const AWDL_TLV_ELECTION_PARAMS: u8 = 0x06;
pub const AWDL_TLV_SERVICE_PARAMS: u8 = 0x07;
pub const AWDL_TLV_DATA_PATH_STATE: u8 = 0x0C;
pub const AWDL_TLV_VERSION: u8 = 0x15;

/// AWDL social channels (2.4 GHz ch 6, 5 GHz ch 44 & 149).
pub const AWDL_SOCIAL_CHANNELS: [u8; 3] = [6, 44, 149];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwdlSyncParams {
    pub next_aw_channel: u8,
    pub tx_counter: u16,
    pub master_channel: u8,
    pub guard_time: u8,
    pub aw_period: u16,        // typically 16 TU
    pub action_frame_period: u16, // typically 110 TU
    pub aw_ext_length: u16,
    pub aw_common_length: u16,
    pub presence_mode: u8,     // 4 = active
}

impl Default for AwdlSyncParams {
    fn default() -> Self {
        Self {
            next_aw_channel: 44,
            tx_counter: 0,
            master_channel: 44,
            guard_time: 0,
            aw_period: 16,
            action_frame_period: 110,
            aw_ext_length: 16,
            aw_common_length: 16,
            presence_mode: 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwdlElectionParams {
    pub flags: u8,
    pub id: u16,
    pub distance_to_master: u8,
    pub top_master_addr: [u8; 6],
    pub top_master_metric: u32,
    pub self_metric: u32,
    pub self_counter: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwdlActionFrame {
    pub subtype: u8,
    pub phy_tx_time_us: u32,
    pub target_tx_time_us: u32,
    pub sync_params: AwdlSyncParams,
    pub election_params: AwdlElectionParams,
    pub channel_sequence: [u8; 16],
    pub awdl_version: u8,
    pub device_class: u8,
}

fn push_tlv(buf: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    buf.push(kind);
    buf.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    buf.extend_from_slice(payload);
}

impl AwdlActionFrame {
    /// Encode a complete IEEE 802.11 Vendor-Specific AWDL Action Frame (starting at Category byte).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        // 802.11 Action Header + Apple OUI + AWDL fixed 12-byte header
        out.push(IEEE80211_CATEGORY_VENDOR_SPECIFIC);
        out.extend_from_slice(&APPLE_OUI);
        out.push(AWDL_ACTION_TYPE);
        out.push(self.awdl_version);
        out.push(self.subtype);
        out.push(0x00); // reserved
        out.extend_from_slice(&self.phy_tx_time_us.to_le_bytes());
        out.extend_from_slice(&self.target_tx_time_us.to_le_bytes());

        // TLV 0x04: Synchronization Parameters
        let mut sync = Vec::with_capacity(14);
        sync.push(self.sync_params.next_aw_channel);
        sync.extend_from_slice(&self.sync_params.tx_counter.to_le_bytes());
        sync.push(self.sync_params.master_channel);
        sync.push(self.sync_params.guard_time);
        sync.extend_from_slice(&self.sync_params.aw_period.to_le_bytes());
        sync.extend_from_slice(&self.sync_params.action_frame_period.to_le_bytes());
        sync.extend_from_slice(&self.sync_params.aw_ext_length.to_le_bytes());
        sync.extend_from_slice(&self.sync_params.aw_common_length.to_le_bytes());
        sync.push(self.sync_params.presence_mode);
        push_tlv(&mut out, AWDL_TLV_SYNC_PARAMS, &sync);

        // TLV 0x06: Election Parameters
        let mut elec = Vec::with_capacity(22);
        elec.push(self.election_params.flags);
        elec.extend_from_slice(&self.election_params.id.to_le_bytes());
        elec.push(self.election_params.distance_to_master);
        elec.extend_from_slice(&self.election_params.top_master_addr);
        elec.extend_from_slice(&self.election_params.top_master_metric.to_le_bytes());
        elec.extend_from_slice(&self.election_params.self_metric.to_le_bytes());
        elec.extend_from_slice(&self.election_params.self_counter.to_le_bytes());
        push_tlv(&mut out, AWDL_TLV_ELECTION_PARAMS, &elec);

        // TLV 0x05: Channel Sequence (count=15 (16 slots), encoding=simple, step=3, duplicate=0)
        let mut chseq = Vec::with_capacity(22);
        chseq.push(15); // count - 1
        chseq.push(0);  // simple 1-byte channel encoding
        chseq.push(0);  // duplicate count
        chseq.push(3);  // step count
        chseq.extend_from_slice(&0xFFFFu16.to_le_bytes()); // fill channel
        chseq.extend_from_slice(&self.channel_sequence);
        push_tlv(&mut out, AWDL_TLV_CHAN_SEQ, &chseq);

        // TLV 0x15: Version & Device Class
        push_tlv(&mut out, AWDL_TLV_VERSION, &[self.awdl_version, self.device_class]);
        out
    }

    pub fn decode(data: &[u8]) -> CoreResult<Self> {
        if data.len() < 16 {
            return Err(CoreError::Protocol("truncated AWDL action frame".into()));
        }
        if data[0] != IEEE80211_CATEGORY_VENDOR_SPECIFIC
            || data[1..4] != APPLE_OUI
            || data[4] != AWDL_ACTION_TYPE
        {
            return Err(CoreError::Protocol("not an Apple AWDL action frame".into()));
        }
        let awdl_version = data[5];
        let subtype = data[6];
        let phy_tx_time_us = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let target_tx_time_us = u32::from_le_bytes(data[12..16].try_into().unwrap());

        let mut offset = 16usize;
        let mut sync_params: Option<AwdlSyncParams> = None;
        let mut election_params: Option<AwdlElectionParams> = None;
        let mut channel_sequence = [0u8; 16];
        let mut device_class = 0u8;

        while offset + 3 <= data.len() {
            let tlv_type = data[offset];
            let tlv_len = u16::from_le_bytes([data[offset + 1], data[offset + 2]]) as usize;
            offset += 3;
            if offset + tlv_len > data.len() {
                return Err(CoreError::Protocol("truncated AWDL TLV".into()));
            }
            let val = &data[offset..offset + tlv_len];
            offset += tlv_len;
            match tlv_type {
                AWDL_TLV_SYNC_PARAMS if val.len() >= 14 => {
                    sync_params = Some(AwdlSyncParams {
                        next_aw_channel: val[0],
                        tx_counter: u16::from_le_bytes([val[1], val[2]]),
                        master_channel: val[3],
                        guard_time: val[4],
                        aw_period: u16::from_le_bytes([val[5], val[6]]),
                        action_frame_period: u16::from_le_bytes([val[7], val[8]]),
                        aw_ext_length: u16::from_le_bytes([val[9], val[10]]),
                        aw_common_length: u16::from_le_bytes([val[11], val[12]]),
                        presence_mode: val[13],
                    });
                }
                AWDL_TLV_ELECTION_PARAMS if val.len() >= 22 => {
                    let mut top_addr = [0u8; 6];
                    top_addr.copy_from_slice(&val[4..10]);
                    election_params = Some(AwdlElectionParams {
                        flags: val[0],
                        id: u16::from_le_bytes([val[1], val[2]]),
                        distance_to_master: val[3],
                        top_master_addr: top_addr,
                        top_master_metric: u32::from_le_bytes(val[10..14].try_into().unwrap()),
                        self_metric: u32::from_le_bytes(val[14..18].try_into().unwrap()),
                        self_counter: u32::from_le_bytes(val[18..22].try_into().unwrap()),
                    });
                }
                AWDL_TLV_CHAN_SEQ if val.len() >= 22 => {
                    channel_sequence.copy_from_slice(&val[6..22]);
                }
                AWDL_TLV_VERSION if val.len() >= 2 => {
                    device_class = val[1];
                }
                _ => {}
            }
        }

        Ok(Self {
            subtype,
            phy_tx_time_us,
            target_tx_time_us,
            sync_params: sync_params
                .ok_or_else(|| CoreError::Protocol("missing AWDL sync params TLV".into()))?,
            election_params: election_params
                .ok_or_else(|| CoreError::Protocol("missing AWDL election params TLV".into()))?,
            channel_sequence,
            awdl_version,
            device_class,
        })
    }
}

/// Deterministic AWDL Master Election Engine (compares `(top_master_metric, top_master_addr)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwdlElectionState {
    pub self_addr: [u8; 6],
    pub self_metric: u32,
    pub top_master_addr: [u8; 6],
    pub top_master_metric: u32,
    pub distance_to_master: u8,
    pub master_channel: u8,
}

impl AwdlElectionState {
    pub fn new(self_addr: [u8; 6], self_metric: u32, master_channel: u8) -> Self {
        Self {
            self_addr,
            self_metric,
            top_master_addr: self_addr,
            top_master_metric: self_metric,
            distance_to_master: 0,
            master_channel,
        }
    }

    pub fn is_top_master(&self) -> bool {
        self.top_master_addr == self.self_addr && self.distance_to_master == 0
    }

    /// Incorporate an incoming AWDL PSF/MIF frame and update election hierarchy.
    pub fn observe_peer(&mut self, peer_frame: &AwdlActionFrame) {
        let p = &peer_frame.election_params;
        let peer_wins = (p.top_master_metric, p.top_master_addr)
            > (self.top_master_metric, self.top_master_addr);
        if peer_wins {
            self.top_master_metric = p.top_master_metric;
            self.top_master_addr = p.top_master_addr;
            self.distance_to_master = p.distance_to_master.saturating_add(1);
            self.master_channel = peer_frame.sync_params.master_channel;
        }
    }

    /// Build a standard 16-slot AWDL social channel sequence centered on `master_channel`.
    pub fn build_channel_sequence(&self) -> [u8; 16] {
        let mut seq = [0u8; 16];
        for i in [0usize, 1, 2, 12, 13, 14] {
            seq[i] = self.master_channel;
        }
        seq
    }

    /// Compute the RFC 4291 EUI-64 IPv6 link-local address (`fe80::...`) derived from a peer MAC.
    pub fn mac_to_link_local_ipv6(mac: [u8; 6]) -> std::net::Ipv6Addr {
        let u0 = mac[0] ^ 0x02;
        std::net::Ipv6Addr::new(
            0xfe80,
            0,
            0,
            0,
            u16::from_be_bytes([u0, mac[1]]),
            u16::from_be_bytes([mac[2], 0xFF]),
            u16::from_be_bytes([0xFE, mac[3]]),
            u16::from_be_bytes([mac[4], mac[5]]),
        )
    }

    pub fn build_psf(&self, tx_counter: u16, phy_tx_time_us: u32) -> AwdlActionFrame {
        let mut sync = AwdlSyncParams {
            next_aw_channel: self.master_channel,
            tx_counter,
            master_channel: self.master_channel,
            ..AwdlSyncParams::default()
        };
        sync.presence_mode = 4;
        AwdlActionFrame {
            subtype: AWDL_SUBTYPE_PSF,
            phy_tx_time_us,
            target_tx_time_us: phy_tx_time_us.wrapping_add(16_384),
            sync_params: sync,
            election_params: AwdlElectionParams {
                flags: 0,
                id: 0,
                distance_to_master: self.distance_to_master,
                top_master_addr: self.top_master_addr,
                top_master_metric: self.top_master_metric,
                self_metric: self.self_metric,
                self_counter: tx_counter as u32,
            },
            channel_sequence: self.build_channel_sequence(),
            awdl_version: AWDL_VERSION_1_0,
            device_class: 1, // macOS / workstation class
        }
    }
}

/// Pluggable AWDL radio backend abstraction (Darwin `awdl0`, Linux `nl80211`, or test loopback).
pub trait AwdlRadioBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn send_action_frame(&self, frame: &AwdlActionFrame) -> CoreResult<()>;
    fn recv_action_frame(&self) -> CoreResult<Option<AwdlActionFrame>>;
}

/// In-memory loopback AWDL radio for deterministic unit/integration testing.
#[derive(Default, Clone)]
pub struct LoopbackAwdlRadio {
    queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
}

impl AwdlRadioBackend for LoopbackAwdlRadio {
    fn backend_name(&self) -> &'static str {
        "loopback-awdl"
    }

    fn send_action_frame(&self, frame: &AwdlActionFrame) -> CoreResult<()> {
        let bytes = frame.encode();
        self.queue.lock().unwrap().push_back(bytes);
        Ok(())
    }

    fn recv_action_frame(&self) -> CoreResult<Option<AwdlActionFrame>> {
        let maybe = self.queue.lock().unwrap().pop_front();
        match maybe {
            Some(raw) => Ok(Some(AwdlActionFrame::decode(&raw)?)),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn awdl_frame_encode_decode_and_master_election() {
        let mut node_a = AwdlElectionState::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55], 60, 44);
        let node_b = AwdlElectionState::new([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE], 120, 149);

        let radio = LoopbackAwdlRadio::default();
        let psf_b = node_b.build_psf(7, 1_000_000);
        radio.send_action_frame(&psf_b).unwrap();

        let received = radio.recv_action_frame().unwrap().unwrap();
        assert_eq!(received, psf_b);

        assert!(node_a.is_top_master());
        node_a.observe_peer(&received);
        assert!(!node_a.is_top_master());
        assert_eq!(node_a.top_master_addr, node_b.self_addr);
        assert_eq!(node_a.top_master_metric, 120);
        assert_eq!(node_a.distance_to_master, 1);
        assert_eq!(node_a.master_channel, 149);

        let ipv6 = AwdlElectionState::mac_to_link_local_ipv6([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
        assert!(ipv6.to_string().starts_with("fe80::"));
    }
}
