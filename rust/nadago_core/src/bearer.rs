//! Tiered Radio Bearer Ladder, BLE Out-of-Band Bootstrapper, and Smart Capability Router.
//!
//! Solves two foundational Nadago bottlenecks:
//! 1. Infrastructure-less transfer (no shared Wi-Fi router) via BLE -> Wi-Fi Aware / SoftAP / AWDL.
//! 2. Zero-multicast-entitlement LAN discovery on iOS by exchanging unicast IPv4 + port over BLE.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::types::{BearerTier, CoreError, CoreResult, HostPlatform, ProtocolKind};

/// Compact BLE bootstrap advertisement payload (<= 24 bytes so it fits in legacy BLE 4.2 ADV_IND).
/// Layout:
/// - `0..2`: Magic `0x4E, 0x47` ("NG")
/// - `2`: Version (1)
/// - `3`: Protocol bitmask (bit0=QuickShare, bit1=HuaweiShare, bit2=MTA, bit3=AirDrop, bit4=WiFiAware, bit5=NadagoLAN)
/// - `4`: Flags (bit0=has_lan_ip, bit1=accepts_receiving, bit2=supports_wifi_aware, bit3=supports_softap_go)
/// - `5..11`: 6-byte truncated identity hash
/// - `11..15`: Optional IPv4 address (0.0.0.0 if absent)
/// - `15..17`: Optional TCP/UDP control port (big-endian u16)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleBootstrapPayload {
    pub protocol_mask: u8,
    pub accepts_receiving: bool,
    pub supports_wifi_aware: bool,
    pub supports_softap_go: bool,
    pub identity_hash: [u8; 6],
    pub lan_ipv4: Option<Ipv4Addr>,
    pub control_port: u16,
}

pub const PROTO_BIT_QUICK_SHARE: u8 = 1 << 0;
pub const PROTO_BIT_HUAWEI_SHARE: u8 = 1 << 1;
pub const PROTO_BIT_MTA: u8 = 1 << 2;
pub const PROTO_BIT_AIRDROP: u8 = 1 << 3;
pub const PROTO_BIT_WIFI_AWARE: u8 = 1 << 4;
pub const PROTO_BIT_NADAGO_LAN: u8 = 1 << 5;

const BLE_MAGIC: [u8; 2] = [0x4E, 0x47];
const BLE_VERSION: u8 = 1;

impl BleBootstrapPayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut flags = 0u8;
        if self.lan_ipv4.is_some() {
            flags |= 1 << 0;
        }
        if self.accepts_receiving {
            flags |= 1 << 1;
        }
        if self.supports_wifi_aware {
            flags |= 1 << 2;
        }
        if self.supports_softap_go {
            flags |= 1 << 3;
        }
        let mut out = Vec::with_capacity(17);
        out.extend_from_slice(&BLE_MAGIC);
        out.push(BLE_VERSION);
        out.push(self.protocol_mask);
        out.push(flags);
        out.extend_from_slice(&self.identity_hash);
        let ip = self.lan_ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED).octets();
        out.extend_from_slice(&ip);
        out.extend_from_slice(&self.control_port.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        if bytes.len() < 17 || bytes[0..2] != BLE_MAGIC {
            return Err(CoreError::Protocol("invalid Nadago BLE bootstrap header".into()));
        }
        if bytes[2] != BLE_VERSION {
            return Err(CoreError::Protocol(format!("unsupported BLE bootstrap version {}", bytes[2])));
        }
        let protocol_mask = bytes[3];
        let flags = bytes[4];
        let mut identity_hash = [0u8; 6];
        identity_hash.copy_from_slice(&bytes[5..11]);
        let has_ip = (flags & (1 << 0)) != 0;
        let ip = Ipv4Addr::new(bytes[11], bytes[12], bytes[13], bytes[14]);
        let lan_ipv4 = if has_ip && !ip.is_unspecified() {
            Some(ip)
        } else {
            None
        };
        let control_port = u16::from_be_bytes([bytes[15], bytes[16]]);
        Ok(Self {
            protocol_mask,
            accepts_receiving: (flags & (1 << 1)) != 0,
            supports_wifi_aware: (flags & (1 << 2)) != 0,
            supports_softap_go: (flags & (1 << 3)) != 0,
            identity_hash,
            lan_ipv4,
            control_port,
        })
    }

    pub fn supports(&self, protocol: ProtocolKind) -> bool {
        let bit = match protocol {
            ProtocolKind::QuickShare => PROTO_BIT_QUICK_SHARE,
            ProtocolKind::HuaweiShare => PROTO_BIT_HUAWEI_SHARE,
            ProtocolKind::Mta => PROTO_BIT_MTA,
            ProtocolKind::AirDrop => PROTO_BIT_AIRDROP,
            ProtocolKind::WifiAwareNadago => PROTO_BIT_WIFI_AWARE,
            ProtocolKind::NadagoLan => PROTO_BIT_NADAGO_LAN,
            ProtocolKind::SmbFallback => 0,
        };
        bit != 0 && (self.protocol_mask & bit) != 0
    }
}

/// Out-of-band SoftAP / Wi-Fi Direct credentials exchanged over BLE GATT.
/// Designed directly for iOS `NEHotspotConfiguration(ssid:passphrase:isWEP:false)` with `joinOnce = true`
/// and Android `WifiNetworkSpecifier`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotspotUpgradeOffer {
    pub protocol: ProtocolKind,
    pub ssid: String,
    pub passphrase: String,
    pub gateway_ip: String,
    pub control_port: u16,
    pub frequency_mhz: u16,
    pub join_once: bool,
}

impl HotspotUpgradeOffer {
    pub fn validate(&self) -> CoreResult<()> {
        if self.ssid.is_empty() || self.ssid.len() > 32 {
            return Err(CoreError::InvalidInput("SSID must be 1..=32 bytes".into()));
        }
        if self.passphrase.len() < 8 || self.passphrase.len() > 63 {
            return Err(CoreError::InvalidInput("WPA2 passphrase must be 8..=63 chars".into()));
        }
        let ip: Ipv4Addr = self
            .gateway_ip
            .parse()
            .map_err(|_| CoreError::InvalidInput("invalid IPv4 gateway".into()))?;
        if !ip.is_private() && !ip.is_link_local() && !ip.is_loopback() {
            return Err(CoreError::InvalidInput("gateway must be private/local IPv4".into()));
        }
        if self.control_port == 0 {
            return Err(CoreError::InvalidInput("control_port must be non-zero".into()));
        }
        Ok(())
    }
}

/// Runtime capability snapshot reported by the native host layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub platform: HostPlatform,
    pub os_major_version: u32,
    pub has_common_wifi_lan: bool,
    pub has_ble: bool,
    pub has_multicast_entitlement: bool,
    pub has_wifi_aware: bool,
    pub has_wifi_direct_go: bool,
    pub has_hotspot_join_api: bool,
    pub has_native_awdl: bool,
    pub has_nl80211_raw_awdl: bool,
    pub has_system_quick_share_airdrop_bridge: bool,
}

/// Target ecosystem description for smart route selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTargetProfile {
    pub platform: HostPlatform,
    pub has_nadago_installed: bool,
    pub supports_huawei_share: bool,
    pub supports_quick_share: bool,
    pub supports_mta: bool,
    pub supports_airdrop: bool,
    pub supports_wifi_aware: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRecommendation {
    pub primary_protocol: ProtocolKind,
    pub primary_bearer: BearerTier,
    pub fallback_protocol: Option<ProtocolKind>,
    pub fallback_bearer: Option<BearerTier>,
    pub requires_user_hotspot_prompt: bool,
    pub rationale: String,
}

/// Deterministic smart routing engine combining all approved Nadago 2.0 strategies:
/// 1. Dual-Nadago with iOS 26+ WiFiAware <-> Android NAN dual-network concurrency.
/// 2. Reverse install position: iPhone Nadago -> HarmonyOS native Huawei Share / Android MTA / Quick Share.
/// 3. Hardcore AWDL when native `awdl0` or nl80211 monitor radio is present.
/// 4. System-level Quick Share <-> AirDrop bridge delegation on supported 2026 Android hosts.
/// 5. BLE-assisted LAN unicast (no multicast entitlement needed) & SoftAP upgrade when off-router.
pub fn select_best_route(
    local: &HostCapabilities,
    peer: &PeerTargetProfile,
) -> RouteRecommendation {
    // Strategy A: Both sides have Nadago installed.
    if peer.has_nadago_installed {
        // Prefer Wi-Fi Aware NAN 4.0 when off-router (or when dual-network concurrency is desired).
        if local.has_wifi_aware && peer.supports_wifi_aware && !local.has_common_wifi_lan {
            return RouteRecommendation {
                primary_protocol: ProtocolKind::WifiAwareNadago,
                primary_bearer: BearerTier::WifiAwareNan,
                fallback_protocol: Some(ProtocolKind::QuickShare),
                fallback_bearer: Some(BearerTier::BleSoftApUpgrade),
                requires_user_hotspot_prompt: false,
                rationale: "双端已装 Nadago 且硬件支持 Wi-Fi Aware (NAN 4.0)，启用不断外网的并发 P2P 直连".into(),
            };
        }
        if local.has_common_wifi_lan {
            return RouteRecommendation {
                primary_protocol: ProtocolKind::QuickShare,
                primary_bearer: BearerTier::WifiLan,
                fallback_protocol: if local.has_wifi_aware && peer.supports_wifi_aware {
                    Some(ProtocolKind::WifiAwareNadago)
                } else {
                    Some(ProtocolKind::NadagoLan)
                },
                fallback_bearer: if local.has_wifi_aware && peer.supports_wifi_aware {
                    Some(BearerTier::WifiAwareNan)
                } else {
                    Some(BearerTier::BleSoftApUpgrade)
                },
                requires_user_hotspot_prompt: false,
                rationale: "双端已装 Nadago 且同局域网，直走高速 LAN 队列通道".into(),
            };
        }
        return RouteRecommendation {
            primary_protocol: ProtocolKind::QuickShare,
            primary_bearer: BearerTier::BleSoftApUpgrade,
            fallback_protocol: Some(ProtocolKind::SmbFallback),
            fallback_bearer: Some(BearerTier::SmbDirectory),
            requires_user_hotspot_prompt: local.platform == HostPlatform::Ios,
            rationale: "双端无共同路由器，采用 BLE 引导 + 临时 SoftAP/Wi-Fi Direct 介质升级".into(),
        };
    }

    // Strategy B: Target is un-installed HarmonyOS / Huawei native device -> Huawei Share compatible endpoint.
    if peer.supports_huawei_share
        && matches!(
            peer.platform,
            HostPlatform::HarmonyOs | HostPlatform::HuaweiDualFramework
        )
    {
        if local.has_common_wifi_lan {
            let rationale = if local.platform == HostPlatform::Ios && !local.has_multicast_entitlement
            {
                "iPhone Nadago 同网通过 BLE 交换 IPv4 后走 UDP 5684 单播 CoAP + DFile 直连免装鸿蒙华为分享（免 Multicast 权限）"
            } else {
                "同局域网运行华为分享兼容端（CoAP 5684 + RSA-OAEP + DFile），对端免装走原生华为分享"
            };
            return RouteRecommendation {
                primary_protocol: ProtocolKind::HuaweiShare,
                primary_bearer: BearerTier::WifiLan,
                fallback_protocol: Some(ProtocolKind::HuaweiShare),
                fallback_bearer: Some(BearerTier::BleSoftApUpgrade),
                requires_user_hotspot_prompt: false,
                rationale: rationale.into(),
            };
        }
        return RouteRecommendation {
            primary_protocol: ProtocolKind::HuaweiShare,
            primary_bearer: BearerTier::BleSoftApUpgrade,
            fallback_protocol: Some(ProtocolKind::SmbFallback),
            fallback_bearer: Some(BearerTier::SmbDirectory),
            requires_user_hotspot_prompt: local.platform == HostPlatform::Ios,
            rationale: "无共同 Wi-Fi：通过 BLE 唤醒对端华为分享 SoftAP，iOS 以 NEHotspotConfiguration(joinOnce) 一键接入后直传 DFile".into(),
        };
    }

    // Strategy C: Target is un-installed Apple device (iPhone / iPad / Mac) -> AirDrop multi-track!
    if peer.supports_airdrop && matches!(peer.platform, HostPlatform::Ios | HostPlatform::MacOs) {
        // Track C1: Native AWDL or raw nl80211 AWDL radio available -> hardcore AWDL AirDrop endpoint.
        if local.has_native_awdl || local.has_nl80211_raw_awdl {
            return RouteRecommendation {
                primary_protocol: ProtocolKind::AirDrop,
                primary_bearer: BearerTier::Awdl,
                fallback_protocol: if local.has_system_quick_share_airdrop_bridge {
                    Some(ProtocolKind::AirDrop)
                } else {
                    Some(ProtocolKind::SmbFallback)
                },
                fallback_bearer: if local.has_system_quick_share_airdrop_bridge {
                    Some(BearerTier::SystemNativeBridge)
                } else {
                    Some(BearerTier::SmbDirectory)
                },
                requires_user_hotspot_prompt: false,
                rationale: "本机具备 AWDL 无线接口（awdl0 / nl80211），启用原生 AWDL + AirDrop HTTPS/CPIO 兼容端".into(),
            };
        }
        // Track C2: Android 2026 device with system-level Quick Share <-> AirDrop bridge -> delegate cleanly.
        if local.has_system_quick_share_airdrop_bridge {
            return RouteRecommendation {
                primary_protocol: ProtocolKind::AirDrop,
                primary_bearer: BearerTier::SystemNativeBridge,
                fallback_protocol: Some(ProtocolKind::SmbFallback),
                fallback_bearer: Some(BearerTier::SmbDirectory),
                requires_user_hotspot_prompt: false,
                rationale: "检测到本机 Android 支持系统级 Quick Share ↔ AirDrop 原生互通，智能委托系统硬件通道".into(),
            };
        }
        // Track C3: Suggest reverse-install or Wi-Fi Direct + SMB3 fallback honestly.
        return RouteRecommendation {
            primary_protocol: ProtocolKind::SmbFallback,
            primary_bearer: BearerTier::SmbDirectory,
            fallback_protocol: Some(ProtocolKind::AirDrop),
            fallback_bearer: Some(BearerTier::WifiLan),
            requires_user_hotspot_prompt: false,
            rationale: "当前非苹果宿主无原生 AWDL 驱动权限；建议在 iPhone 端安装 Nadago（反转安装位）或使用受控临时 SMB3 目录直连".into(),
        };
    }

    // Strategy D: Target is un-installed Chinese Android (Xiaomi / OPPO / vivo / Honor) -> MTA Adapter!
    if peer.supports_mta && (!peer.supports_quick_share || !local.has_common_wifi_lan) {
        return RouteRecommendation {
            primary_protocol: ProtocolKind::Mta,
            primary_bearer: if local.has_common_wifi_lan {
                BearerTier::WifiLan
            } else {
                BearerTier::BleSoftApUpgrade
            },
            fallback_protocol: if peer.supports_quick_share {
                Some(ProtocolKind::QuickShare)
            } else {
                Some(ProtocolKind::SmbFallback)
            },
            fallback_bearer: Some(BearerTier::WifiLan),
            requires_user_hotspot_prompt: !local.has_common_wifi_lan
                && local.platform == HostPlatform::Ios,
            rationale: "对接国行安卓互传联盟（小米/OPPO/vivo/荣耀）：BLE 发现/凭证交换 + Wi-Fi Direct/SoftAP 高速流传输".into(),
        };
    }

    // Strategy E: Target supports Quick Share (Pixel / Samsung / global Android).
    if peer.supports_quick_share {
        let bearer = if local.has_common_wifi_lan {
            BearerTier::WifiLan
        } else {
            BearerTier::BleSoftApUpgrade
        };
        return RouteRecommendation {
            primary_protocol: ProtocolKind::QuickShare,
            primary_bearer: bearer,
            fallback_protocol: if peer.supports_mta {
                Some(ProtocolKind::Mta)
            } else {
                None
            },
            fallback_bearer: Some(BearerTier::BleSoftApUpgrade),
            requires_user_hotspot_prompt: !local.has_common_wifi_lan
                && local.platform == HostPlatform::Ios,
            rationale: if local.has_common_wifi_lan {
                "同网运行 Quick Share 兼容端（mDNS + UKEY2 + TCP），对端免装"
            } else {
                "无路由器模式：通过 Quick Share BLE Fast Initiation (0xFEF3) 升级到临时 Wi-Fi Direct/Hotspot"
            }
            .into(),
        };
    }

    // Final honest fallback: Controlled SMB3 directory.
    RouteRecommendation {
        primary_protocol: ProtocolKind::SmbFallback,
        primary_bearer: BearerTier::SmbDirectory,
        fallback_protocol: None,
        fallback_bearer: None,
        requires_user_hotspot_prompt: false,
        rationale: "未匹配原生直连协议，降级为受控一次性凭据 SMB3 系统共享目录模式".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ble_bootstrap_roundtrip_without_multicast() {
        let payload = BleBootstrapPayload {
            protocol_mask: PROTO_BIT_HUAWEI_SHARE | PROTO_BIT_QUICK_SHARE | PROTO_BIT_MTA,
            accepts_receiving: true,
            supports_wifi_aware: true,
            supports_softap_go: false,
            identity_hash: [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6],
            lan_ipv4: Some(Ipv4Addr::new(192, 168, 1, 88)),
            control_port: 5684,
        };
        let encoded = payload.encode();
        assert_eq!(encoded.len(), 17);
        let decoded = BleBootstrapPayload::decode(&encoded).unwrap();
        assert_eq!(decoded, payload);
        assert!(decoded.supports(ProtocolKind::HuaweiShare));
        assert!(decoded.supports(ProtocolKind::Mta));
        assert!(!decoded.supports(ProtocolKind::AirDrop));
    }

    #[test]
    fn route_matrix_covers_all_four_strategies() {
        let ios_host = HostCapabilities {
            platform: HostPlatform::Ios,
            os_major_version: 27,
            has_common_wifi_lan: false,
            has_ble: true,
            has_multicast_entitlement: false,
            has_wifi_aware: true,
            has_wifi_direct_go: false,
            has_hotspot_join_api: true,
            has_native_awdl: true,
            has_nl80211_raw_awdl: false,
            has_system_quick_share_airdrop_bridge: false,
        };
        let harmony_native = PeerTargetProfile {
            platform: HostPlatform::HarmonyOs,
            has_nadago_installed: false,
            supports_huawei_share: true,
            supports_quick_share: false,
            supports_mta: false,
            supports_airdrop: false,
            supports_wifi_aware: false,
        };
        let r1 = select_best_route(&ios_host, &harmony_native);
        assert_eq!(r1.primary_protocol, ProtocolKind::HuaweiShare);
        assert_eq!(r1.primary_bearer, BearerTier::BleSoftApUpgrade);
        assert!(r1.requires_user_hotspot_prompt);

        let android_nadago = PeerTargetProfile {
            platform: HostPlatform::Android,
            has_nadago_installed: true,
            supports_huawei_share: false,
            supports_quick_share: true,
            supports_mta: true,
            supports_airdrop: false,
            supports_wifi_aware: true,
        };
        let r2 = select_best_route(&ios_host, &android_nadago);
        assert_eq!(r2.primary_protocol, ProtocolKind::WifiAwareNadago);
        assert_eq!(r2.primary_bearer, BearerTier::WifiAwareNan);

        let xiaomi_native = PeerTargetProfile {
            platform: HostPlatform::Android,
            has_nadago_installed: false,
            supports_huawei_share: false,
            supports_quick_share: false,
            supports_mta: true,
            supports_airdrop: false,
            supports_wifi_aware: true,
        };
        let r3 = select_best_route(&ios_host, &xiaomi_native);
        assert_eq!(r3.primary_protocol, ProtocolKind::Mta);
        assert_eq!(r3.primary_bearer, BearerTier::BleSoftApUpgrade);

        let pixel_host = HostCapabilities {
            platform: HostPlatform::Android,
            os_major_version: 16,
            has_common_wifi_lan: false,
            has_ble: true,
            has_multicast_entitlement: true,
            has_wifi_aware: true,
            has_wifi_direct_go: true,
            has_hotspot_join_api: true,
            has_native_awdl: false,
            has_nl80211_raw_awdl: false,
            has_system_quick_share_airdrop_bridge: true,
        };
        let iphone_native = PeerTargetProfile {
            platform: HostPlatform::Ios,
            has_nadago_installed: false,
            supports_huawei_share: false,
            supports_quick_share: false,
            supports_mta: false,
            supports_airdrop: true,
            supports_wifi_aware: true,
        };
        let r4 = select_best_route(&pixel_host, &iphone_native);
        assert_eq!(r4.primary_protocol, ProtocolKind::AirDrop);
        assert_eq!(r4.primary_bearer, BearerTier::SystemNativeBridge);

        let linux_awdl_host = HostCapabilities {
            has_nl80211_raw_awdl: true,
            has_system_quick_share_airdrop_bridge: false,
            platform: HostPlatform::Linux,
            ..pixel_host
        };
        let r5 = select_best_route(&linux_awdl_host, &iphone_native);
        assert_eq!(r5.primary_protocol, ProtocolKind::AirDrop);
        assert_eq!(r5.primary_bearer, BearerTier::Awdl);
    }
}
