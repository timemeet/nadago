import 'bearer/platform_bearer.dart';
import 'rust_bridge.dart';

/// Peer capability profile used by the Nadago 2.0 Smart Capability Router.
class PeerEcosystemProfile {
  const PeerEcosystemProfile({
    required this.platform,
    this.hasNadagoInstalled = false,
    this.supportsHuaweiShare = false,
    this.supportsQuickShare = false,
    this.supportsMta = false,
    this.supportsAirDrop = false,
    this.supportsWifiAware = false,
  });

  final String platform;
  final bool hasNadagoInstalled;
  final bool supportsHuaweiShare;
  final bool supportsQuickShare;
  final bool supportsMta;
  final bool supportsAirDrop;
  final bool supportsWifiAware;

  Map<String, dynamic> toRustJson() => {
    'platform': platform,
    'has_nadago_installed': hasNadagoInstalled,
    'supports_huawei_share': supportsHuaweiShare,
    'supports_quick_share': supportsQuickShare,
    'supports_mta': supportsMta,
    'supports_airdrop': supportsAirDrop,
    'supports_wifi_aware': supportsWifiAware,
  };
}

class SmartRoutePlan {
  const SmartRoutePlan({
    required this.primaryProtocol,
    required this.primaryBearer,
    this.fallbackProtocol,
    this.fallbackBearer,
    required this.requiresUserHotspotPrompt,
    required this.rationale,
  });

  final String primaryProtocol;
  final String primaryBearer;
  final String? fallbackProtocol;
  final String? fallbackBearer;
  final bool requiresUserHotspotPrompt;
  final String rationale;

  factory SmartRoutePlan.fromRustJson(Map<String, dynamic> json) =>
      SmartRoutePlan(
        primaryProtocol: json['primary_protocol'] as String,
        primaryBearer: json['primary_bearer'] as String,
        fallbackProtocol: json['fallback_protocol'] as String?,
        fallbackBearer: json['fallback_bearer'] as String?,
        requiresUserHotspotPrompt:
            (json['requires_user_hotspot_prompt'] as bool?) ?? false,
        rationale: (json['rationale'] as String?) ?? '',
      );
}

/// Evaluates the optimal protocol & wireless bearer by delegating to `nadago-core` Rust
/// (with a deterministic pure-Dart mirror when native FFI is unavailable).
class CapabilityRouter {
  CapabilityRouter({NadagoRustCore? rustCore})
    : _core = rustCore ?? NadagoRustCore.tryLoad();

  final NadagoRustCore? _core;

  bool get usingRustCore => _core != null;

  SmartRoutePlan recommend({
    required HostRadioCapabilities local,
    required PeerEcosystemProfile peer,
  }) {
    final core = _core;
    if (core != null) {
      final result = core.selectBestRoute(
        local: local.toRustJson(),
        peer: peer.toRustJson(),
      );
      return SmartRoutePlan.fromRustJson(result);
    }
    return _fallbackRecommend(local, peer);
  }

  SmartRoutePlan _fallbackRecommend(
    HostRadioCapabilities local,
    PeerEcosystemProfile peer,
  ) {
    if (peer.hasNadagoInstalled &&
        local.hasWifiAware &&
        peer.supportsWifiAware &&
        !local.hasCommonWifiLan) {
      return const SmartRoutePlan(
        primaryProtocol: 'wifi_aware_nadago',
        primaryBearer: 'wifi_aware_nan',
        fallbackProtocol: 'quick_share',
        fallbackBearer: 'ble_soft_ap_upgrade',
        requiresUserHotspotPrompt: false,
        rationale: '双端 Nadago 启用 Wi-Fi Aware (NAN 4.0) 并发直连',
      );
    }
    if (!peer.hasNadagoInstalled && peer.supportsHuaweiShare) {
      return SmartRoutePlan(
        primaryProtocol: 'huawei_share',
        primaryBearer: local.hasCommonWifiLan
            ? 'wifi_lan'
            : 'ble_soft_ap_upgrade',
        fallbackProtocol: 'smb_fallback',
        fallbackBearer: 'smb_directory',
        requiresUserHotspotPrompt:
            !local.hasCommonWifiLan && local.platform == 'ios',
        rationale: '优先运行华为分享兼容端（CoAP + DFile）',
      );
    }
    if (!peer.hasNadagoInstalled && peer.supportsAirDrop) {
      if (local.hasNativeAwdl || local.hasNl80211RawAwdl) {
        return const SmartRoutePlan(
          primaryProtocol: 'air_drop',
          primaryBearer: 'awdl',
          fallbackProtocol: 'smb_fallback',
          fallbackBearer: 'smb_directory',
          requiresUserHotspotPrompt: false,
          rationale: '启用 AWDL 原生兼容通道',
        );
      }
      if (local.hasSystemQuickShareAirDropBridge) {
        return const SmartRoutePlan(
          primaryProtocol: 'air_drop',
          primaryBearer: 'system_native_bridge',
          fallbackProtocol: 'smb_fallback',
          fallbackBearer: 'smb_directory',
          requiresUserHotspotPrompt: false,
          rationale: '委托 Android 系统级 Quick Share ↔ AirDrop 桥接',
        );
      }
    }
    if (!peer.hasNadagoInstalled && peer.supportsMta) {
      return SmartRoutePlan(
        primaryProtocol: 'mta',
        primaryBearer: local.hasCommonWifiLan
            ? 'wifi_lan'
            : 'ble_soft_ap_upgrade',
        fallbackProtocol: 'quick_share',
        fallbackBearer: 'wifi_lan',
        requiresUserHotspotPrompt:
            !local.hasCommonWifiLan && local.platform == 'ios',
        rationale: '对接国行安卓互传联盟（MTA）',
      );
    }
    return SmartRoutePlan(
      primaryProtocol: 'quick_share',
      primaryBearer: local.hasCommonWifiLan
          ? 'wifi_lan'
          : 'ble_soft_ap_upgrade',
      requiresUserHotspotPrompt:
          !local.hasCommonWifiLan && local.platform == 'ios',
      rationale: '默认走 Quick Share 兼容端点',
    );
  }
}
