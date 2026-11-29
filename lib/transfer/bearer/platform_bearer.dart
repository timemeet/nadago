import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

import '../../device.dart';

/// Host radio & OS capabilities queried via `app.nadago/bearer`.
class HostRadioCapabilities {
  const HostRadioCapabilities({
    required this.platform,
    required this.osMajorVersion,
    required this.hasCommonWifiLan,
    required this.hasBle,
    required this.hasMulticastEntitlement,
    required this.hasWifiAware,
    required this.hasWifiDirectGo,
    required this.hasHotspotJoinApi,
    required this.hasNativeAwdl,
    required this.hasNl80211RawAwdl,
    required this.hasSystemQuickShareAirDropBridge,
  });

  final String platform;
  final int osMajorVersion;
  final bool hasCommonWifiLan;
  final bool hasBle;
  final bool hasMulticastEntitlement;
  final bool hasWifiAware;
  final bool hasWifiDirectGo;
  final bool hasHotspotJoinApi;
  final bool hasNativeAwdl;
  final bool hasNl80211RawAwdl;
  final bool hasSystemQuickShareAirDropBridge;

  Map<String, dynamic> toRustJson() => {
    'platform': platform,
    'os_major_version': osMajorVersion,
    'has_common_wifi_lan': hasCommonWifiLan,
    'has_ble': hasBle,
    'has_multicast_entitlement': hasMulticastEntitlement,
    'has_wifi_aware': hasWifiAware,
    'has_wifi_direct_go': hasWifiDirectGo,
    'has_hotspot_join_api': hasHotspotJoinApi,
    'has_native_awdl': hasNativeAwdl,
    'has_nl80211_raw_awdl': hasNl80211RawAwdl,
    'has_system_quick_share_airdrop_bridge': hasSystemQuickShareAirDropBridge,
  };

  factory HostRadioCapabilities.fromPlatformMap(
    Map<Object?, Object?> map, {
    required bool hasCommonWifiLan,
  }) => HostRadioCapabilities(
    platform: (map['platform'] as String?) ?? _defaultPlatformKey(),
    osMajorVersion: (map['osMajorVersion'] as int?) ?? 0,
    hasCommonWifiLan: hasCommonWifiLan,
    hasBle: (map['hasBle'] as bool?) ?? false,
    hasMulticastEntitlement: (map['hasMulticastEntitlement'] as bool?) ?? false,
    hasWifiAware: (map['hasWifiAware'] as bool?) ?? false,
    hasWifiDirectGo: (map['hasWifiDirectGo'] as bool?) ?? false,
    hasHotspotJoinApi: (map['hasHotspotJoinApi'] as bool?) ?? false,
    hasNativeAwdl: (map['hasNativeAwdl'] as bool?) ?? false,
    hasNl80211RawAwdl: (map['hasNl80211RawAwdl'] as bool?) ?? false,
    hasSystemQuickShareAirDropBridge:
        (map['hasSystemQuickShareAirDropBridge'] as bool?) ?? false,
  );

  factory HostRadioCapabilities.fallback({bool hasCommonWifiLan = true}) {
    final key = _defaultPlatformKey();
    return HostRadioCapabilities(
      platform: key,
      osMajorVersion: key == 'ios' ? 27 : 15,
      hasCommonWifiLan: hasCommonWifiLan,
      hasBle: true,
      hasMulticastEntitlement: key != 'ios',
      hasWifiAware: key == 'ios' || key == 'android',
      hasWifiDirectGo: key == 'android' || key == 'harmony_os',
      hasHotspotJoinApi: key == 'ios' || key == 'android',
      hasNativeAwdl: key == 'ios' || key == 'mac_os',
      hasNl80211RawAwdl: false,
      hasSystemQuickShareAirDropBridge: false,
    );
  }

  static String _defaultPlatformKey() {
    if (isHarmonyOS) return 'harmony_os';
    if (Platform.isIOS) return 'ios';
    if (Platform.isAndroid) return 'android';
    if (Platform.isMacOS) return 'mac_os';
    if (Platform.isWindows) return 'windows';
    return 'linux';
  }
}

class BleDiscoveryEvent {
  const BleDiscoveryEvent({
    required this.id,
    required this.name,
    required this.rssi,
    required this.manufacturerData,
    required this.serviceData,
  });

  final String id;
  final String name;
  final int rssi;
  final List<int> manufacturerData;
  final Map<String, List<int>> serviceData;
}

class AwdlPeerEvent {
  const AwdlPeerEvent({
    required this.name,
    required this.domain,
    this.host,
    this.ip,
    this.port,
    this.interfaceIndex,
    required this.added,
  });

  final String name;
  final String domain;
  final String? host;
  final String? ip;
  final int? port;
  final int? interfaceIndex;
  final bool added;
}

/// Unified Flutter <-> Native radio bearer bridge (`app.nadago/bearer`).
class PlatformRadioBearer {
  PlatformRadioBearer() {
    _channel.setMethodCallHandler(_handleNativeCall);
  }

  static const _channel = MethodChannel('app.nadago/bearer');
  final _bleEvents = StreamController<BleDiscoveryEvent>.broadcast();
  final _awdlEvents = StreamController<AwdlPeerEvent>.broadcast();

  Stream<BleDiscoveryEvent> get bleDiscoveries => _bleEvents.stream;
  Stream<AwdlPeerEvent> get awdlPeers => _awdlEvents.stream;

  Future<void> _handleNativeCall(MethodCall call) async {
    if (call.method == 'onBleDiscovered' && call.arguments is Map) {
      final raw = call.arguments as Map;
      final svcRaw = (raw['serviceData'] as Map?) ?? const {};
      final serviceData = <String, List<int>>{
        for (final entry in svcRaw.entries)
          entry.key.toString(): (entry.value as List).cast<int>(),
      };
      _bleEvents.add(
        BleDiscoveryEvent(
          id: (raw['id'] as String?) ?? '',
          name: (raw['name'] as String?) ?? '',
          rssi: (raw['rssi'] as int?) ?? -90,
          manufacturerData:
              ((raw['manufacturerData'] as List?) ?? const <int>[]).cast<int>(),
          serviceData: serviceData,
        ),
      );
    } else if (call.method == 'onAwdlPeer' && call.arguments is Map) {
      final raw = call.arguments as Map;
      _awdlEvents.add(
        AwdlPeerEvent(
          name: (raw['name'] as String?) ?? '',
          domain: (raw['domain'] as String?) ?? 'local.',
          host: raw['host'] as String?,
          ip: raw['ip'] as String?,
          port: raw['port'] as int?,
          interfaceIndex: raw['interfaceIndex'] as int?,
          added: (raw['added'] as bool?) ?? true,
        ),
      );
    }
  }

  Future<HostRadioCapabilities> probeCapabilities({
    bool hasCommonWifiLan = true,
  }) async {
    try {
      final raw = await _channel.invokeMapMethod<Object?, Object?>(
        'getCapabilities',
      );
      if (raw != null) {
        return HostRadioCapabilities.fromPlatformMap(
          raw,
          hasCommonWifiLan: hasCommonWifiLan,
        );
      }
    } on MissingPluginException {
      // Native bearer bridge unavailable (e.g. unit test environment).
    } on PlatformException {
      // Fallback to OS defaults.
    }
    return HostRadioCapabilities.fallback(hasCommonWifiLan: hasCommonWifiLan);
  }

  Future<bool> startBleScan() => _invokeBool('startBleScan');
  Future<bool> stopBleScan() => _invokeBool('stopBleScan');
  Future<bool> startBleAdvertise(String name) =>
      _invokeBool('startBleAdvertise', {'name': name});
  Future<bool> stopBleAdvertise() => _invokeBool('stopBleAdvertise');
  Future<bool> startAwdlBrowse() => _invokeBool('startAwdlBrowse');
  Future<bool> stopAwdlBrowse() => _invokeBool('stopAwdlBrowse');

  /// iOS `NEHotspotConfigurationManager` one-shot SoftAP join (`joinOnce = true`).
  Future<bool> joinTemporaryHotspot({
    required String ssid,
    required String passphrase,
    bool joinOnce = true,
  }) async {
    try {
      final res = await _channel.invokeMapMethod<Object?, Object?>(
        'joinTemporaryHotspot',
        {'ssid': ssid, 'passphrase': passphrase, 'joinOnce': joinOnce},
      );
      return res?['joined'] == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  Future<bool> leaveTemporaryHotspot() => _invokeBool('leaveTemporaryHotspot');

  /// Create a temporary Wi-Fi Direct Group Owner (Android / HarmonyOS) for off-router transfer.
  Future<Map<String, Object?>?> createTemporaryP2pGroup() async {
    try {
      final res = await _channel.invokeMapMethod<Object?, Object?>(
        'createTemporaryP2pGroup',
      );
      if (res == null) return null;
      return {for (final e in res.entries) e.key.toString(): e.value};
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  Future<bool> removeTemporaryP2pGroup() =>
      _invokeBool('removeTemporaryP2pGroup');
  Future<bool> startWifiAwareSession() => _invokeBool('startWifiAwareSession');
  Future<bool> stopWifiAwareSession() => _invokeBool('stopWifiAwareSession');

  /// Query available disk bytes on the target filesystem via native platform API.
  Future<int?> getAvailableDiskBytes([String? path]) async {
    try {
      final res = await _channel.invokeMethod<num>(
        'getAvailableDiskBytes',
        path == null ? null : {'path': path},
      );
      return res?.toInt();
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Delegates to Android 2026 system Quick Share <-> AirDrop or macOS AirDrop baseline.
  Future<bool> openSystemBridge(List<String> paths) async {
    final method = Platform.isMacOS
        ? 'openSystemAirDrop'
        : 'openSystemQuickShareBridge';
    return _invokeBool(method, {'paths': paths});
  }

  Future<bool> _invokeBool(String method, [Object? arguments]) async {
    try {
      return await _channel.invokeMethod<bool>(method, arguments) ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  Future<void> dispose() async {
    _channel.setMethodCallHandler(null);
    await _bleEvents.close();
    await _awdlEvents.close();
  }
}
