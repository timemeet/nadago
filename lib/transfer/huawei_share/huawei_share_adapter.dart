import 'dart:async';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';

import '../bearer/platform_bearer.dart';
import '../rust_bridge.dart';
import '../rust_live_receiver.dart';
import '../transfer_adapter.dart';

/// Huawei Share compatible endpoint adapter backed by `nadago-core` Rust FFI.
///
/// Bidirectional:
/// - Discovery: BLE IPv4 bootstrap (no iOS multicast entitlement) + directed UDP 5684 CoAP unicast + SoftAP.
/// - Receive: Live interactive Rust TCP receiver (`IShareEcologyAuthSession` + DFile v2) + CoAP `mode=10` advertisement.
/// - Send: Full multi-file / empty-file / multi-block / CJK encrypted transfer in background isolate.
class HuaweiShareAdapter implements TransferAdapter {
  HuaweiShareAdapter({
    NadagoRustCore? rustCore,
    PlatformRadioBearer? bearer,
    Future<Directory> Function()? receiveDirectory,
    String? bindIp,
  }) : _core = rustCore ?? NadagoRustCore.tryLoad(),
       _bearer = bearer,
       _receiveDirectory = receiveDirectory,
       _bindIp = bindIp {
    _receiver = RustLiveReceiverBridge(
      protocol: 'huawei_share',
      protocolLabel: '华为分享',
      bearerLabel: 'CoAP / DFile',
      emit: _emit,
      rustCore: _core,
      receiveDirectory: _receiveDirectory,
      bindIp: _bindIp,
    );
  }

  final NadagoRustCore? _core;
  final PlatformRadioBearer? _bearer;
  final Future<Directory> Function()? _receiveDirectory;
  final String? _bindIp;
  late final RustLiveReceiverBridge _receiver;

  final _events = StreamController<TransferEvent>.broadcast();
  final _peers = <String, _HuaweiEndpoint>{};
  // Queries without a listening endpoint use an ephemeral discovery identity.
  final _queryIdentity = List.generate(
    6,
    (_) => Random.secure().nextInt(256).toRadixString(16).padLeft(2, '0'),
  ).join().toUpperCase();
  final _knownTargets = <String>{};
  StreamSubscription<BleDiscoveryEvent>? _bleSub;
  RawDatagramSocket? _coapSocket;
  Timer? _pollTimer;
  Timer? _advertiseTimer;
  DeviceIdentity? _receivingIdentity;
  bool _discovering = false;
  bool _disposed = false;

  int? get listeningPort => _receiver.listeningPort;

  @override
  Stream<TransferEvent> get events => _events.stream;

  void _emit(TransferEvent event) {
    if (!_disposed) _events.add(event);
  }

  /// Register a peer IPv4 (discovered over BLE, Personal Hotspot gateway, or manual UI entry)
  /// so directed CoAP unicast queries resolve its active Huawei Share TCP port.
  void registerDirectedPeer(String ipv4Address, {String? fallbackName}) {
    final addr = InternetAddress.tryParse(ipv4Address);
    if (addr == null || addr.type != InternetAddressType.IPv4) return;
    _knownTargets.add(ipv4Address);
    if (_discovering) {
      unawaited(_queryUnicast(addr, fallbackName: fallbackName));
    }
  }

  /// Register a directly addressed peer endpoint (useful for SoftAP or loopback verification).
  void registerResolvedPeer({
    required String id,
    required String name,
    required String address,
    required int port,
    DeviceType type = DeviceType.phone,
    String bearerLabel = 'CoAP / DFile',
  }) {
    _peers[id] = _HuaweiEndpoint(address, port);
    _emit(
      PeerFound(
        SharePeer(
          id,
          DeviceIdentity(name, type),
          protocolLabel: '华为分享',
          bearerLabel: bearerLabel,
        ),
      ),
    );
  }

  /// Parse a BLE GATT SoftAP handoff payload, join the peer's temporary SoftAP
  /// via `NEHotspotConfiguration(joinOnce: true)` (or platform equivalent), and
  /// immediately register its gateway IP for directed CoAP 5684 discovery.
  Future<bool> joinSoftApHandoff(List<int> handoffJsonBytes) async {
    final core = _core;
    final bearer = _bearer;
    if (core == null || bearer == null) return false;
    try {
      final offer = core.parseHuaweiSoftApHandoff(handoffJsonBytes);
      final ssid = offer['ssid'] as String?;
      final passphrase = offer['passphrase'] as String?;
      final gatewayIp = offer['gateway_ip'] as String?;
      if (ssid == null || passphrase == null || gatewayIp == null) return false;
      final joined = await bearer.joinTemporaryHotspot(
        ssid: ssid,
        passphrase: passphrase,
        joinOnce: offer['join_once'] != false,
      );
      if (!joined) return false;
      registerDirectedPeer(gatewayIp);
      return true;
    } catch (_) {
      return false;
    }
  }

  /// Detect off-router hotspot / Wi-Fi Direct client subnets (`172.20.10.x`,
  /// `192.168.43.x`, `192.168.49.x`) and return their `.1` gateway IPs for
  /// automatic directed CoAP discovery without multicast entitlement.
  static List<String> discoverHotspotGatewayTargets(List<String> localIpv4s) {
    final gateways = <String>{};
    for (final ip in localIpv4s) {
      final parts = ip.split('.');
      if (parts.length != 4) continue;
      final prefix = '${parts[0]}.${parts[1]}.${parts[2]}';
      if ((prefix == '172.20.10' ||
              prefix == '192.168.43' ||
              prefix == '192.168.49') &&
          parts[3] != '1') {
        gateways.add('$prefix.1');
      }
    }
    return gateways.toList(growable: false);
  }

  Future<void> _autoRegisterHotspotGateways() async {
    try {
      final interfaces = await NetworkInterface.list(
        type: InternetAddressType.IPv4,
      );
      final ips = [
        for (final iface in interfaces)
          for (final addr in iface.addresses) addr.address,
      ];
      for (final gw in discoverHotspotGatewayTargets(ips)) {
        _knownTargets.add(gw);
      }
    } catch (_) {}
  }

  @override
  Future<void> startDiscovery() async {
    if (_disposed || _discovering) return;
    _discovering = true;

    final bearer = _bearer;
    if (bearer != null) {
      _bleSub ??= bearer.bleDiscoveries.listen(_onBleDiscovered);
      unawaited(bearer.startBleScan());
    }

    await _autoRegisterHotspotGateways();
    await _ensureCoapSocket();
    _pollTimer = Timer.periodic(const Duration(seconds: 3), (_) {
      for (final ip in _knownTargets.toList()) {
        final parsed = InternetAddress.tryParse(ip);
        if (parsed != null) unawaited(_queryUnicast(parsed));
      }
    });
    for (final ip in _knownTargets.toList()) {
      final parsed = InternetAddress.tryParse(ip);
      if (parsed != null) unawaited(_queryUnicast(parsed));
    }
  }

  Future<void> _ensureCoapSocket() async {
    if (_coapSocket != null) return;
    try {
      _coapSocket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 5684);
      _coapSocket!.writeEventsEnabled = false;
      _coapSocket!.listen(_onCoapDatagram, onError: (Object _) {});
    } catch (_) {
      // Local network permission may still be pending.
    }
  }

  void _onBleDiscovered(BleDiscoveryEvent event) {
    final core = _core;
    if (core == null || event.manufacturerData.length < 17) return;
    try {
      final decoded = core.decodeBleBootstrap(event.manufacturerData);
      final ip = decoded['lan_ipv4'] as String?;
      if (ip != null && ip.isNotEmpty) {
        registerDirectedPeer(
          ip,
          fallbackName: event.name.isEmpty ? null : event.name,
        );
      }
    } catch (_) {
      // Ignore unrelated BLE manufacturer packets.
    }
  }

  Future<void> _queryUnicast(
    InternetAddress target, {
    String? fallbackName,
  }) async {
    final socket = _coapSocket;
    final core = _core;
    if (socket == null || core == null || !_discovering) return;
    try {
      final localIp = await bestLocalIpv4For(target);
      final packet = core.encodeHuaweiCoap(
        localIp: localIp,
        identityHex: _receiver.discoveryIdentity ?? _queryIdentity,
        deviceName: fallbackName ?? 'Nadago',
        tcpPort: _receiver.listeningPort ?? 0,
        mode: 1,
      );
      socket.send(packet, target, 5684);
    } catch (_) {}
  }

  Future<void> _advertiseToKnownTargets() async {
    final socket = _coapSocket;
    final core = _core;
    final port = _receiver.listeningPort;
    final identity = _receivingIdentity;
    final discoveryId = _receiver.discoveryIdentity;
    if (discoveryId == null) return;
    if (socket == null || core == null || port == null || identity == null) {
      return;
    }
    try {
      for (final ip in _knownTargets.toList()) {
        final target = InternetAddress.tryParse(ip);
        if (target == null) continue;
        final localIp = await bestLocalIpv4For(target);
        final packet = core.encodeHuaweiCoap(
          localIp: localIp,
          identityHex: discoveryId,
          deviceName: identity.name,
          tcpPort: port,
          mode: 10,
        );
        socket.send(packet, target, 5684);
      }
    } catch (_) {}
  }

  void _onCoapDatagram(RawSocketEvent event) {
    if (event != RawSocketEvent.read) return;
    final socket = _coapSocket;
    final core = _core;
    if (socket == null || core == null) return;
    for (var pkt = socket.receive(); pkt != null; pkt = socket.receive()) {
      try {
        final peer = core.decodeHuaweiCoap(pkt.data);
        if ((pkt.data[0] & 0x30) == 0) {
          socket.send(
            [0x60, 0, pkt.data[2], pkt.data[3]],
            pkt.address,
            pkt.port,
          );
        }
        final port = (peer['port'] as num?)?.toInt() ?? 0;
        final accepts = peer['accepts_sharing'] == true;
        final ip = (peer['wlan_ip'] as String?) ?? pkt.address.address;
        if (port > 0 && accepts) {
          final id = 'peer-$ip';
          final name = (peer['device_name'] as String?) ?? '华为设备';
          final type = _parseType(peer['device_type'] as String?);
          registerResolvedPeer(
            id: id,
            name: name,
            address: ip,
            port: port,
            type: type,
            bearerLabel: 'Wi-Fi LAN / CoAP',
          );
        }
      } catch (_) {}
    }
  }

  @override
  Future<void> stopDiscovery() async {
    _discovering = false;
    _pollTimer?.cancel();
    _pollTimer = null;
    await _bleSub?.cancel();
    _bleSub = null;
    if (!_receiver.isRunning) {
      _coapSocket?.close();
      _coapSocket = null;
    }
    for (final id in _peers.keys.toList()) {
      _peers.remove(id);
      _emit(PeerLost(id));
    }
  }

  @override
  Future<void> startReceiving(DeviceIdentity identity) async {
    if (_disposed || _receiver.isRunning) return;
    _receivingIdentity = identity;
    await _receiver.start(identity);
    await _ensureCoapSocket();
    await _bearer?.startBleAdvertise(identity.name);
    _advertiseTimer = Timer.periodic(
      const Duration(seconds: 2),
      (_) => unawaited(_advertiseToKnownTargets()),
    );
    unawaited(_advertiseToKnownTargets());
  }

  @override
  Future<void> stopReceiving() async {
    _advertiseTimer?.cancel();
    _advertiseTimer = null;
    _receivingIdentity = null;
    await _receiver.stop();
    await _bearer?.stopBleAdvertise();
    if (!_discovering) {
      _coapSocket?.close();
      _coapSocket = null;
    }
  }

  @override
  Future<void> send(
    String transferId,
    String deviceId,
    DeviceIdentity sender,
    List<String> paths,
  ) async {
    final target = _peers[deviceId];
    if (target == null) {
      _emit(TransferFinished(transferId, TransferOutcome.disconnected));
      return;
    }
    _emit(TransferProgress(transferId, 0.1));
    Timer? keepAlive;
    var syntheticProgress = 0.1;
    try {
      final addr = '${target.address}:${target.port}';
      final senderName = sender.name;
      final filePaths = List<String>.of(paths);
      var totalBytes = 0;
      for (final path in filePaths) {
        try {
          totalBytes += await File(path).length();
        } catch (_) {}
      }
      final timeoutSecs = (45 + (totalBytes ~/ (1024 * 1024))).clamp(45, 300);
      keepAlive = Timer.periodic(const Duration(seconds: 15), (_) {
        if (syntheticProgress < 0.9) {
          syntheticProgress = (syntheticProgress + 0.05).clamp(0.1, 0.9);
          _emit(TransferProgress(transferId, syntheticProgress));
        }
      });
      final outcome = await _runHuaweiSendInIsolate(
        addr: addr,
        senderName: senderName,
        filePaths: filePaths,
        timeoutSecs: timeoutSecs,
      );
      if (outcome == TransferOutcome.complete) {
        _emit(TransferProgress(transferId, 1.0));
      }
      _emit(TransferFinished(transferId, outcome));
    } catch (_) {
      _emit(TransferFinished(transferId, TransferOutcome.failed));
    } finally {
      keepAlive?.cancel();
    }
  }

  @override
  bool respond(String transferId, bool accept) =>
      _receiver.respond(transferId, accept);

  @override
  Future<void> cancel(String transferId) async {
    _receiver.respond(transferId, false);
  }

  @override
  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    await stopDiscovery();
    await stopReceiving();
    await _events.close();
  }

  /// Select the local private IPv4 address matching `target`'s /24 subnet first
  /// (critical for iPhone Personal Hotspot `bridge100` `172.20.10.1` vs cellular `pdp_ip0`).
  static Future<String> bestLocalIpv4For(InternetAddress target) async {
    final interfaces = await NetworkInterface.list(
      type: InternetAddressType.IPv4,
    );
    return selectLocalIpv4ForTarget(
      target.address,
      [
        for (final iface in interfaces)
          for (final addr in iface.addresses)
            (iface.name, addr.address),
      ],
    );
  }

  static String selectLocalIpv4ForTarget(
    String targetIpv4,
    List<(String interfaceName, String address)> candidates,
  ) {
    final targetParts = targetIpv4.split('.');
    String? samePrefix24;
    String? samePrefix16;
    String? preferredPrivate;
    String? fallback;

    for (final (ifaceName, ip) in candidates) {
      if (ip.startsWith('127.')) continue;
      fallback ??= ip;
      final parts = ip.split('.');
      if (targetParts.length == 4 && parts.length == 4) {
        if (parts[0] == targetParts[0] &&
            parts[1] == targetParts[1] &&
            parts[2] == targetParts[2]) {
          samePrefix24 = ip;
          break;
        }
        if (parts[0] == targetParts[0] && parts[1] == targetParts[1]) {
          samePrefix16 ??= ip;
        }
      }
      final isHotspotOrWifi =
          ifaceName.startsWith('bridge') ||
          ifaceName.startsWith('en') ||
          ifaceName.startsWith('wlan') ||
          ifaceName.startsWith('ap');
      final isPrivate =
          ip.startsWith('192.168.') ||
          ip.startsWith('10.') ||
          ip.startsWith('172.');
      if (isHotspotOrWifi && isPrivate) {
        preferredPrivate ??= ip;
      }
    }
    return samePrefix24 ?? samePrefix16 ?? preferredPrivate ?? fallback ?? '127.0.0.1';
  }

  static DeviceType _parseType(String? raw) => switch (raw) {
    'phone' => DeviceType.phone,
    'tablet' => DeviceType.tablet,
    'computer' => DeviceType.computer,
    _ => DeviceType.phone,
  };
}

class _HuaweiEndpoint {
  const _HuaweiEndpoint(this.address, this.port);
  final String address;
  final int port;
}

Future<TransferOutcome> _runHuaweiSendInIsolate({
  required String addr,
  required String senderName,
  required List<String> filePaths,
  required int timeoutSecs,
}) => Isolate.run<TransferOutcome>(() {
  final core = NadagoRustCore.tryLoad();
  if (core == null) return TransferOutcome.failed;
  try {
    core.sendHuaweiShare(
      targetAddr: addr,
      senderName: senderName,
      filePaths: filePaths,
      timeoutSecs: timeoutSecs,
    );
    return TransferOutcome.complete;
  } on RustCoreException catch (e) {
    if (e.message.contains('declined')) return TransferOutcome.declined;
    if (e.message.contains('timed out')) return TransferOutcome.timedOut;
    return TransferOutcome.failed;
  }
});
