import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import '../bearer/platform_bearer.dart';
import '../rust_bridge.dart';
import '../rust_live_receiver.dart';
import '../transfer_adapter.dart';

enum AirDropRouteMode {
  awdlDirect,
  wifiAwareNan,
  systemBridge,
}

/// Bidirectional dual-track AirDrop / AWDL + iOS 26 Wi-Fi Aware (NAN 4.0) +
/// Android 2026 System Quick Share <-> AirDrop Bridge Adapter.
class AirDropAdapter implements TransferAdapter {
  AirDropAdapter({
    NadagoRustCore? rustCore,
    PlatformRadioBearer? bearer,
    Future<Directory> Function()? receiveDirectory,
    String? bindIp,
  }) : _bearer = bearer {
    _awdlReceiver = RustLiveReceiverBridge(
      protocol: 'airdrop',
      protocolLabel: 'AirDrop / AWDL',
      bearerLabel: 'AWDL 直连',
      emit: _emit,
      rustCore: rustCore,
      receiveDirectory: receiveDirectory,
      bindIp: bindIp,
    );
    _nanReceiver = RustLiveReceiverBridge(
      protocol: 'wifi_aware',
      protocolLabel: 'Nadago NAN',
      bearerLabel: 'Wi-Fi Aware 并发',
      emit: _emit,
      rustCore: rustCore,
      receiveDirectory: receiveDirectory,
      bindIp: bindIp,
    );
  }

  final PlatformRadioBearer? _bearer;
  late final RustLiveReceiverBridge _awdlReceiver;
  late final RustLiveReceiverBridge _nanReceiver;
  final _events = StreamController<TransferEvent>.broadcast();
  final _peers = <String, _AirDropEndpoint>{};
  StreamSubscription<AwdlPeerEvent>? _awdlSub;
  bool _disposed = false;

  int? get awdlListeningPort => _awdlReceiver.listeningPort;
  int? get wifiAwareListeningPort => _nanReceiver.listeningPort;

  @override
  Stream<TransferEvent> get events => _events.stream;

  void _emit(TransferEvent event) {
    if (!_disposed) _events.add(event);
  }

  void registerPeer({
    required String id,
    required String name,
    required String address,
    required int port,
    required AirDropRouteMode mode,
    DeviceType type = DeviceType.phone,
    String? pairingSecret,
  }) {
    _peers[id] = _AirDropEndpoint(address, port, mode, pairingSecret);
    final (protoLabel, bearerLabel) = switch (mode) {
      AirDropRouteMode.awdlDirect => ('AirDrop', 'AWDL 直连'),
      AirDropRouteMode.wifiAwareNan => ('Nadago NAN', 'Wi-Fi Aware 并发'),
      AirDropRouteMode.systemBridge => ('AirDrop', '系统级 Quick Share 桥接'),
    };
    _emit(
      PeerFound(
        SharePeer(
          id,
          DeviceIdentity(name, type),
          protocolLabel: protoLabel,
          bearerLabel: bearerLabel,
        ),
      ),
    );
  }

  @override
  Future<void> startDiscovery() async {
    final bearer = _bearer;
    if (bearer == null) return;
    final caps = await bearer.probeCapabilities();
    if (caps.hasSystemQuickShareAirDropBridge) {
      registerPeer(
        id: 'system-airdrop-bridge',
        name: '附近 Apple 设备（系统原生互通）',
        address: '0.0.0.0',
        port: 0,
        mode: AirDropRouteMode.systemBridge,
      );
    }
    if (caps.hasNativeAwdl) {
      await _awdlSub?.cancel();
      _awdlSub = bearer.awdlPeers.listen((ev) {
        final id = 'awdl:${ev.name}';
        if (!ev.added) {
          if (_peers.remove(id) != null) {
            _emit(PeerLost(id));
          }
          return;
        }
        final resolvedAddress = formatAwdlTargetAddress(
          ip: ev.ip,
          host: ev.host,
          interfaceIndex: ev.interfaceIndex,
        );
        if (resolvedAddress != null && ev.port != null && ev.port! > 0) {
          registerPeer(
            id: id,
            name: ev.name,
            address: resolvedAddress,
            port: ev.port!,
            mode: AirDropRouteMode.awdlDirect,
          );
        }
      });
      await bearer.startAwdlBrowse();
    }
  }

  @override
  Future<void> stopDiscovery() async {
    await _awdlSub?.cancel();
    _awdlSub = null;
    await _bearer?.stopAwdlBrowse();
    for (final id in _peers.keys.toList()) {
      _peers.remove(id);
      _emit(PeerLost(id));
    }
  }

  @override
  Future<void> startReceiving(DeviceIdentity identity) async {
    if (_disposed) return;
    await _awdlReceiver.start(identity, modelName: 'Nadago');
    await _nanReceiver.start(identity, pairingSecret: 'nadago-nan-4.0');
  }

  @override
  Future<void> stopReceiving() async {
    await _awdlReceiver.stop();
    await _nanReceiver.stop();
  }

  @override
  Future<void> send(
    String transferId,
    String deviceId,
    DeviceIdentity sender,
    List<String> paths,
  ) async {
    final peer = _peers[deviceId];
    if (peer == null) {
      _emit(TransferFinished(transferId, TransferOutcome.disconnected));
      return;
    }

    if (peer.mode == AirDropRouteMode.systemBridge) {
      final opened = await _bearer?.openSystemBridge(paths) ?? false;
      _emit(
        TransferFinished(
          transferId,
          opened ? TransferOutcome.complete : TransferOutcome.failed,
        ),
      );
      return;
    }

    _emit(TransferProgress(transferId, 0.1));
    Timer? keepAlive;
    var syntheticProgress = 0.1;
    try {
      final addr = formatSocketTarget(peer.address, peer.port);
      final senderName = sender.name;
      final filePaths = List<String>.of(paths);
      final mode = peer.mode;
      final secret = peer.pairingSecret ?? 'nadago-nan-4.0';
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

      final outcome = await _runAirDropSendInIsolate(
        addr: addr,
        senderName: senderName,
        filePaths: filePaths,
        isWifiAware: mode == AirDropRouteMode.wifiAwareNan,
        pairingSecret: secret,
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
      _awdlReceiver.respond(transferId, accept) ||
      _nanReceiver.respond(transferId, accept);

  @override
  Future<void> cancel(String transferId) async {
    respond(transferId, false);
  }

  @override
  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    await stopDiscovery();
    await stopReceiving();
    await _events.close();
  }
  /// Format a resolved AWDL endpoint into an address string suitable for `nadago_core`.
  /// Preserves IPv6 link-local interface scope (`[fe80::...%<ifIndex>]`) when resolved.
  static String? formatAwdlTargetAddress({
    String? ip,
    String? host,
    int? interfaceIndex,
  }) {
    if (ip != null && ip.isNotEmpty) {
      if (ip.contains(':')) {
        final hasScope = ip.contains('%');
        final scoped = !hasScope && interfaceIndex != null && interfaceIndex > 0
            ? '$ip%$interfaceIndex'
            : ip;
        return scoped.startsWith('[') ? scoped : '[$scoped]';
      }
      return ip;
    }
    if (host != null && host.isNotEmpty) {
      return host.endsWith('.') ? host.substring(0, host.length - 1) : host;
    }
    return null;
  }

  static String formatSocketTarget(String address, int port) {
    if (address.contains(':') && !address.startsWith('[')) {
      return '[$address]:$port';
    }
    return '$address:$port';
  }
}

class _AirDropEndpoint {
  const _AirDropEndpoint(this.address, this.port, this.mode, this.pairingSecret);
  final String address;
  final int port;
  final AirDropRouteMode mode;
  final String? pairingSecret;
}

Future<TransferOutcome> _runAirDropSendInIsolate({
  required String addr,
  required String senderName,
  required List<String> filePaths,
  required bool isWifiAware,
  required String pairingSecret,
  required int timeoutSecs,
}) => Isolate.run<TransferOutcome>(() {
  final core = NadagoRustCore.tryLoad();
  if (core == null) return TransferOutcome.failed;
  try {
    if (isWifiAware) {
      core.sendWifiAware(
        targetAddr: addr,
        senderName: senderName,
        filePaths: filePaths,
        pairingSecret: pairingSecret,
        timeoutSecs: timeoutSecs,
      );
    } else {
      core.sendAirDrop(
        targetAddr: addr,
        senderName: senderName,
        filePaths: filePaths,
        timeoutSecs: timeoutSecs,
      );
    }
    return TransferOutcome.complete;
  } on RustCoreException catch (e) {
    if (e.message.contains('declined')) return TransferOutcome.declined;
    if (e.message.contains('timed out')) return TransferOutcome.timedOut;
    return TransferOutcome.failed;
  }
});
