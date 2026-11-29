import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import '../bearer/platform_bearer.dart';
import '../rust_bridge.dart';
import '../rust_live_receiver.dart';
import '../transfer_adapter.dart';

/// Bidirectional Mutual Transmission Alliance (互传联盟 / MTA) adapter for Xiaomi, OPPO,
/// vivo, Honor, Samsung, Meizu, OnePlus, realme, and Lenovo devices, backed by `nadago-core`.
class MtaAdapter implements TransferAdapter {
  MtaAdapter({
    NadagoRustCore? rustCore,
    PlatformRadioBearer? bearer,
    Future<Directory> Function()? receiveDirectory,
    String? bindIp,
  }) : _core = rustCore ?? NadagoRustCore.tryLoad(),
       _bearer = bearer {
    _receiver = RustLiveReceiverBridge(
      protocol: 'mta',
      protocolLabel: '互传联盟',
      bearerLabel: 'BLE + Wi-Fi Direct',
      emit: _emit,
      rustCore: _core,
      receiveDirectory: receiveDirectory,
      bindIp: bindIp,
    );
  }

  final NadagoRustCore? _core;
  final PlatformRadioBearer? _bearer;
  late final RustLiveReceiverBridge _receiver;
  final _events = StreamController<TransferEvent>.broadcast();
  final _peers = <String, _MtaEndpoint>{};
  StreamSubscription<BleDiscoveryEvent>? _bleSub;
  bool _discovering = false;
  bool _disposed = false;

  int? get listeningPort => _receiver.listeningPort;

  @override
  Stream<TransferEvent> get events => _events.stream;

  void _emit(TransferEvent event) {
    if (!_disposed) _events.add(event);
  }

  /// Register an MTA peer endpoint (resolved via BLE GATT SoftAP handoff or LAN).
  void registerPeer({
    required String id,
    required String name,
    required String address,
    required int port,
    String brand = 'xiaomi',
    String bearerLabel = 'BLE + Wi-Fi Direct',
  }) {
    _peers[id] = _MtaEndpoint(address, port, brand);
    _emit(
      PeerFound(
        SharePeer(
          id,
          DeviceIdentity(name, DeviceType.phone),
          protocolLabel: '互传联盟 ($brand)',
          bearerLabel: bearerLabel,
        ),
      ),
    );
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
  }

  void _onBleDiscovered(BleDiscoveryEvent event) {
    final core = _core;
    if (core == null) return;
    final raw =
        event.serviceData['3331'] ??
        event.serviceData['00003331-0000-1000-8000-00805F9B34FB'];
    if (raw == null || raw.length < 6) return;
    try {
      final decoded = core.decodeMtaBle(raw);
      final name = (decoded['device_name'] as String?) ?? event.name;
      final brand = (decoded['brand'] as String?) ?? 'mta';
      final peerId = 'ble-${event.id}';
      _peers.putIfAbsent(peerId, () => _MtaEndpoint('192.168.49.1', 8999, brand));
      _emit(
        PeerFound(
          SharePeer(
            peerId,
            DeviceIdentity(name.isEmpty ? '互传联盟设备' : name, DeviceType.phone),
            protocolLabel: '互传联盟 ($brand)',
            bearerLabel: decoded['supports_5ghz'] == true
                ? 'BLE 发现 · 5GHz P2P'
                : 'BLE 发现 · P2P',
          ),
        ),
      );
    } catch (_) {}
  }

  @override
  Future<void> stopDiscovery() async {
    _discovering = false;
    await _bleSub?.cancel();
    _bleSub = null;
    for (final id in _peers.keys.toList()) {
      _peers.remove(id);
      _emit(PeerLost(id));
    }
  }

  @override
  Future<void> startReceiving(DeviceIdentity identity) async {
    if (_disposed || _receiver.isRunning) return;
    await _receiver.start(identity);
    await _bearer?.startBleAdvertise(identity.name);
  }

  @override
  Future<void> stopReceiving() async {
    await _receiver.stop();
    await _bearer?.stopBleAdvertise();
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
    _emit(TransferProgress(transferId, 0.1));
    Timer? keepAlive;
    var syntheticProgress = 0.1;
    try {
      final addr = '${peer.address}:${peer.port}';
      final senderName = sender.name;
      final brand = peer.brand;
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
      final outcome = await _runMtaSendInIsolate(
        addr: addr,
        senderName: senderName,
        brand: brand,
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
}

class _MtaEndpoint {
  const _MtaEndpoint(this.address, this.port, this.brand);
  final String address;
  final int port;
  final String brand;
}

Future<TransferOutcome> _runMtaSendInIsolate({
  required String addr,
  required String senderName,
  required String brand,
  required List<String> filePaths,
  required int timeoutSecs,
}) => Isolate.run<TransferOutcome>(() {
  final core = NadagoRustCore.tryLoad();
  if (core == null) return TransferOutcome.failed;
  try {
    core.sendMta(
      targetAddr: addr,
      senderName: senderName,
      brand: brand,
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
