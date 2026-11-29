import 'dart:async';
import 'dart:io';

import '../settings/download_location.dart';
import 'rust_bridge.dart';
import 'transfer_adapter.dart';

/// Shared live receiver lifecycle helper that bridges `nadago-core`'s stateful
/// Rust `receiver_hub` into any Dart `TransferAdapter` (`huawei_share`, `mta`, `airdrop`, `wifi_aware`).
class RustLiveReceiverBridge {
  RustLiveReceiverBridge({
    required this.protocol,
    required this.protocolLabel,
    required this.bearerLabel,
    required this.emit,
    this.rustCore,
    this.receiveDirectory,
    this.bindIp,
  });

  final String protocol;
  final String protocolLabel;
  final String bearerLabel;
  final void Function(TransferEvent) emit;
  final NadagoRustCore? rustCore;
  final Future<Directory> Function()? receiveDirectory;
  final String? bindIp;

  int? _handle;
  int? _port;
  String? _discoveryIdentity;
  String? get discoveryIdentity => _discoveryIdentity;
  Timer? _poller;

  int? get listeningPort => _port;
  bool get isRunning => _handle != null;

  Future<int?> start(
    DeviceIdentity identity, {
    String? modelName,
    String? pairingSecret,
  }) async {
    if (_handle != null) return _port;
    final core = rustCore ?? NadagoRustCore.tryLoad();
    if (core == null) return null;
    final dir = receiveDirectory != null
        ? await receiveDirectory!()
        : await DownloadLocation.instance.resolve();
    final started = core.startReceiver(
      protocol: protocol,
      deviceName: identity.name,
      destinationDir: dir.path,
      bindIp: bindIp,
      modelName: modelName,
      pairingSecret: pairingSecret,
    );
    _discoveryIdentity = started['discovery_identity'] as String?;
    _handle = (started['handle'] as num).toInt();
    _port = (started['port'] as num).toInt();
    _poller = Timer.periodic(
      const Duration(milliseconds: 50),
      (_) => _drain(core),
    );
    return _port;
  }

  void _drain(NadagoRustCore core) {
    final handle = _handle;
    if (handle == null) return;
    final events = core.pollReceiverEvents(handle);
    for (final raw in events) {
      final kind = raw['kind'] as String?;
      if (kind == 'incoming_offer') {
        final files = ((raw['files'] as List?) ?? const [])
            .cast<Map<String, dynamic>>()
            .map(
              (f) => SharedFile(
                name: (f['name'] as String?) ?? 'file',
                size: (f['size'] as num?)?.toInt() ?? 0,
                mimeType:
                    (f['mime_type'] as String?) ?? 'application/octet-stream',
                localPath: f['local_path'] as String?,
              ),
            )
            .toList();
        emit(
          IncomingOffer(
            raw['transfer_id'] as String,
            SharePeer(
              (raw['peer_id'] as String?) ?? 'peer',
              DeviceIdentity(
                (raw['peer_name'] as String?) ?? '附近设备',
                DeviceType.phone,
              ),
              protocolLabel: protocolLabel,
              bearerLabel: bearerLabel,
            ),
            files,
            (raw['pin'] as String?) ?? '----',
          ),
        );
      } else if (kind == 'transfer_finished') {
        final files = ((raw['files'] as List?) ?? const [])
            .cast<Map<String, dynamic>>()
            .map(
              (f) => SharedFile(
                name: (f['name'] as String?) ?? 'file',
                size: (f['size'] as num?)?.toInt() ?? 0,
                mimeType:
                    (f['mime_type'] as String?) ?? 'application/octet-stream',
                localPath: f['local_path'] as String?,
              ),
            )
            .toList();
        emit(
          TransferFinished(
            raw['transfer_id'] as String,
            _parseOutcome(raw['outcome'] as String?),
            files: files,
          ),
        );
      } else if (kind == 'receiving_stopped') {
        emit(const ReceivingStopped());
      }
    }
  }

  bool respond(String transferId, bool accept) {
    final handle = _handle;
    if (handle == null) return false;
    final core = rustCore ?? NadagoRustCore.tryLoad();
    if (core == null) return false;
    return core.respondReceiverOffer(
      handle: handle,
      transferId: transferId,
      accept: accept,
    );
  }

  Future<void> stop() async {
    _poller?.cancel();
    _poller = null;
    final handle = _handle;
    _handle = null;
    _port = null;
    _discoveryIdentity = null;
    if (handle != null) {
      (rustCore ?? NadagoRustCore.tryLoad())?.stopReceiver(handle);
    }
  }

  static TransferOutcome _parseOutcome(String? raw) => switch (raw) {
    'complete' => TransferOutcome.complete,
    'declined' => TransferOutcome.declined,
    'cancelled' => TransferOutcome.cancelled,
    'timed_out' => TransferOutcome.timedOut,
    'disconnected' => TransferOutcome.disconnected,
    _ => TransferOutcome.failed,
  };
}
