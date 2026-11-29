import 'dart:async';

import 'transfer_adapter.dart';

class ProtocolRegistration {
  const ProtocolRegistration({
    required this.prefix,
    required this.label,
    required this.adapter,
    this.defaultBearerLabel,
  });

  final String prefix;
  final String label;
  final TransferAdapter adapter;
  final String? defaultBearerLabel;
}

/// Multi-protocol orchestrator that namespaces every peer ID and transfer session ID
/// with its protocol prefix (`qs:`, `hw:`, `mta:`, `ad:`), keeping `TransferController`
/// completely protocol-agnostic while running all compatible endpoints concurrently.
class CompositeTransferAdapter implements TransferAdapter {
  CompositeTransferAdapter(List<ProtocolRegistration> registrations)
    : _registrations = {for (final r in registrations) r.prefix: r} {
    for (final reg in registrations) {
      _subscriptions.add(
        reg.adapter.events.listen((event) => _forward(reg, event)),
      );
    }
  }

  final Map<String, ProtocolRegistration> _registrations;
  final _subscriptions = <StreamSubscription<TransferEvent>>[];
  final _events = StreamController<TransferEvent>.broadcast();
  final _outboundOwner = <String, String>{};
  final _inboundOwner = <String, String>{};
  bool _disposed = false;

  @override
  Stream<TransferEvent> get events => _events.stream;

  void _emit(TransferEvent event) {
    if (!_disposed) _events.add(event);
  }

  String _scopedId(String prefix, String raw) => '$prefix:$raw';

  (String prefix, String raw)? _splitId(String scoped) {
    final sep = scoped.indexOf(':');
    if (sep <= 0 || sep >= scoped.length - 1) return null;
    return (scoped.substring(0, sep), scoped.substring(sep + 1));
  }

  void _forward(ProtocolRegistration reg, TransferEvent event) {
    final prefix = reg.prefix;
    switch (event) {
      case PeerFound(:final peer):
        _emit(
          PeerFound(
            peer.withId(
              _scopedId(prefix, peer.id),
              protocolLabel: peer.protocolLabel ?? reg.label,
              bearerLabel: peer.bearerLabel ?? reg.defaultBearerLabel,
            ),
          ),
        );
      case PeerLost(:final deviceId):
        _emit(PeerLost(_scopedId(prefix, deviceId)));
      case IncomingOffer(:final id, :final peer, :final files, :final pin):
        final scopedId = _scopedId(prefix, id);
        _inboundOwner[scopedId] = prefix;
        _emit(
          IncomingOffer(
            scopedId,
            peer.withId(
              _scopedId(prefix, peer.id),
              protocolLabel: peer.protocolLabel ?? reg.label,
              bearerLabel: peer.bearerLabel ?? reg.defaultBearerLabel,
            ),
            files,
            pin,
          ),
        );
      case PinReady(:final id, :final pin):
        _emit(PinReady(_resolveEventTransferId(prefix, id), pin));
      case TransferProgress(:final id, :final fraction):
        _emit(TransferProgress(_resolveEventTransferId(prefix, id), fraction));
      case TransferFinished(:final id, :final outcome, :final files):
        final resolved = _resolveEventTransferId(prefix, id);
        _outboundOwner.remove(resolved);
        _inboundOwner.remove(resolved);
        _emit(TransferFinished(resolved, outcome, files: files));
      case ReceivingStopped():
        _emit(const ReceivingStopped());
    }
  }

  String _resolveEventTransferId(String prefix, String rawId) {
    if (_outboundOwner[rawId] == prefix) return rawId;
    final scoped = _scopedId(prefix, rawId);
    if (_inboundOwner[scoped] == prefix) return scoped;
    return rawId;
  }

  @override
  Future<void> startDiscovery() async {
    final failures = <Object>[];
    for (final reg in _registrations.values) {
      try {
        await reg.adapter.startDiscovery();
      } catch (err) {
        failures.add(err);
      }
    }
    if (failures.length == _registrations.length && failures.isNotEmpty) {
      throw failures.first;
    }
  }

  @override
  Future<void> stopDiscovery() async {
    await Future.wait([
      for (final reg in _registrations.values)
        reg.adapter.stopDiscovery().catchError((Object _) {}),
    ]);
  }

  @override
  Future<void> startReceiving(DeviceIdentity identity) async {
    final failures = <Object>[];
    for (final reg in _registrations.values) {
      try {
        await reg.adapter.startReceiving(identity);
      } catch (err) {
        failures.add(err);
      }
    }
    if (failures.length == _registrations.length && failures.isNotEmpty) {
      throw failures.first;
    }
  }

  @override
  Future<void> stopReceiving() async {
    await Future.wait([
      for (final reg in _registrations.values)
        reg.adapter.stopReceiving().catchError((Object _) {}),
    ]);
  }

  @override
  Future<void> send(
    String transferId,
    String deviceId,
    DeviceIdentity sender,
    List<String> paths,
  ) async {
    final parsed = _splitId(deviceId);
    final reg = parsed == null ? null : _registrations[parsed.$1];
    if (parsed == null || reg == null) {
      _emit(TransferFinished(transferId, TransferOutcome.disconnected));
      return;
    }
    _outboundOwner[transferId] = parsed.$1;
    try {
      await reg.adapter.send(transferId, parsed.$2, sender, paths);
    } catch (_) {
      _outboundOwner.remove(transferId);
      rethrow;
    }
  }

  @override
  bool respond(String transferId, bool accept) {
    final parsed = _splitId(transferId);
    if (parsed == null) return false;
    final reg = _registrations[parsed.$1];
    if (reg == null) return false;
    return reg.adapter.respond(parsed.$2, accept);
  }

  @override
  Future<void> cancel(String transferId) async {
    final owner = _outboundOwner[transferId];
    if (owner != null) {
      await _registrations[owner]?.adapter.cancel(transferId);
      return;
    }
    final parsed = _splitId(transferId);
    if (parsed != null) {
      await _registrations[parsed.$1]?.adapter.cancel(parsed.$2);
    }
  }

  @override
  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    for (final sub in _subscriptions) {
      await sub.cancel();
    }
    _subscriptions.clear();
    await Future.wait([
      for (final reg in _registrations.values)
        reg.adapter.dispose().catchError((Object _) {}),
    ]);
    await _events.close();
  }
}
