import 'dart:async';
import 'dart:io';

import 'package:bonsoir/bonsoir.dart';
import 'package:flutter/foundation.dart';
import 'package:uuid/uuid.dart';

import '../bearer/platform_bearer.dart';
import '../rust_bridge.dart';
import '../transfer_adapter.dart';
import 'framed_socket.dart';
import 'quick_share_session.dart';
import 'wire.dart';

/// Local-network & off-router Quick Share adapter.
/// Combines mDNS discovery with optional BLE Fast Initiation (`0xFEF3`) scanning
/// and temporary Wi-Fi Direct Group Owner upgrades backed by `nadago_core`.
class QuickShareAdapter implements TransferAdapter {
  QuickShareAdapter({
    PlatformRadioBearer? bearer,
    NadagoRustCore? rustCore,
  }) : _bearer = bearer,
       _core = rustCore ?? (bearer != null ? NadagoRustCore.tryLoad() : null);

  final PlatformRadioBearer? _bearer;
  final NadagoRustCore? _core;
  final _events = StreamController<TransferEvent>.broadcast();
  final _peers = <String, _LocatedPeer>{};
  final _sessions = <String, _Transfer>{};
  final _bleFastInitTokens = <String>{};
  final _endpointId = QuickShareEndpoint.local(
    const DeviceIdentity('Nadago', DeviceType.unknown),
  ).id;

  BonsoirBroadcast? _registration;
  StreamSubscription<BonsoirBroadcastEvent>? _registrationEvents;
  BonsoirDiscovery? _discovery;
  StreamSubscription<BonsoirDiscoveryEvent>? _discoveryEvents;
  StreamSubscription<BleDiscoveryEvent>? _bleSub;
  ServerSocket? _listener;
  bool _disposed = false;

  Set<String> get observedBleFastInitTokens => Set.unmodifiable(_bleFastInitTokens);

  @override
  Stream<TransferEvent> get events => _events.stream;

  void _emit(TransferEvent event) {
    if (!_disposed) _events.add(event);
  }

  @override
  Future<void> startDiscovery() async {
    if (_disposed || _discovery != null) return;
    final bearer = _bearer;
    if (bearer != null) {
      _bleSub ??= bearer.bleDiscoveries.listen(_onBleDiscovered);
      unawaited(bearer.startBleScan());
    }
    final discovery = BonsoirDiscovery(type: QuickShareEndpoint.serviceType);
    _discovery = discovery;
    try {
      await discovery.initialize();
      if (!identical(_discovery, discovery)) return;
      _discoveryEvents = discovery.eventStream!.listen(
        (event) {
          if (!identical(_discovery, discovery)) return;
          if (event is BonsoirDiscoveryServiceFoundEvent &&
              event.service.hostAddress == null) {
            unawaited(
              event.service
                  .resolve(discovery.serviceResolver)
                  .catchError((Object _) {}),
            );
          } else if (event is BonsoirDiscoveryServiceLostEvent) {
            final id = _peers.entries
                .where((pair) => pair.value.serviceName == event.service.name)
                .firstOrNull
                ?.key;
            if (id != null) {
              _peers.remove(id);
              _emit(PeerLost(id));
            }
          } else if (event is BonsoirDiscoveryServiceFoundEvent ||
              event is BonsoirDiscoveryServiceResolvedEvent ||
              event is BonsoirDiscoveryServiceUpdatedEvent) {
            final service = event.service;
            if (service != null) _updatePeer(service);
          }
        },
        onError: (Object _) {
          unawaited(stopDiscovery().catchError((Object _) {}));
        },
      );
      await discovery.start();
    } catch (_) {
      await stopDiscovery();
      rethrow;
    }
  }

  void _updatePeer(BonsoirService service) {
    final advertisement = service.attributes['n'];
    if (advertisement == null || service.port <= 0 || service.port > 65535) {
      return;
    }
    final address = service.hostAddresses
        .map(InternetAddress.tryParse)
        .whereType<InternetAddress>()
        .where((ip) => ip.type == InternetAddressType.IPv4 && !ip.isLoopback)
        .firstOrNull;
    if (address == null) return;
    try {
      final endpoint = QuickShareEndpoint.fromService(
        service.name,
        advertisement,
      );
      if (endpoint.id == _endpointId) return;
      final peer = SharePeer(endpoint.id, endpoint.identity);
      _peers[endpoint.id] = _LocatedPeer(service.name, address, service.port);
      _emit(PeerFound(peer));
    } on FormatException {
      // An unrelated or hidden service is not a selectable peer.
    }
  }

  void _onBleDiscovered(BleDiscoveryEvent event) {
    final core = _core;
    if (core == null) return;
    final raw =
        event.serviceData['FEF3'] ??
        event.serviceData['0000FEF3-0000-1000-8000-00805F9B34FB'];
    if (raw == null || raw.length < 9) return;
    try {
      final decoded = core.decodeQuickShareBle(raw);
      final token = (decoded['endpoint_token'] as List?)
          ?.map((b) => (b as int).toRadixString(16).padLeft(2, '0'))
          .join();
      if (token != null && token.isNotEmpty) {
        _bleFastInitTokens.add(token);
      }
    } catch (_) {
      // Ignore unrelated BLE frames.
    }
  }

  /// Create a temporary Wi-Fi Direct Group Owner on Android / HarmonyOS and
  /// return the group credentials alongside the encoded `BandwidthUpgrade`
  /// protobuf payload for off-router Quick Share negotiation.
  Future<Map<String, Object?>?> startOffRouterP2pGroup() async {
    final bearer = _bearer;
    if (bearer == null) return null;
    final group = await bearer.createTemporaryP2pGroup();
    if (group == null) return null;
    final ssid = (group['ssid'] as String?) ?? '';
    final passphrase = (group['passphrase'] as String?) ?? '';
    final goIp = (group['goIp'] as String?) ?? '192.168.49.1';
    final freq = (group['frequency'] as num?)?.toInt() ?? 2437;
    final port = _listener?.port ?? 0;
    List<int>? upgradeFrame;
    final core = _core;
    if (core != null && ssid.isNotEmpty) {
      try {
        upgradeFrame = core.encodeQuickShareUpgrade({
          'medium': 'wifi_direct',
          'ssid': ssid,
          'password': passphrase,
          'gateway_ip': goIp,
          'port': port,
          'frequency_mhz': freq,
        });
      } catch (_) {}
    }
    return {
      ...group,
      'port': port,
      'upgradeFrame': ?upgradeFrame,
    };
  }

  @override
  Future<void> stopDiscovery() async {
    await _bleSub?.cancel();
    _bleSub = null;
    final discovery = _discovery;
    final subscription = _discoveryEvents;
    _discovery = null;
    _discoveryEvents = null;
    final ids = _peers.keys.toList();
    _peers.clear();
    for (final id in ids) {
      _emit(PeerLost(id));
    }
    try {
      if (discovery != null && discovery.isReady && !discovery.isStopped) {
        await discovery.stop();
      }
    } finally {
      await subscription?.cancel();
    }
  }

  @override
  Future<void> startReceiving(DeviceIdentity identity) async {
    if (_disposed || _listener != null) return;
    final listener = await ServerSocket.bind(InternetAddress.anyIPv4, 0);
    if (_disposed) {
      await listener.close();
      return;
    }
    _listener = listener;
    listener.listen(
      _receive,
      onError: (Object _) {
        if (identical(_listener, listener)) unawaited(_stopAfterFailure());
      },
    );
    try {
      final endpoint = QuickShareEndpoint(_endpointId, identity);
      final registration = BonsoirBroadcast(
        service: BonsoirService(
          name: endpoint.serviceName,
          type: QuickShareEndpoint.serviceType,
          port: listener.port,
          attributes: {'n': endpoint.advertisement},
        ),
      );
      _registration = registration;
      await registration.initialize();
      final ready = Completer<void>();
      _registrationEvents = registration.eventStream!.listen(
        (event) {
          if (event is BonsoirBroadcastStartedEvent && !ready.isCompleted) {
            ready.complete();
          } else if (event is BonsoirBroadcastStoppedEvent &&
              !ready.isCompleted) {
            ready.completeError(StateError('Service registration stopped'));
          }
        },
        onError: (Object error, StackTrace stack) {
          if (!ready.isCompleted) {
            ready.completeError(error, stack);
          } else {
            unawaited(_stopAfterFailure());
          }
        },
      );
      // Starting a method channel call is not proof that Bonjour registered us.
      await Future.wait([
        ready.future.timeout(const Duration(seconds: 12)),
        registration.start(),
      ], eagerError: true);
    } catch (_) {
      await stopReceiving();
      rethrow;
    }
  }

  Future<void> _stopAfterFailure() async {
    try {
      await stopReceiving();
    } catch (_) {
      // The listener has still been closed in stopReceiving's finally block.
    }
    _emit(const ReceivingStopped());
  }

  @override
  Future<void> stopReceiving() async {
    final listener = _listener;
    final registration = _registration;
    final subscription = _registrationEvents;
    _listener = null;
    _registration = null;
    _registrationEvents = null;
    try {
      if (registration != null &&
          registration.isReady &&
          !registration.isStopped) {
        await registration.stop();
      }
    } finally {
      await subscription?.cancel();
      await listener?.close();
    }
  }

  void _receive(Socket socket) {
    if (_disposed || _listener == null || _sessions.length >= 12) {
      socket.destroy();
      return;
    }
    final id = const Uuid().v4();
    final transfer = _Transfer()..session = QuickShareSession(socket);
    _sessions[id] = transfer;
    unawaited(_runReceiver(id, transfer));
  }

  Future<void> _runReceiver(String id, _Transfer transfer) async {
    var outcome = TransferOutcome.failed;
    var files = const <SharedFile>[];
    try {
      files = await transfer.session!.receive(
        decide: (peer, files, pin) {
          final decision = Completer<bool>();
          transfer.decision = decision;
          _emit(IncomingOffer(id, peer, files, pin));
          return decision.future;
        },
        onProgress: (fraction) => _emit(TransferProgress(id, fraction)),
      );
      outcome = TransferOutcome.complete;
    } catch (error, stackTrace) {
      _logFailure('receive', error, stackTrace);
      outcome = _outcome(error, transfer.cancelled);
    } finally {
      _sessions.remove(id);
      _emit(TransferFinished(id, outcome, files: files));
    }
  }

  @override
  Future<void> send(
    String transferId,
    String deviceId,
    DeviceIdentity sender,
    List<String> paths,
  ) async {
    if (_disposed || _sessions.containsKey(transferId)) return;
    final target = _peers[deviceId];
    if (target == null) {
      _emit(TransferFinished(transferId, TransferOutcome.disconnected));
      return;
    }
    final transfer = _Transfer();
    _sessions[transferId] = transfer;
    var outcome = TransferOutcome.failed;
    try {
      final socket = await Socket.connect(
        target.address,
        target.port,
        timeout: const Duration(seconds: 10),
      );
      if (transfer.cancelled) {
        socket.destroy();
        outcome = TransferOutcome.cancelled;
        return;
      }
      transfer.session = QuickShareSession(socket);
      await transfer.session!.send(
        local: QuickShareEndpoint(_endpointId, sender),
        paths: paths,
        onPin: (pin) => _emit(PinReady(transferId, pin)),
        onProgress: (fraction) => _emit(TransferProgress(transferId, fraction)),
      );
      outcome = TransferOutcome.complete;
    } catch (error, stackTrace) {
      _logFailure('send', error, stackTrace);
      outcome = _outcome(error, transfer.cancelled);
    } finally {
      _sessions.remove(transferId);
      _emit(TransferFinished(transferId, outcome));
    }
  }

  void _logFailure(String action, Object error, StackTrace stackTrace) {
    if (!kDebugMode) return;
    final detail = error is FormatException ? error.message : error.runtimeType;
    debugPrint('Quick Share $action: $detail');
    debugPrintStack(stackTrace: stackTrace, maxFrames: 6);
  }

  TransferOutcome _outcome(Object error, bool cancelled) {
    if (cancelled) return TransferOutcome.cancelled;
    return switch (error) {
      ShareDeclined() => TransferOutcome.declined,
      TimeoutException() => TransferOutcome.timedOut,
      SocketException() ||
      QuickSharePeerClosed() => TransferOutcome.disconnected,
      _ => TransferOutcome.failed,
    };
  }

  @override
  bool respond(String transferId, bool accept) {
    final decision = _sessions[transferId]?.decision;
    if (decision == null || decision.isCompleted) return false;
    decision.complete(accept);
    return true;
  }

  @override
  Future<void> cancel(String transferId) async {
    final transfer = _sessions[transferId];
    if (transfer == null) return;
    transfer.cancelled = true;
    respond(transferId, false);
    await transfer.session?.close();
  }

  @override
  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    await Future.wait([stopDiscovery(), stopReceiving()]);
    await Future.wait([for (final id in _sessions.keys.toList()) cancel(id)]);
    await _events.close();
  }
}

class _LocatedPeer {
  const _LocatedPeer(this.serviceName, this.address, this.port);
  final String serviceName;
  final InternetAddress address;
  final int port;
}

class _Transfer {
  QuickShareSession? session;
  Completer<bool>? decision;
  bool cancelled = false;
}
