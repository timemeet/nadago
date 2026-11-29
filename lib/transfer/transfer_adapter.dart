/// Transport-independent contract used by the send and receive queues.
abstract interface class TransferAdapter {
  Stream<TransferEvent> get events;

  Future<void> startDiscovery();
  Future<void> stopDiscovery();
  Future<void> startReceiving(DeviceIdentity identity);
  Future<void> stopReceiving();

  Future<void> send(
    String transferId,
    String deviceId,
    DeviceIdentity sender,
    List<String> paths,
  );
  bool respond(String transferId, bool accept);
  Future<void> cancel(String transferId);
  Future<void> dispose();
}

enum DeviceType { unknown, phone, tablet, computer }

class DeviceIdentity {
  const DeviceIdentity(this.name, this.type);
  final String name;
  final DeviceType type;
}

class SharePeer {
  const SharePeer(
    this.id,
    this.identity, {
    this.protocolLabel,
    this.bearerLabel,
  });
  final String id;
  final DeviceIdentity identity;
  final String? protocolLabel;
  final String? bearerLabel;
  String get name => identity.name;
  DeviceType get type => identity.type;

  SharePeer withId(
    String nextId, {
    String? protocolLabel,
    String? bearerLabel,
  }) => SharePeer(
    nextId,
    identity,
    protocolLabel: protocolLabel ?? this.protocolLabel,
    bearerLabel: bearerLabel ?? this.bearerLabel,
  );
}

class SharedFile {
  const SharedFile({
    required this.name,
    required this.size,
    required this.mimeType,
    this.localPath,
  });

  final String name;
  final int size;
  final String mimeType;
  final String? localPath;
}

sealed class TransferEvent {
  const TransferEvent();
}

class PeerFound extends TransferEvent {
  const PeerFound(this.peer);
  final SharePeer peer;
}

class PeerLost extends TransferEvent {
  const PeerLost(this.deviceId);
  final String deviceId;
}

class IncomingOffer extends TransferEvent {
  const IncomingOffer(this.id, this.peer, this.files, this.pin);
  final String id;
  final SharePeer peer;
  final List<SharedFile> files;
  final String pin;
}

class PinReady extends TransferEvent {
  const PinReady(this.id, this.pin);
  final String id;
  final String pin;
}

class TransferProgress extends TransferEvent {
  const TransferProgress(this.id, this.fraction);
  final String id;
  final double fraction;
}

class ReceivingStopped extends TransferEvent {
  const ReceivingStopped();
}

enum TransferOutcome {
  complete,
  declined,
  cancelled,
  timedOut,
  disconnected,
  failed,
}

class TransferFinished extends TransferEvent {
  const TransferFinished(this.id, this.outcome, {this.files = const []});
  final String id;
  final TransferOutcome outcome;
  final List<SharedFile> files;
}
