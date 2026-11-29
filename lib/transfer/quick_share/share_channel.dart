import 'dart:typed_data';

import 'proto.dart';
import 'secure_channel.dart';
import 'wire.dart';

/// Handles the conversion between encrypted Nearby packets and a file transfer
/// conversation. Sharing-control messages travel as small BYTES payloads.
class ShareChannel {
  ShareChannel(this._secure);

  static const _maxControlBytes = 512 * 1024;
  final SecureChannel _secure;
  final _controlMessages = <int, BytesBuilder>{};

  Future<void> sendControl(ShareKind type, [Uint8List? body]) async {
    final bytes = type.frame(body);
    final id = newPayloadId();
    await sendChunk(
      PayloadChunk(
        id: id,
        kind: PayloadKind.control,
        size: bytes.length,
        offset: 0,
        last: false,
        data: bytes,
      ),
    );
    // A separate zero-length terminator matches stock Android framing.
    await sendChunk(
      PayloadChunk(
        id: id,
        kind: PayloadKind.control,
        size: bytes.length,
        offset: bytes.length,
        last: true,
        data: Uint8List(0),
      ),
    );
  }

  Future<void> sendChunk(PayloadChunk chunk) => _secure.write(chunk.encode());

  Future<void> sendDisconnect({
    bool request = false,
    bool acknowledge = false,
  }) => _secure.write(
    OfflineKind.disconnect.frame(
      encodeProto({if (request) 1: 1, if (acknowledge) 2: 1}),
    ),
  );

  Future<SharePacket> next() async {
    while (true) {
      final (kind, body) = await _secure.read();
      if (kind == OfflineKind.disconnect) {
        return PeerDisconnect(body.number(1) != 0);
      }
      if (kind != OfflineKind.payload) continue;
      final chunk = PayloadChunk.read(body);
      if (chunk.kind == PayloadKind.file) return FilePacket(chunk);
      if (chunk.size > _maxControlBytes ||
          (_controlMessages.length >= 4 &&
              !_controlMessages.containsKey(chunk.id))) {
        throw const FormatException('Too much pending control data');
      }
      final buffer = _controlMessages.putIfAbsent(
        chunk.id,
        () => BytesBuilder(copy: false),
      );
      if (chunk.offset != buffer.length ||
          chunk.data.length > chunk.size - buffer.length) {
        throw const FormatException('Invalid control payload offset');
      }
      buffer.add(chunk.data);
      if (chunk.last) {
        _controlMessages.remove(chunk.id);
        if (buffer.length != chunk.size) {
          throw const FormatException('Incomplete control payload');
        }
        final (kind, body) = ShareKind.read(buffer.takeBytes());
        if (kind != null) return ControlPacket(kind, body);
      }
    }
  }
}

sealed class SharePacket {}

class ControlPacket extends SharePacket {
  ControlPacket(this.kind, this.data);
  final ShareKind kind;
  final Proto data;
}

class FilePacket extends SharePacket {
  FilePacket(this.chunk);
  final PayloadChunk chunk;
}

class PeerDisconnect extends SharePacket {
  PeerDisconnect(this.requestedAcknowledgement);
  final bool requestedAcknowledgement;
}
