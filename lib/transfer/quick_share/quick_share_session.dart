import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:mime/mime.dart';
import 'package:cryptography/cryptography.dart';
import 'package:path/path.dart' as p;

import '../storage/received_batch.dart';
import '../transfer_adapter.dart';
import 'framed_socket.dart';
import 'proto.dart';
import 'secure_channel.dart';
import 'share_channel.dart';
import 'ukey2.dart';
import 'wire.dart';

typedef OfferDecision =
    Future<bool> Function(SharePeer peer, List<SharedFile> files, String pin);

/// One connection carries one batch. The adapter owns listening and discovery;
/// this class only coordinates the protocol over an already connected socket.
class QuickShareSession {
  QuickShareSession(Socket socket) : _socket = FramedSocket(socket);
  final FramedSocket _socket;
  SecureChannel? _secure;

  Future<void> close() => _secure?.close() ?? _socket.close();

  Future<List<SharedFile>> receive({
    required OfferDecision decide,
    required void Function(double) onProgress,
    Future<Directory> Function()? receiveDirectory,
  }) async {
    ReceivedBatch? batch;
    try {
      final (requestKind, request) = OfflineKind.read(await _socket.read());
      if (requestKind != OfflineKind.connect) {
        throw const FormatException('Expected connection request');
      }
      final peer = SharePeer(
        request.string(1),
        QuickShareEndpoint.decodeIdentity(request.bytes(6)),
      );
      final handshake = await Ukey2.accept(_socket);
      await _writeConnectionResponse();
      final peerResponse = _parseResponse(
        handshake.earlyResponse ?? await _socket.read(),
      );
      final channel = await _establishSharing(handshake.secret, false);
      // Stock Quick Share can send its own ACCEPT alongside the introduction.
      // It describes the sender's state and never grants local consent.
      var sawSenderAcceptance = false;
      Future<SharePacket> nextReceivePacket() async {
        final packet = await channel.next();
        if (!sawSenderAcceptance &&
            packet is ControlPacket &&
            packet.kind == ShareKind.answer &&
            packet.data.number(1) == 1) {
          sawSenderAcceptance = true;
          return channel.next();
        }
        return packet;
      }

      final introduction = _requireControl(
        await nextReceivePacket(),
        ShareKind.offer,
      );
      final offered = introduction.messages(1).map(FileOffer.decode).toList();
      final files = {for (final item in offered) item.id: item.file};
      if (files.isEmpty ||
          files.length > 50 ||
          files.length != offered.length ||
          introduction.has(2) ||
          introduction.has(4) ||
          introduction.has(5) ||
          introduction.has(7)) {
        await channel.sendControl(ShareKind.answer, encodeProto({1: 2}));
        throw const ShareDeclined();
      }

      // Keep reading control traffic while the user is deciding. An early file
      // frame is a protocol error; there is no writable directory at this stage.
      final pendingPacket = nextReceivePacket();
      final first = await Future.any<Object>([
        pendingPacket,
        decide(
          peer,
          files.values.toList(growable: false),
          handshake.pin,
        ).timeout(const Duration(seconds: 65), onTimeout: () => false),
      ]);
      if (first is SharePacket) {
        if (first is FilePacket) {
          throw const FormatException('File arrived before consent');
        }
        throw const ShareDeclined();
      }
      if (first != true) {
        await channel.sendControl(ShareKind.answer, encodeProto({1: 2}));
        throw const ShareDeclined();
      }

      batch = await ReceivedBatch.start(files, directory: receiveDirectory);
      await channel.sendControl(ShareKind.answer, encodeProto({1: 1}));
      final total = files.values.fold<int>(0, (sum, item) => sum + item.size);
      var received = 0;
      var packet = await pendingPacket;
      while (true) {
        if (packet is! FilePacket) _raiseUnexpected(packet);
        final chunk = packet.chunk;
        await batch.write(
          chunk.id,
          chunk.size,
          chunk.offset,
          chunk.data,
          chunk.last,
        );
        received += chunk.data.length;
        onProgress(total == 0 ? 1 : received / total);
        if (batch.complete) break;
        packet = await nextReceivePacket();
      }
      final committed = await batch.commit();

      // Acknowledgement follows the filesystem commit, never just a full buffer.
      // A peer may have already closed after sending its last frame.
      try {
        if (peerResponse.number(7) >= 1) {
          final end = await channel.next().timeout(const Duration(seconds: 4));
          if (end is PeerDisconnect) {
            await channel.sendDisconnect(
              acknowledge: end.requestedAcknowledgement,
            );
          }
        } else {
          await channel.sendDisconnect();
        }
      } on SocketException {
        // The committed files remain available.
      } on QuickSharePeerClosed {
        // The peer closed after the batch was committed.
      } on TimeoutException {
        // The compatible peer did not negotiate a final acknowledgement.
      }
      return committed;
    } finally {
      try {
        await batch?.discard();
      } finally {
        await close();
      }
    }
  }

  Future<void> send({
    required QuickShareEndpoint local,
    required List<String> paths,
    required void Function(String) onPin,
    required void Function(double) onProgress,
  }) async {
    try {
      final sources = await _readSources(paths);
      await _socket.write(
        OfflineKind.connect.frame(
          encodeProto({
            1: local.id, 2: local.identity.name,
            5: Uint8List.fromList([5]), // Only advertise Wi-Fi LAN.
            6: local.encodeIdentity(),
          }),
        ),
      );
      final handshake = await Ukey2.initiate(_socket);
      await _writeConnectionResponse();
      final response = _parseResponse(await _socket.read());
      final channel = await _establishSharing(handshake.secret, true);
      await channel.sendControl(
        ShareKind.offer,
        encodeProto({
          1: <Uint8List>[for (final source in sources) source.offer.encode()],
        }),
      );
      onPin(handshake.pin);
      final answer = await _expect(channel, ShareKind.answer);
      if (answer.number(1) != 1) throw const ShareDeclined();

      // Read responses independently of file streaming so keep-alives and
      // remote cancellations are observed during large transfers as well.
      var sendingLastFrame = false;
      var peerEndedEarly = false;
      final remoteResult = _waitForEnd(channel).then<bool>(
        (endedNormally) {
          if (!sendingLastFrame) peerEndedEarly = true;
          return endedNormally;
        },
        onError: (Object _) {
          if (!sendingLastFrame) peerEndedEarly = true;
          return false;
        },
      );

      final total = sources.fold<int>(
        0,
        (sum, source) => sum + source.offer.file.size,
      );
      var sent = 0;
      for (var i = 0; i < sources.length; i++) {
        final source = sources[i];
        final id = source.offer.id;
        final size = source.offer.file.size;
        var offset = 0;
        final handle = await source.file.open();
        try {
          while (offset < size) {
            if (peerEndedEarly) {
              throw const SocketException('Peer cancelled transfer');
            }
            final data = await handle.read(
              (size - offset).clamp(0, 256 * 1024),
            );
            if (data.isEmpty) {
              throw const FileSystemException(
                'Source file changed during transfer',
              );
            }
            await channel.sendChunk(
              PayloadChunk(
                id: id,
                kind: PayloadKind.file,
                size: size,
                offset: offset,
                last: false,
                data: data,
              ),
            );
            offset += data.length;
            sent += data.length;
            onProgress(total == 0 ? 1 : sent / total);
          }
          sendingLastFrame = i == sources.length - 1;
          await channel.sendChunk(
            PayloadChunk(
              id: id,
              kind: PayloadKind.file,
              size: size,
              offset: size,
              last: true,
              data: Uint8List(0),
            ),
          );
        } finally {
          await handle.close();
        }
      }
      if (peerEndedEarly) {
        throw const SocketException('Peer ended the transfer early');
      }
      try {
        await channel.sendDisconnect(request: response.number(7) >= 1);
      } on SocketException {
        // Some legacy peers close as soon as they have written the last file.
      }
      if (!await remoteResult.timeout(
        const Duration(seconds: 12),
        onTimeout: () => false,
      )) {
        throw const SocketException('Peer did not confirm transfer completion');
      }
    } finally {
      await close();
    }
  }

  Future<bool> _waitForEnd(ShareChannel channel) async {
    try {
      return await channel.next() is PeerDisconnect;
    } on QuickSharePeerClosed {
      // The caller rejects any terminal event seen before the final frame.
      return true;
    }
  }

  Future<void> _writeConnectionResponse() => _socket.write(
    OfflineKind.connected.frame(
      encodeProto({
        1: 0,
        3: 1,
        4: encodeProto({
          1: Platform.isAndroid
              ? 1
              : Platform.isWindows
              ? 3
              : Platform.isMacOS || Platform.isIOS
              ? 4
              : Platform.isLinux
              ? 100
              : 0,
        }),
        7: 1,
      }),
    ),
  );

  Proto _parseResponse(Uint8List bytes) {
    final (kind, response) = OfflineKind.read(bytes);
    if (kind != OfflineKind.connected ||
        (response.has(3)
            ? response.number(3) != 1
            : response.number(1, -1) != 0)) {
      throw const FormatException(
        'Peer did not accept the transport connection',
      );
    }
    return response;
  }

  Future<ShareChannel> _establishSharing(SecretKey secret, bool sender) async {
    final secure = await SecureChannel.establish(_socket, secret, sender);
    _secure = secure;
    secure.startKeepAlive();
    final channel = ShareChannel(secure);
    // No account identity is installed. The peer falls back to the visible
    // device confirmation flow rather than treating it as a trusted contact.
    await channel.sendControl(
      ShareKind.pairing,
      encodeProto({1: randomBytes(72), 2: randomBytes(6)}),
    );
    await _expect(channel, ShareKind.pairing);
    await channel.sendControl(ShareKind.pairingResult, encodeProto({1: 3}));
    await _expect(channel, ShareKind.pairingResult);
    return channel;
  }

  Future<Proto> _expect(ShareChannel channel, ShareKind type) async =>
      _requireControl(await channel.next(), type);

  Proto _requireControl(SharePacket packet, ShareKind type) {
    if (packet is ControlPacket && packet.kind == type) return packet.data;
    if (packet is ControlPacket && packet.kind != ShareKind.cancel) {
      throw FormatException(
        'Expected ${type.name}, received ${packet.kind.name}',
      );
    }
    _raiseUnexpected(packet);
  }

  Never _raiseUnexpected(SharePacket packet) {
    if (packet is PeerDisconnect ||
        (packet is ControlPacket && packet.kind == ShareKind.cancel)) {
      throw const SocketException('Peer ended the transfer');
    }
    throw const FormatException('Unexpected Quick Share frame');
  }

  Future<List<({File file, FileOffer offer})>> _readSources(
    List<String> paths,
  ) async {
    if (paths.isEmpty || paths.length > 50) {
      throw ArgumentError('Select between 1 and 50 files');
    }
    final ids = <int>{};
    final results = <({File file, FileOffer offer})>[];
    for (final path in paths) {
      final file = File(path);
      final stat = await file.stat();
      if (stat.type != FileSystemEntityType.file) {
        throw FileSystemException('Source file is unavailable', path);
      }
      var id = newPayloadId();
      while (!ids.add(id)) {
        id = newPayloadId();
      }
      results.add((
        file: file,
        offer: FileOffer(
          id,
          SharedFile(
            name: p.basename(path),
            size: stat.size,
            mimeType: lookupMimeType(path) ?? 'application/octet-stream',
          ),
        ),
      ));
    }
    return results;
  }
}

class ShareDeclined implements Exception {
  const ShareDeclined();
}
