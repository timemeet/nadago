import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'framed_socket.dart';
import 'proto.dart';
import 'wire.dart';

Future<SecretKey> deriveKey(SecretKey input, List<int> salt, List<int> info) =>
    Hkdf(
      hmac: Hmac.sha256(),
      outputLength: 32,
    ).deriveKey(secretKey: input, nonce: salt, info: info);

bool equalBytes(List<int> left, List<int> right) {
  if (left.length != right.length) return false;
  var differences = 0;
  for (var i = 0; i < left.length; i++) {
    differences |= left[i] ^ right[i];
  }
  return differences == 0;
}

typedef _Keys = ({SecretKey encryption, SecretKey authentication});

/// Quick Share requires this legacy SecureMessage envelope. Authenticate the
/// serialized envelope before decrypting, and reject out-of-order messages.
class SecureChannel {
  SecureChannel._(this._socket, this._readKeys, this._writeKeys);

  static final _cipher = AesCbc.with256bits(macAlgorithm: MacAlgorithm.empty);
  static final _hmac = Hmac.sha256();
  final FramedSocket _socket;
  final _Keys _readKeys;
  final _Keys _writeKeys;
  int _received = 0;
  int _sent = 0;
  Future<void> _writes = Future.value();
  Timer? _keepAlive;

  static Future<SecureChannel> establish(
    FramedSocket socket,
    SecretKey shared,
    bool sender,
  ) async {
    final deviceSalt = (await Sha256().hash(utf8.encode('D2D'))).bytes;
    final envelopeSalt = (await Sha256().hash(
      utf8.encode('SecureMessage'),
    )).bytes;
    Future<_Keys> makeKeys(String role) async {
      final key = await deriveKey(shared, deviceSalt, utf8.encode(role));
      return (
        encryption: await deriveKey(key, envelopeSalt, utf8.encode('ENC:2')),
        authentication: await deriveKey(
          key,
          envelopeSalt,
          utf8.encode('SIG:1'),
        ),
      );
    }

    final keys = await Future.wait([makeKeys('client'), makeKeys('server')]);
    return SecureChannel._(socket, keys[sender ? 1 : 0], keys[sender ? 0 : 1]);
  }

  Future<void> write(Uint8List frame) {
    // The keep-alive timer and the file sender share one monotonically
    // increasing sequence. They must never write to the socket concurrently.
    final update = _writes.then((_) => _encodeAndWrite(frame));
    _writes = update;
    return update;
  }

  Future<void> _encodeAndWrite(Uint8List frame) async {
    final iv = randomBytes(16);
    final encrypted = await _cipher.encrypt(
      encodeProto({1: frame, 2: ++_sent}),
      secretKey: _writeKeys.encryption,
      nonce: iv,
    );
    final header = encodeProto({
      1: 1,
      2: 2,
      5: iv,
      6: encodeProto({1: 13, 2: 1}),
    });
    final envelope = encodeProto({1: header, 2: encrypted.cipherText});
    final signature = await _hmac.calculateMac(
      envelope,
      secretKey: _writeKeys.authentication,
    );
    await _socket.write(encodeProto({1: envelope, 2: signature.bytes}));
  }

  Future<(OfflineKind?, Proto)> read() async {
    while (true) {
      final frame = Proto.read(await _socket.read());
      final envelope = frame.bytes(1);
      final presentedSignature = frame.bytes(2);
      final expected = await _hmac.calculateMac(
        envelope,
        secretKey: _readKeys.authentication,
      );
      if (!equalBytes(expected.bytes, presentedSignature)) {
        throw const FormatException('SecureMessage signature mismatch');
      }
      final signed = Proto.read(envelope);
      final header = signed.message(1);
      if (header.number(1) != 1 ||
          header.number(2) != 2 ||
          header.bytes(5).length != 16) {
        throw const FormatException('Unsupported SecureMessage encryption');
      }
      final clear = await _cipher.decrypt(
        SecretBox(signed.bytes(2), nonce: header.bytes(5), mac: Mac.empty),
        secretKey: _readKeys.encryption,
      );
      final message = Proto.read(Uint8List.fromList(clear));
      if (message.number(2) != ++_received) {
        throw const FormatException('Unexpected SecureMessage sequence');
      }
      final (kind, body) = OfflineKind.read(message.bytes(1));
      if (kind != OfflineKind.keepAlive) return (kind, body);
      if (body.number(1) == 0) {
        await write(
          kind!.frame(encodeProto({1: 1, if (body.has(2)) 2: body.number(2)})),
        );
      }
    }
  }

  void startKeepAlive() {
    _keepAlive = Timer.periodic(const Duration(seconds: 10), (_) {
      unawaited(
        write(
          OfflineKind.keepAlive.frame(encodeProto({1: 0})),
        ).catchError((Object _) => _socket.close()),
      );
    });
  }

  Future<void> close() async {
    _keepAlive?.cancel();
    await _socket.close();
  }
}
