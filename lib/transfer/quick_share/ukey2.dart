import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:pointycastle/export.dart' as pc;

import 'framed_socket.dart';
import 'proto.dart';
import 'secure_channel.dart';
import 'wire.dart';

/// UKEY2 supplies ephemeral keys and a visual confirmation code. The code
/// checks the session with the user; it does not represent a contact identity.
class Ukey2 {
  static const _clientInit = 2;
  static const _serverInit = 3;
  static const _clientFinish = 4;
  static const _p256Sha512 = 100;
  static const _nextProtocol = 'AES_256_CBC-HMAC_SHA256';
  static final _domain = pc.ECCurve_secp256r1();
  static final _prime = BigInt.parse(
    'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
    radix: 16,
  );

  static Future<({SecretKey secret, String pin})> initiate(
    FramedSocket socket,
  ) async {
    final keys = _newKeys();
    final finish = _message(_clientFinish, {1: _encodePublic(keys.$2)});
    final commitment = (await Sha512().hash(finish)).bytes;
    final first = _message(_clientInit, {
      1: 1,
      2: randomBytes(32),
      3: encodeProto({1: _p256Sha512, 2: commitment}),
      4: _nextProtocol,
    });
    await socket.write(first);
    final reply = await socket.read();
    final message = _expect(reply, _serverInit);
    if (message.number(1) != 1 ||
        message.bytes(2).length != 32 ||
        message.number(3) != _p256Sha512) {
      throw const FormatException('Unsupported UKEY2 responder');
    }
    final result = await _derive(keys.$1, message.bytes(4), first, reply);
    await socket.write(finish);
    return result;
  }

  static Future<({SecretKey secret, String pin, Uint8List? earlyResponse})>
  accept(FramedSocket socket) async {
    final request = await socket.read();
    final first = _expect(request, _clientInit);
    if (first.number(1) != 1 ||
        first.bytes(2).length != 32 ||
        first.string(4) != _nextProtocol) {
      throw const FormatException('Unsupported UKEY2 initiator');
    }
    final commitment = first
        .messages(3)
        .where((entry) => entry.number(1) == _p256Sha512)
        .firstOrNull
        ?.bytes(2);
    if (commitment == null || commitment.length != 64) {
      throw const FormatException('Missing UKEY2 commitment');
    }
    final keys = _newKeys();
    final reply = _message(_serverInit, {
      1: 1,
      2: randomBytes(32),
      3: _p256Sha512,
      4: _encodePublic(keys.$2),
    });
    await socket.write(reply);
    var finish = await socket.read();
    Uint8List? earlyResponse;
    if (Proto.read(finish).number(1) == 1 &&
        OfflineKind.read(finish).$1 == OfflineKind.connected) {
      // Some initiators send the plaintext connection response before Finish.
      earlyResponse = finish;
      finish = await socket.read();
    }
    final last = _expect(finish, _clientFinish);
    if (!equalBytes((await Sha512().hash(finish)).bytes, commitment)) {
      throw const FormatException('UKEY2 commitment mismatch');
    }
    final result = await _derive(keys.$1, last.bytes(1), request, reply);
    return (
      secret: result.secret,
      pin: result.pin,
      earlyResponse: earlyResponse,
    );
  }

  static String confirmationPin(Iterable<int> authenticationBytes) {
    var value = 0;
    var weight = 1;
    for (final byte in authenticationBytes) {
      final signed = byte >= 128 ? byte - 256 : byte;
      // Android and Swift use signed remainder, whereas Dart's % is Euclidean.
      value = (value + signed * weight).remainder(9973);
      weight = (weight * 31).remainder(9973);
    }
    return value.abs().toString().padLeft(4, '0');
  }

  static Future<({SecretKey secret, String pin})> _derive(
    pc.ECPrivateKey key,
    Uint8List remoteKey,
    Uint8List request,
    Uint8List reply,
  ) async {
    final agreement = pc.ECDHBasicAgreement()..init(key);
    final coordinate = agreement.calculateAgreement(_decodePublic(remoteKey));
    final raw = _fixedWidth(coordinate);
    final keyMaterial = SecretKey((await Sha256().hash(raw)).bytes);
    // Authenticate the exact serialized handshake, not a reconstructed message.
    final transcript = <int>[...request, ...reply];
    final authentication = await deriveKey(
      keyMaterial,
      utf8.encode('UKEY2 v1 auth'),
      transcript,
    );
    return (
      secret: await deriveKey(
        keyMaterial,
        utf8.encode('UKEY2 v1 next'),
        transcript,
      ),
      pin: confirmationPin(await authentication.extractBytes()),
    );
  }

  static (pc.ECPrivateKey, pc.ECPublicKey) _newKeys() {
    final entropy = pc.FortunaRandom()..seed(pc.KeyParameter(randomBytes(32)));
    final generator = pc.ECKeyGenerator()
      ..init(
        pc.ParametersWithRandom(pc.ECKeyGeneratorParameters(_domain), entropy),
      );
    final pair = generator.generateKeyPair();
    return (pair.privateKey, pair.publicKey);
  }

  static Uint8List _encodePublic(pc.ECPublicKey key) {
    List<int> coordinate(BigInt value) {
      final bytes = _fixedWidth(value);
      final first = bytes.indexWhere((octet) => octet != 0);
      final significant = first < 0 ? [0] : bytes.sublist(first);
      return [if (significant.first >= 128) 0, ...significant];
    }

    final point = key.Q!;
    return encodeProto({
      1: 1,
      2: encodeProto({
        1: coordinate(point.x!.toBigInteger()!),
        2: coordinate(point.y!.toBigInteger()!),
      }),
    });
  }

  static pc.ECPublicKey _decodePublic(Uint8List encoded) {
    final key = Proto.read(encoded);
    if (key.number(1) != 1) {
      throw const FormatException('Unsupported UKEY2 public key');
    }
    final coordinates = key.message(2);
    BigInt coordinate(int tag) {
      final bytes = coordinates.bytes(tag);
      if (bytes.isEmpty ||
          bytes.length > 33 ||
          (bytes.length == 33 && bytes.first != 0)) {
        throw const FormatException('Invalid public key coordinate');
      }
      return bytes.fold(
        BigInt.zero,
        (value, byte) => (value << 8) | BigInt.from(byte),
      );
    }

    final x = coordinate(1);
    final y = coordinate(2);
    final a = _domain.curve.a!.toBigInteger()!;
    final b = _domain.curve.b!.toBigInteger()!;
    if (x >= _prime ||
        y >= _prime ||
        (y * y - (x * x * x + a * x + b)) % _prime != BigInt.zero) {
      throw const FormatException('Peer public key is not on P-256');
    }
    return pc.ECPublicKey(_domain.curve.createPoint(x, y), _domain);
  }

  static Uint8List _fixedWidth(BigInt number) {
    final result = Uint8List(32);
    var remaining = number;
    for (var i = result.length - 1; i >= 0; i--) {
      result[i] = (remaining & BigInt.from(255)).toInt();
      remaining >>= 8;
    }
    return result;
  }

  static Uint8List _message(int type, Map<int, Object> fields) =>
      encodeProto({1: type, 2: encodeProto(fields)});

  static Proto _expect(Uint8List bytes, int type) {
    final message = Proto.read(bytes);
    if (message.number(1) != type) {
      throw const FormatException('Unexpected UKEY2 message');
    }
    return message.message(2);
  }
}
