import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import '../transfer_adapter.dart';
import 'proto.dart';

final _random = Random.secure();
Uint8List randomBytes(int count) =>
    Uint8List.fromList(List.generate(count, (_) => _random.nextInt(256)));
int newPayloadId() => _random.nextInt(0x7ffffffe) + 1;

class QuickShareEndpoint {
  QuickShareEndpoint(this.id, this.identity);

  factory QuickShareEndpoint.local(DeviceIdentity identity) {
    const alphabet =
        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    final id = List.generate(
      4,
      (_) => alphabet[_random.nextInt(alphabet.length)],
    ).join();
    return QuickShareEndpoint(id, identity);
  }

  static const serviceType = '_FC9F5ED42C8A._tcp';
  final String id;
  final DeviceIdentity identity;

  String get serviceName =>
      _asDnsText([0x23, ...ascii.encode(id), 0xfc, 0x9f, 0x5e, 0, 0]);
  String get advertisement => _asDnsText(encodeIdentity());

  Uint8List encodeIdentity() {
    final label = utf8.encode(identity.name);
    if (label.isEmpty || label.length > 255) {
      throw const FormatException('Invalid device name');
    }
    return Uint8List.fromList([
      identity.type.index << 1,
      ...randomBytes(16),
      label.length,
      ...label,
    ]);
  }

  static DeviceIdentity decodeIdentity(Uint8List bytes) {
    if (bytes.length < 18 || bytes[0] & 0x10 != 0) {
      throw const FormatException('Peer is not visible');
    }
    final end = 18 + bytes[17];
    if (end > bytes.length || end == 18) {
      throw const FormatException('Invalid Quick Share name');
    }
    final type = (bytes[0] >> 1) & 7;
    return DeviceIdentity(
      utf8.decode(bytes.sublist(18, end)),
      type < DeviceType.values.length
          ? DeviceType.values[type]
          : DeviceType.unknown,
    );
  }

  static QuickShareEndpoint fromService(String name, String data) {
    final instance = base64Url.decode(base64Url.normalize(name));
    if (instance.length != 10 ||
        instance[0] != 0x23 ||
        instance[5] != 0xfc ||
        instance[6] != 0x9f ||
        instance[7] != 0x5e) {
      throw const FormatException('Unknown discovery service');
    }
    return QuickShareEndpoint(
      ascii.decode(instance.sublist(1, 5)),
      decodeIdentity(base64Url.decode(base64Url.normalize(data))),
    );
  }

  static String _asDnsText(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');
}

enum OfflineKind {
  connect(1, 2),
  connected(2, 3),
  payload(3, 4),
  keepAlive(5, 6),
  disconnect(6, 7);

  const OfflineKind(this.code, this.field);
  final int code;
  final int field;

  Uint8List frame([Uint8List? body]) =>
      _versioned({1: code, field: body ?? Uint8List(0)});

  static (OfflineKind?, Proto) read(Uint8List bytes) {
    final body = _readVersion(bytes);
    final kind = values
        .where((value) => value.code == body.number(1))
        .firstOrNull;
    return (kind, kind == null ? body : body.message(kind.field));
  }
}

enum ShareKind {
  offer(1, 2),
  answer(2, 3),
  pairing(3, 4),
  pairingResult(4, 5),
  cancel(6, null);

  const ShareKind(this.code, this.field);
  final int code;
  final int? field;

  Uint8List frame([Uint8List? body]) =>
      _versioned({1: code, ?field: body ?? Uint8List(0)});

  static (ShareKind?, Proto) read(Uint8List bytes) {
    final body = _readVersion(bytes);
    final kind = values
        .where((value) => value.code == body.number(1))
        .firstOrNull;
    final tag = kind?.field;
    return (kind, tag == null ? body : body.message(tag));
  }
}

Uint8List _versioned(Map<int, Object> fields) =>
    encodeProto({1: 1, 2: encodeProto(fields)});

Proto _readVersion(Uint8List bytes) {
  final frame = Proto.read(bytes);
  if (frame.number(1) != 1) {
    throw const FormatException('Unsupported protocol version');
  }
  return frame.message(2);
}

enum PayloadKind { control, file }

class PayloadChunk {
  const PayloadChunk({
    required this.id,
    required this.kind,
    required this.size,
    required this.offset,
    required this.last,
    required this.data,
  });

  final int id;
  final PayloadKind kind;
  final int size;
  final int offset;
  final bool last;
  final Uint8List data;

  factory PayloadChunk.read(Proto frame) {
    if (frame.number(1) != 1) {
      throw const FormatException('Unsupported payload packet');
    }
    final header = frame.message(2);
    final chunk = frame.message(3);
    final type = header.number(2);
    final id = header.number(1);
    final size = header.number(3);
    final offset = chunk.number(2);
    final data = chunk.optionalBytes(3) ?? Uint8List(0);
    if (id == 0 ||
        size < 0 ||
        offset < 0 ||
        offset > size ||
        data.length > size - offset ||
        (type != 1 && type != 2)) {
      throw const FormatException('Invalid payload chunk');
    }
    return PayloadChunk(
      id: id,
      kind: PayloadKind.values[type - 1],
      size: size,
      offset: offset,
      last: chunk.number(1) & 1 != 0,
      data: data,
    );
  }

  Uint8List encode() => OfflineKind.payload.frame(
    encodeProto({
      1: 1,
      2: encodeProto({1: id, 2: kind.index + 1, 3: size}),
      3: encodeProto({
        1: last ? 1 : 0,
        2: offset,
        if (data.isNotEmpty) 3: data,
      }),
    }),
  );
}

class FileOffer {
  const FileOffer(this.id, this.file);
  final int id;
  final SharedFile file;

  factory FileOffer.decode(Proto message) {
    final id = message.number(3);
    final size = message.number(4, -1);
    final name = message.string(1);
    if (id == 0 || size < 0 || name.isEmpty) {
      throw const FormatException('Invalid file offer');
    }
    return FileOffer(
      id,
      SharedFile(
        name: name,
        size: size,
        mimeType: message.string(5, 'application/octet-stream'),
      ),
    );
  }

  Uint8List encode() => encodeProto({
    1: file.name,
    2: switch (file.mimeType.split('/').firstOrNull) {
      'image' => 1,
      'video' => 2,
      'audio' => 4,
      'application' || 'text' => 5,
      _ => 0,
    },
    3: id,
    4: file.size,
    5: file.mimeType,
    6: id,
  });
}
