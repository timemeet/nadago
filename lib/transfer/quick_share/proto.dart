import 'dart:convert';
import 'dart:typed_data';

/// The Quick Share subset uses varints and length-delimited fields. The reader
/// skips unknown fixed-width fields so newer peers can add optional metadata.
class Proto {
  Proto._(this._fields);

  final Map<int, List<Object>> _fields;

  factory Proto.read(Uint8List bytes) {
    var cursor = 0;
    int readVarint() {
      var value = 0;
      for (var shift = 0; shift < 64; shift += 7) {
        if (cursor == bytes.length) {
          throw const FormatException('Truncated varint');
        }
        final octet = bytes[cursor++];
        if (shift == 63 && octet > 1) {
          throw const FormatException('Varint exceeds 64 bits');
        }
        value |= (octet & 127) << shift;
        if (octet < 128) return value;
      }
      throw const FormatException('Unterminated varint');
    }

    final fields = <int, List<Object>>{};
    while (cursor < bytes.length) {
      final key = readVarint();
      final tag = key >>> 3;
      if (tag == 0 || tag > 0x1fffffff) {
        throw const FormatException('Invalid field tag');
      }
      final kind = key & 7;
      if (kind == 0) {
        (fields[tag] ??= []).add(readVarint());
        continue;
      }
      final length = switch (kind) {
        1 => 8,
        2 => readVarint(),
        5 => 4,
        _ => throw const FormatException('Unsupported protobuf field'),
      };
      if (length < 0 || length > bytes.length - cursor) {
        throw const FormatException('Truncated protobuf field');
      }
      if (kind == 2) {
        (fields[tag] ??= []).add(
          Uint8List.sublistView(bytes, cursor, cursor + length),
        );
      }
      cursor += length;
    }
    return Proto._(fields);
  }

  bool has(int tag) => _fields.containsKey(tag);
  int number(int tag, [int fallback = 0]) {
    final value = _fields[tag]?.last ?? fallback;
    if (value is! int) throw const FormatException('Expected a numeric field');
    return value;
  }

  Uint8List bytes(int tag) {
    final value = _fields[tag]?.last;
    if (value is! Uint8List) throw const FormatException('Missing bytes field');
    return value;
  }

  Uint8List? optionalBytes(int tag) => has(tag) ? bytes(tag) : null;
  String string(int tag, [String fallback = '']) =>
      has(tag) ? utf8.decode(bytes(tag)) : fallback;
  Proto message(int tag) => Proto.read(bytes(tag));
  Iterable<Proto> messages(int tag) =>
      (_fields[tag] ?? []).map((value) => Proto.read(value as Uint8List));
}

Uint8List encodeProto(Map<int, Object> fields) {
  final output = BytesBuilder(copy: false);
  void varint(int remaining) {
    while (remaining >>> 7 != 0) {
      output.addByte((remaining & 127) | 128);
      remaining = remaining >>> 7;
    }
    output.addByte(remaining);
  }

  void append(int tag, Object field) {
    if (field is int) {
      varint(tag << 3);
      varint(field);
      return;
    }
    final bytes = field is String ? utf8.encode(field) : field as List<int>;
    varint((tag << 3) | 2);
    varint(bytes.length);
    output.add(bytes);
  }

  for (final entry in fields.entries) {
    final field = entry.value;
    if (field is Iterable<Object> && field is! List<int>) {
      for (final item in field) {
        append(entry.key, item);
      }
    } else {
      append(entry.key, field);
    }
  }
  return output.takeBytes();
}
