import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;

import '../../settings/download_location.dart';
import '../transfer_adapter.dart';

/// Files stay in a hidden staging directory until every offered byte arrives.
/// Renaming the directory publishes the batch without exposing partial files.
class ReceivedBatch {
  ReceivedBatch._(this._staging, this._destination, this._files);

  final Directory _staging;
  final String _destination;
  final Map<int, _ReceivingFile> _files;
  bool _committed = false;

  static Future<ReceivedBatch> start(
    Map<int, SharedFile> offers, {
    Future<Directory> Function()? directory,
  }) async {
    final root = await (directory ?? DownloadLocation.instance.resolve)();
    final staging = await root.createTemp('.receiving-');
    final destination = p.join(
      root.path,
      p.basename(staging.path).replaceFirst('.receiving-', 'transfer-'),
    );
    final used = <String>{};
    final files = <int, _ReceivingFile>{};
    for (final entry in offers.entries) {
      final safe = _safeName(entry.value.name);
      var name = safe;
      for (var suffix = 2; !used.add(name.toLowerCase()); suffix++) {
        name =
            '${p.basenameWithoutExtension(safe)} ($suffix)${p.extension(safe)}';
      }
      files[entry.key] = _ReceivingFile(
        source: entry.value,
        name: name,
        path: p.join(staging.path, name),
      );
    }
    return ReceivedBatch._(staging, destination, files);
  }

  bool get complete => _files.values.every((file) => file.complete);

  Future<void> write(
    int id,
    int declaredSize,
    int offset,
    Uint8List data,
    bool last,
  ) async {
    final file = _files[id];
    if (file == null ||
        file.complete ||
        file.source.size != declaredSize ||
        file.written != offset ||
        data.length > declaredSize - offset ||
        last && offset + data.length != declaredSize) {
      throw const FormatException('File does not match its offer');
    }
    final handle = file.handle ??= await File(
      file.path,
    ).open(mode: FileMode.write);
    if (data.isNotEmpty) await handle.writeFrom(data);
    file.written += data.length;
    if (last) {
      await handle.close();
      file.handle = null;
      file.complete = true;
    }
  }

  Future<List<SharedFile>> commit() async {
    if (!complete || _committed) throw StateError('Batch is not complete');
    await _staging.rename(_destination);
    _committed = true;
    return [
      for (final file in _files.values)
        SharedFile(
          name: file.name,
          size: file.source.size,
          mimeType: file.source.mimeType,
          localPath: p.join(_destination, file.name),
        ),
    ];
  }

  Future<void> discard() async {
    if (_committed) return;
    for (final file in _files.values) {
      await file.handle?.close();
      file.handle = null;
    }
    if (await _staging.exists()) await _staging.delete(recursive: true);
  }

  static String _safeName(String name) {
    final cleaned = name
        .replaceAll(RegExp(r'[\x00-\x1f\x7f\\/:*?"<>|]'), '_')
        .trim()
        .replaceAll(RegExp(r'^\.+|[. ]+$'), '');
    if (cleaned.isEmpty) return 'file';
    final shortened = String.fromCharCodes(cleaned.runes.take(55));
    const reserved = {
      'CON',
      'PRN',
      'AUX',
      'NUL',
      'COM1',
      'COM2',
      'COM3',
      'COM4',
      'COM5',
      'COM6',
      'COM7',
      'COM8',
      'COM9',
      'LPT1',
      'LPT2',
      'LPT3',
      'LPT4',
      'LPT5',
      'LPT6',
      'LPT7',
      'LPT8',
      'LPT9',
    };
    return reserved.contains(shortened.split('.').first.toUpperCase())
        ? '_$shortened'
        : shortened;
  }
}

class _ReceivingFile {
  _ReceivingFile({
    required this.source,
    required this.name,
    required this.path,
  });
  final SharedFile source;
  final String name;
  final String path;
  int written = 0;
  bool complete = false;
  RandomAccessFile? handle;
}
