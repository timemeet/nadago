import 'dart:io';

import 'package:path/path.dart' as p;

const sendFilesArgument = '--send-files';
const maxLaunchFiles = 50;

Future<List<String>> readLaunchFiles(List<String> arguments) async {
  if (arguments.isEmpty || arguments.first != sendFilesArgument) return [];
  final files = <String>[];
  final seen = <String>{};
  for (final path in arguments.skip(1)) {
    if (files.length == maxLaunchFiles) break;
    if (!p.isAbsolute(path) || !seen.add(p.canonicalize(path))) continue;
    try {
      if (await FileSystemEntity.type(path) == FileSystemEntityType.file) {
        files.add(path);
      }
    } on FileSystemException {
      // A deleted, unavailable or inaccessible file should not block the batch.
    }
  }
  return files;
}
