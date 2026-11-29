import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:nadago/launch_files.dart';
import 'package:path/path.dart' as p;

void main() {
  test(
    'launch imports files in order and skips duplicates and invalid paths',
    () async {
      final directory = await Directory.systemTemp.createTemp('nadago-launch-');
      addTearDown(() => directory.delete(recursive: true));
      final first = await File(p.join(directory.path, '测试 文档.txt')).create();
      final last = await File(p.join(directory.path, '-notes.txt')).create();
      final missing = p.join(directory.path, 'missing.txt');

      expect(await readLaunchFiles([first.path]), isEmpty);
      expect(
        await readLaunchFiles([
          sendFilesArgument,
          first.path,
          p.join(directory.path, '.', p.basename(first.path)),
          directory.path,
          missing,
          'relative.txt',
          last.path,
        ]),
        [first.path, last.path],
      );
    },
  );
}
