import 'dart:io';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

class DownloadLocation {
  DownloadLocation._();
  static final instance = DownloadLocation._();

  Future<Directory> resolve() async {
    final documents = await getApplicationDocumentsDirectory();
    return Directory(
      p.join(documents.path, 'Nadago received'),
    ).create(recursive: true);
  }
}
