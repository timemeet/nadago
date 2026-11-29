import 'dart:convert';
import 'dart:io';

import 'package:shared_preferences/shared_preferences.dart';

import 'transfer/transfer_adapter.dart';

const defaultDeviceName = 'Nadago';
const maxDeviceNameBytes = 19;

bool get isHarmonyOS => Platform.operatingSystem == 'ohos';

DeviceType get localDeviceType =>
    Platform.isAndroid || Platform.isIOS || isHarmonyOS
    ? DeviceType.phone
    : DeviceType.computer;

Future<String> getDeviceName() async =>
    (await SharedPreferences.getInstance()).getString('deviceName') ??
    defaultDeviceName;

Future<void> setDeviceName(String name) async {
  final trimmed = name.trim();
  if (trimmed.isEmpty || utf8.encode(trimmed).length > maxDeviceNameBytes) {
    throw ArgumentError('Invalid device name');
  }
  await (await SharedPreferences.getInstance()).setString(
    'deviceName',
    trimmed,
  );
}
