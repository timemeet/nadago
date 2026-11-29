import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

typedef _AllocNative = Pointer<Uint8> Function(Size len);
typedef _AllocDart = Pointer<Uint8> Function(int len);

typedef _DeallocNative = Void Function(Pointer<Uint8> ptr, Size len);
typedef _DeallocDart = void Function(Pointer<Uint8> ptr, int len);

typedef _FreeStringNative = Void Function(Pointer<Utf8Char> ptr);
typedef _FreeStringDart = void Function(Pointer<Utf8Char> ptr);

typedef _NoArgJsonNative = Pointer<Utf8Char> Function();
typedef _NoArgJsonDart = Pointer<Utf8Char> Function();

typedef _JsonCallNative = Pointer<Utf8Char> Function(Pointer<Utf8Char> input);
typedef _JsonCallDart = Pointer<Utf8Char> Function(Pointer<Utf8Char> input);

typedef _U64JsonNative = Pointer<Utf8Char> Function(Uint64 handle);
typedef _U64JsonDart = Pointer<Utf8Char> Function(int handle);

/// Opaque 1-byte C char marker so we need zero external FFI helper packages
/// (stays 100% compatible with upstream Flutter and Flutter for OpenHarmony).
final class Utf8Char extends Opaque {}

/// Exception thrown when a Rust core FFI call returns `ok: false`.
class RustCoreException implements Exception {
  const RustCoreException(this.message);
  final String message;
  @override
  String toString() => 'RustCoreException($message)';
}

/// Direct `dart:ffi` bridge to the memory-safe `nadago_core` Rust protocol kernel.
class NadagoRustCore {
  NadagoRustCore._(DynamicLibrary lib)
    : _alloc = lib.lookupFunction<_AllocNative, _AllocDart>('nadago_alloc'),
      _dealloc = lib.lookupFunction<_DeallocNative, _DeallocDart>(
        'nadago_dealloc',
      ),
      _freeString = lib.lookupFunction<_FreeStringNative, _FreeStringDart>(
        'nadago_string_free',
      ),
      _version = lib.lookupFunction<_NoArgJsonNative, _NoArgJsonDart>(
        'nadago_core_version',
      ),
      _selectBestRoute = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_select_best_route',
      ),
      _huaweiEncodeCoap = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_huawei_encode_coap',
      ),
      _huaweiDecodeCoap = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_huawei_decode_coap',
      ),
      _bleBootstrapEncode = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_ble_bootstrap_encode',
      ),
      _bleBootstrapDecode = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_ble_bootstrap_decode',
      ),
      _mtaBleEncode = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_mta_ble_encode',
      ),
      _mtaBleDecode = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_mta_ble_decode',
      ),
      _awdlBuildPsf = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_awdl_build_psf',
      ),
      _huaweiSend = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_huawei_send',
      ),
      _mtaSend = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_mta_send',
      ),
      _airdropSend = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_airdrop_send',
      ),
      _wifiAwareSend = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_wifi_aware_send',
      ),
      _runLoopback = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_run_loopback_transfer',
      ),
      _receiverStart = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_receiver_start',
      ),
      _receiverPoll = lib.lookupFunction<_U64JsonNative, _U64JsonDart>(
        'nadago_receiver_poll_events',
      ),
      _receiverRespond = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_receiver_respond',
      ),
      _receiverStop = lib.lookupFunction<_U64JsonNative, _U64JsonDart>(
        'nadago_receiver_stop',
      ),
      _quickShareBleEncode = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_quick_share_ble_encode',
      ),
      _quickShareBleDecode = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_quick_share_ble_decode',
      ),
      _huaweiSoftApHandoffParse = lib
          .lookupFunction<_JsonCallNative, _JsonCallDart>(
            'nadago_huawei_softap_handoff_parse',
          ),
      _quickShareUpgradeEncode = lib
          .lookupFunction<_JsonCallNative, _JsonCallDart>(
            'nadago_quick_share_upgrade_encode',
          ),
      _quickShareUpgradeDecode = lib
          .lookupFunction<_JsonCallNative, _JsonCallDart>(
            'nadago_quick_share_upgrade_decode',
          ),
      _cdpBleEncode = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_cdp_ble_encode',
      ),
      _cdpSend = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_cdp_send',
      ),
      _smbCredentials = lib.lookupFunction<_JsonCallNative, _JsonCallDart>(
        'nadago_smb_ephemeral_credentials',
      );

  final _AllocDart _alloc;
  final _DeallocDart _dealloc;
  final _FreeStringDart _freeString;
  final _NoArgJsonDart _version;
  final _JsonCallDart _selectBestRoute;
  final _JsonCallDart _huaweiEncodeCoap;
  final _JsonCallDart _huaweiDecodeCoap;
  final _JsonCallDart _bleBootstrapEncode;
  final _JsonCallDart _bleBootstrapDecode;
  final _JsonCallDart _mtaBleEncode;
  final _JsonCallDart _mtaBleDecode;
  final _JsonCallDart _awdlBuildPsf;
  final _JsonCallDart _huaweiSend;
  final _JsonCallDart _mtaSend;
  final _JsonCallDart _airdropSend;
  final _JsonCallDart _wifiAwareSend;
  final _JsonCallDart _runLoopback;
  final _JsonCallDart _receiverStart;
  final _U64JsonDart _receiverPoll;
  final _JsonCallDart _receiverRespond;
  final _U64JsonDart _receiverStop;
  final _JsonCallDart _quickShareBleEncode;
  final _JsonCallDart _quickShareBleDecode;
  final _JsonCallDart _huaweiSoftApHandoffParse;
  final _JsonCallDart _quickShareUpgradeEncode;
  final _JsonCallDart _quickShareUpgradeDecode;
  final _JsonCallDart _cdpBleEncode;
  final _JsonCallDart _cdpSend;
  final _JsonCallDart _smbCredentials;

  static NadagoRustCore? _cached;

  /// Attempt to load `nadago_core` from the platform's native library search path.
  /// Returns `null` if the native shared library is not bundled in this host.
  static NadagoRustCore? tryLoad({String? overridePath}) {
    if (overridePath == null && _cached != null) return _cached;
    final candidates = <String>[
      ?overridePath,
      if (Platform.isMacOS) ...[
        'libnadago_core.dylib',
        'rust/nadago_core/target/release/libnadago_core.dylib',
        'rust/nadago_core/target/debug/libnadago_core.dylib',
      ],
      if (Platform.isAndroid || Platform.isLinux || Platform.operatingSystem == 'ohos')
        'libnadago_core.so',
      if (Platform.isWindows) 'nadago_core.dll',
    ];
    if (Platform.isIOS) {
      try {
        final instance = NadagoRustCore._(DynamicLibrary.process());
        _cached = instance;
        return instance;
      } catch (_) {
        return null;
      }
    }
    for (final candidate in candidates) {
      try {
        final instance = NadagoRustCore._(DynamicLibrary.open(candidate));
        if (overridePath == null) _cached = instance;
        return instance;
      } catch (_) {
        // Try next candidate path.
      }
    }
    return null;
  }

  Map<String, dynamic> version() => _decodeResult(_version());

  Map<String, dynamic> selectBestRoute({
    required Map<String, dynamic> local,
    required Map<String, dynamic> peer,
  }) => _callJson(_selectBestRoute, {'local': local, 'peer': peer});

  List<int> encodeHuaweiCoap({
    required String localIp,
    required String identityHex,
    required String deviceName,
    required int tcpPort,
    int mode = 1,
  }) {
    final res = _callJson(_huaweiEncodeCoap, {
      'local_ip': localIp,
      'identity_hex': identityHex,
      'device_name': deviceName,
      'tcp_port': tcpPort,
      'mode': mode,
    });
    return (res['bytes'] as List).cast<int>();
  }

  Map<String, dynamic> decodeHuaweiCoap(List<int> bytes) =>
      _callJson(_huaweiDecodeCoap, {'bytes': bytes});

  List<int> encodeBleBootstrap(Map<String, dynamic> payload) {
    final res = _callJson(_bleBootstrapEncode, payload);
    return (res['bytes'] as List).cast<int>();
  }

  Map<String, dynamic> decodeBleBootstrap(List<int> bytes) =>
      _callJson(_bleBootstrapDecode, {'bytes': bytes});

  List<int> encodeMtaBle(Map<String, dynamic> advertisement) {
    final res = _callJson(_mtaBleEncode, advertisement);
    return (res['bytes'] as List).cast<int>();
  }

  Map<String, dynamic> decodeMtaBle(List<int> bytes) =>
      _callJson(_mtaBleDecode, {'bytes': bytes});

  Map<String, dynamic> buildAwdlPsf({
    required List<int> mac,
    required int metric,
    required int channel,
    int txCounter = 0,
  }) => _callJson(_awdlBuildPsf, {
    'mac': mac,
    'metric': metric,
    'channel': channel,
    'tx_counter': txCounter,
  });

  Map<String, dynamic> sendHuaweiShare({
    required String targetAddr,
    required String senderName,
    required List<String> filePaths,
    int timeoutSecs = 25,
  }) => _callJson(_huaweiSend, {
    'target_addr': targetAddr,
    'sender_name': senderName,
    'file_paths': filePaths,
    'timeout_secs': timeoutSecs,
  });

  Map<String, dynamic> sendMta({
    required String targetAddr,
    required String senderName,
    required List<String> filePaths,
    String brand = 'nadago',
    int timeoutSecs = 25,
  }) => _callJson(_mtaSend, {
    'target_addr': targetAddr,
    'sender_name': senderName,
    'brand': brand,
    'file_paths': filePaths,
    'timeout_secs': timeoutSecs,
  });

  Map<String, dynamic> sendAirDrop({
    required String targetAddr,
    required String senderName,
    required List<String> filePaths,
    String modelName = 'Nadago',
    String? airdropCode,
    int timeoutSecs = 25,
  }) => _callJson(_airdropSend, {
    'target_addr': targetAddr,
    'sender_name': senderName,
    'model_name': modelName,
    'file_paths': filePaths,
    'airdrop_code': ?airdropCode,
    'timeout_secs': timeoutSecs,
  });

  Map<String, dynamic> sendWifiAware({
    required String targetAddr,
    required String senderName,
    required List<String> filePaths,
    required String pairingSecret,
    int timeoutSecs = 25,
  }) => _callJson(_wifiAwareSend, {
    'target_addr': targetAddr,
    'sender_name': senderName,
    'file_paths': filePaths,
    'pairing_secret': pairingSecret,
    'timeout_secs': timeoutSecs,
  });

  /// Runs a full end-to-end Rust protocol loopback test across any protocol
  /// (`huawei_share`, `mta`, `airdrop`, `wifi_aware`).
  Map<String, dynamic> runLoopbackTransfer({
    required String protocol,
    required List<String> sourcePaths,
    required String destinationDir,
    bool accept = true,
  }) => _callJson(_runLoopback, {
    'protocol': protocol,
    'source_paths': sourcePaths,
    'destination_dir': destinationDir,
    'accept': accept,
  });

  /// Start a live interactive TCP receiver inside `nadago-core` for the given protocol.
  /// Returns `{ "handle": int, "port": int, "protocol": String }`.
  Map<String, dynamic> startReceiver({
    required String protocol,
    required String deviceName,
    required String destinationDir,
    String? bindIp,
    String? modelName,
    String? pairingSecret,
  }) => _callJson(_receiverStart, {
    'protocol': protocol,
    'device_name': deviceName,
    'destination_dir': destinationDir,
    'bind_ip': ?bindIp,
    'model_name': ?modelName,
    'pairing_secret': ?pairingSecret,
  });

  List<Map<String, dynamic>> pollReceiverEvents(int handle) {
    final res = _decodeResult(_receiverPoll(handle));
    final list = (res['events'] as List?) ?? const [];
    return list.cast<Map<String, dynamic>>();
  }

  bool respondReceiverOffer({
    required int handle,
    required String transferId,
    required bool accept,
  }) {
    final res = _callJson(_receiverRespond, {
      'handle': handle,
      'transfer_id': transferId,
      'accept': accept,
    });
    return res['accepted'] == true;
  }

  bool stopReceiver(int handle) {
    final res = _decodeResult(_receiverStop(handle));
    return res['stopped'] == true;
  }

  List<int> encodeQuickShareBle(Map<String, dynamic> fastInit) {
    final res = _callJson(_quickShareBleEncode, fastInit);
    return (res['bytes'] as List).cast<int>();
  }

  Map<String, dynamic> decodeQuickShareBle(List<int> bytes) =>
      _callJson(_quickShareBleDecode, {'bytes': bytes});

  Map<String, dynamic> parseHuaweiSoftApHandoff(List<int> jsonBytes) =>
      _callJson(_huaweiSoftApHandoffParse, {'bytes': jsonBytes});

  List<int> encodeQuickShareUpgrade(Map<String, dynamic> upgrade) {
    final res = _callJson(_quickShareUpgradeEncode, upgrade);
    return (res['bytes'] as List).cast<int>();
  }

  Map<String, dynamic> decodeQuickShareUpgrade(List<int> bytes) =>
      _callJson(_quickShareUpgradeDecode, {'bytes': bytes});

  List<int> encodeCdpBle(Map<String, dynamic> beacon) {
    final res = _callJson(_cdpBleEncode, beacon);
    return (res['bytes'] as List).cast<int>();
  }

  Map<String, dynamic> sendCdp({
    required String targetAddr,
    required String senderName,
    required List<String> filePaths,
    int timeoutSecs = 25,
  }) => _callJson(_cdpSend, {
    'target_addr': targetAddr,
    'sender_name': senderName,
    'file_paths': filePaths,
    'timeout_secs': timeoutSecs,
  });

  Map<String, dynamic> generateSmbCredentials({
    required String shareName,
    bool readOnly = true,
  }) => _callJson(_smbCredentials, {
    'share_name': shareName,
    'read_only': readOnly,
  });

  Map<String, dynamic> _callJson(_JsonCallDart fn, Map<String, dynamic> arg) {
    final encoded = utf8.encode(jsonEncode(arg));
    final totalLen = encoded.length + 1;
    final ptr = _alloc(totalLen);
    try {
      final view = ptr.asTypedList(totalLen);
      view.setAll(0, encoded);
      view[encoded.length] = 0;
      return _decodeResult(fn(ptr.cast<Utf8Char>()));
    } finally {
      _dealloc(ptr, totalLen);
    }
  }

  Map<String, dynamic> _decodeResult(Pointer<Utf8Char> rawPtr) {
    if (rawPtr == nullptr) {
      throw const RustCoreException('Null response from nadago_core');
    }
    try {
      final bytes = _readCString(rawPtr.cast<Uint8>());
      final envelope = jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
      if (envelope['ok'] != true) {
        throw RustCoreException(
          (envelope['error'] as String?) ?? 'Unknown Rust core error',
        );
      }
      return (envelope['data'] as Map<String, dynamic>?) ?? const {};
    } finally {
      _freeString(rawPtr);
    }
  }

  static List<int> _readCString(Pointer<Uint8> ptr) {
    final out = <int>[];
    for (var i = 0; ; i++) {
      final b = (ptr + i).value;
      if (b == 0) break;
      out.add(b);
    }
    return out;
  }
}
