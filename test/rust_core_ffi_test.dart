import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:nadago/transfer/bearer/platform_bearer.dart';
import 'package:nadago/transfer/capability_router.dart';
import 'package:nadago/transfer/rust_bridge.dart';

void main() {
  final core = NadagoRustCore.tryLoad();

  test('nadago-core Rust dynamic library loads via dart:ffi and reports v0.3', () {
    expect(
      core,
      isNotNull,
      reason: 'Expected libnadago_core.dylib built under rust/nadago_core/target/',
    );
    final info = core!.version();
    expect(info['memorySafeRustCore'], isTrue);
    expect(
      (info['protocols'] as List),
      containsAll(['quick_share', 'huawei_share', 'mta', 'airdrop_awdl', 'wifi_aware_nan']),
    );
  });

  test('BLE bootstrap & Huawei Share CoAP & MTA BLE & AWDL PSF codecs roundtrip via FFI', () {
    final c = core!;

    // 1. BLE bootstrap (exchanges LAN IPv4 without Apple multicast entitlement)
    final bleBytes = c.encodeBleBootstrap({
      'protocol_mask': 0x1F,
      'accepts_receiving': true,
      'supports_wifi_aware': true,
      'supports_softap_go': false,
      'identity_hash': [1, 2, 3, 4, 5, 6],
      'lan_ipv4': '192.168.43.8',
      'control_port': 5684,
    });
    expect(bleBytes, hasLength(17));
    final bleDecoded = c.decodeBleBootstrap(bleBytes);
    expect(bleDecoded['lan_ipv4'], '192.168.43.8');
    expect(bleDecoded['supports_wifi_aware'], isTrue);

    // 2. Huawei Share CoAP UDP 5684 discovery
    final coap = c.encodeHuaweiCoap(
      localIp: '192.168.49.1',
      identityHex: 'A1B2C3D4E5F6',
      deviceName: 'peer-ios',
      tcpPort: 44123,
      mode: 10,
    );
    final coapPeer = c.decodeHuaweiCoap(coap);
    expect(coapPeer['wlan_ip'], '192.168.49.1');
    expect(coapPeer['port'], 44123);
    expect(coapPeer['accepts_sharing'], isTrue);

    // 3. MTA (互传联盟) BLE advertisement codec
    final mtaAdv = c.encodeMtaBle({
      'brand': 'xiaomi',
      'device_id': [0x42, 0x24],
      'supports_5ghz': true,
      'sender_mode': false,
      'device_name': 'PeerPhone',
    });
    final mtaDecoded = c.decodeMtaBle(mtaAdv);
    expect(mtaDecoded['brand'], 'xiaomi');
    expect(mtaDecoded['supports_5ghz'], isTrue);

    // 4. Hardcore AWDL PSF frame + link-local IPv6 derivation
    final awdl = c.buildAwdlPsf(
      mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
      metric: 100,
      channel: 149,
      txCounter: 3,
    );
    expect((awdl['frameBytes'] as List).length, greaterThan(60));
    expect((awdl['linkLocalIpv6'] as String), startsWith('fe80::'));
  });

  test('CapabilityRouter via Rust FFI selects optimal routes across all 4 strategies', () {
    final router = CapabilityRouter(rustCore: core);
    expect(router.usingRustCore, isTrue);

    const iosOffRouter = HostRadioCapabilities(
      platform: 'ios',
      osMajorVersion: 27,
      hasCommonWifiLan: false,
      hasBle: true,
      hasMulticastEntitlement: false,
      hasWifiAware: true,
      hasWifiDirectGo: false,
      hasHotspotJoinApi: true,
      hasNativeAwdl: true,
      hasNl80211RawAwdl: false,
      hasSystemQuickShareAirDropBridge: false,
    );

    // Strategy 1: iPhone Nadago -> un-installed HarmonyOS (Huawei Share + BLE SoftAP)
    final hwRoute = router.recommend(
      local: iosOffRouter,
      peer: const PeerEcosystemProfile(
        platform: 'harmony_os',
        supportsHuaweiShare: true,
      ),
    );
    expect(hwRoute.primaryProtocol, 'huawei_share');
    expect(hwRoute.primaryBearer, 'ble_soft_ap_upgrade');
    expect(hwRoute.requiresUserHotspotPrompt, isTrue);

    // Strategy 2: Dual Nadago -> iOS 26+ WiFiAware <-> Android NAN dual-network concurrent
    final nanRoute = router.recommend(
      local: iosOffRouter,
      peer: const PeerEcosystemProfile(
        platform: 'android',
        hasNadagoInstalled: true,
        supportsQuickShare: true,
        supportsWifiAware: true,
      ),
    );
    expect(nanRoute.primaryProtocol, 'wifi_aware_nadago');
    expect(nanRoute.primaryBearer, 'wifi_aware_nan');

    // Strategy 3: Chinese Android (no GMS) -> MTA Adapter
    final mtaRoute = router.recommend(
      local: iosOffRouter,
      peer: const PeerEcosystemProfile(
        platform: 'android',
        supportsMta: true,
      ),
    );
    expect(mtaRoute.primaryProtocol, 'mta');

    // Strategy 4A: Pixel/Android 2026 -> un-installed iPhone delegates to system Quick Share<->AirDrop bridge
    const pixel2026 = HostRadioCapabilities(
      platform: 'android',
      osMajorVersion: 16,
      hasCommonWifiLan: false,
      hasBle: true,
      hasMulticastEntitlement: true,
      hasWifiAware: true,
      hasWifiDirectGo: true,
      hasHotspotJoinApi: true,
      hasNativeAwdl: false,
      hasNl80211RawAwdl: false,
      hasSystemQuickShareAirDropBridge: true,
    );
    final sysBridgeRoute = router.recommend(
      local: pixel2026,
      peer: const PeerEcosystemProfile(
        platform: 'ios',
        supportsAirDrop: true,
      ),
    );
    expect(sysBridgeRoute.primaryProtocol, 'air_drop');
    expect(sysBridgeRoute.primaryBearer, 'system_native_bridge');

    // Strategy 4B: Host with raw nl80211 AWDL -> hardcore AWDL route
    const linuxAwdl = HostRadioCapabilities(
      platform: 'linux',
      osMajorVersion: 6,
      hasCommonWifiLan: false,
      hasBle: true,
      hasMulticastEntitlement: true,
      hasWifiAware: false,
      hasWifiDirectGo: true,
      hasHotspotJoinApi: false,
      hasNativeAwdl: false,
      hasNl80211RawAwdl: true,
      hasSystemQuickShareAirDropBridge: false,
    );
    final awdlRoute = router.recommend(
      local: linuxAwdl,
      peer: const PeerEcosystemProfile(
        platform: 'ios',
        supportsAirDrop: true,
      ),
    );
    expect(awdlRoute.primaryProtocol, 'air_drop');
    expect(awdlRoute.primaryBearer, 'awdl');
  });

  for (final protocol in ['huawei_share', 'mta', 'airdrop', 'wifi_aware', 'cdp']) {
    test('FFI end-to-end multi-file + CJK + empty-file loopback transfer for $protocol', () async {
      final root = await Directory.systemTemp.createTemp('nadago-ffi-$protocol-');
      addTearDown(() => root.delete(recursive: true));
      final src = await Directory('${root.path}/src').create();
      final dst = await Directory('${root.path}/dst').create();

      final large = File('${src.path}/跨生态测试_$protocol.bin');
      final empty = File('${src.path}/空文件.txt');
      final payload = List<int>.generate(140000, (i) => i % 251);
      await large.writeAsBytes(payload);
      await empty.writeAsBytes(const []);

      final result = core!.runLoopbackTransfer(
        protocol: protocol,
        sourcePaths: [large.path, empty.path],
        destinationDir: dst.path,
      );
      final sentFiles = (result['sent']['files'] as List).cast<Map<String, dynamic>>();
      final recvFiles = (result['received']['files'] as List).cast<Map<String, dynamic>>();
      expect(sentFiles, hasLength(2));
      expect(recvFiles, hasLength(2));
      for (var i = 0; i < 2; i++) {
        expect(recvFiles[i]['sha256'], sentFiles[i]['sha256']);
        expect(
          await File(recvFiles[i]['local_path'] as String).readAsBytes(),
          await File(sentFiles[i]['local_path'] as String).readAsBytes(),
        );
      }
      if (protocol == 'wifi_aware') {
        expect(result['senderPin'], result['receiverPin']);
        expect((result['senderPin'] as String), hasLength(4));
      }
    });
  }

  test('Quick Share Protobuf BandwidthUpgrade & Windows CDP BLE FFI codecs + 20-run stability', () async {
    final c = core!;
    final pb = c.encodeQuickShareUpgrade({
      'medium': 'wifi_direct',
      'ssid': 'DIRECT-QS-99',
      'password': 'Nadago2026Direct',
      'gateway_ip': '192.168.49.1',
      'port': 41234,
      'frequency_mhz': 5180,
    });
    final dec = c.decodeQuickShareUpgrade(pb);
    expect(dec['medium'], 'wifi_direct');
    expect(dec['ssid'], 'DIRECT-QS-99');
    expect(dec['port'], 41234);

    final cdpBle = c.encodeCdpBle({
      'version': 1,
      'device_type': 'desktop',
      'flags': 0x0B,
      'device_status': 0x01,
      'salt': [1, 2, 3, 4],
      'device_name': 'Win11-Lab',
    });
    expect(cdpBle.length, greaterThanOrEqualTo(11));

    // 20-run stability check + 2 MiB streaming file SHA-256 verification
    final root = await Directory.systemTemp.createTemp('nadago-20run-');
    addTearDown(() => root.delete(recursive: true));
    final sample = File('${root.path}/streaming_2mb.bin');
    await sample.writeAsBytes(List<int>.generate(2 * 1024 * 1024, (i) => (i * 31) % 256));

    var successes = 0;
    for (var i = 0; i < 20; i++) {
      final proto = i.isEven ? 'mta' : 'cdp';
      final dst = await Directory('${root.path}/run_$i').create();
      final res = c.runLoopbackTransfer(
        protocol: proto,
        sourcePaths: [sample.path],
        destinationDir: dst.path,
      );
      final sSha = ((res['sent']['files'] as List).first as Map)['sha256'];
      final rSha = ((res['received']['files'] as List).first as Map)['sha256'];
      if (sSha == rSha) successes++;
    }
    expect(successes, 20);
  });
}
