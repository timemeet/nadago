import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:nadago/transfer/airdrop/airdrop_adapter.dart';
import 'package:nadago/transfer/composite_adapter.dart';
import 'package:nadago/transfer/huawei_share/huawei_share_adapter.dart';
import 'package:nadago/transfer/mta/mta_adapter.dart';
import 'package:nadago/transfer/rust_bridge.dart';
import 'package:nadago/transfer_controller.dart';

void main() {
  final core = NadagoRustCore.tryLoad();

  test('HuaweiShareAdapter selects iPhone Personal Hotspot bridge100 over cellular pdp_ip0', () {
    final interfaces = [
      ('pdp_ip0', '10.128.45.9'),
      ('en0', '192.168.8.88'),
      ('bridge100', '172.20.10.1'),
    ];
    expect(
      HuaweiShareAdapter.selectLocalIpv4ForTarget('172.20.10.4', interfaces),
      '172.20.10.1',
    );
    expect(
      HuaweiShareAdapter.selectLocalIpv4ForTarget('192.168.8.42', interfaces),
      '192.168.8.88',
    );
  });

  test('HuaweiShareAdapter auto-discovers hotspot and Wi-Fi Direct gateways', () {
    expect(
      HuaweiShareAdapter.discoverHotspotGatewayTargets([
        '172.20.10.4',
        '192.168.49.7',
        '192.168.43.1', // host itself should not self-probe
        '192.168.1.50', // ordinary LAN ignored
      ]),
      ['172.20.10.1', '192.168.49.1'],
    );
  });

  test('AirDropAdapter formats scoped IPv6 AWDL endpoints cleanly', () {
    expect(
      AirDropAdapter.formatAwdlTargetAddress(
        ip: 'fe80::1234:5678',
        host: 'peer.local.',
        interfaceIndex: 14,
      ),
      '[fe80::1234:5678%14]',
    );
    expect(
      AirDropAdapter.formatSocketTarget('[fe80::1234:5678%14]', 8770),
      '[fe80::1234:5678%14]:8770',
    );
    expect(
      AirDropAdapter.formatAwdlTargetAddress(host: 'peer.local.'),
      'peer.local',
    );
  });

  test('Quick Share BLE decode, Huawei SoftAP handoff parse, and SMB2/3 credentials via FFI', () {
    final c = core!;
    final ble = c.encodeQuickShareBle({
      'version': 0,
      'init_type': 'notify',
      'adjusted_tx_power': -58,
      'endpoint_token': [0xAA, 0xBB, 0xCC, 0xDD],
    });
    expect(ble, hasLength(9));
    expect(ble.sublist(0, 3), [0xFC, 0x12, 0x8E]);

    final decodedBle = c.decodeQuickShareBle(ble);
    expect(decodedBle['endpoint_token'], [0xAA, 0xBB, 0xCC, 0xDD]);
    expect(decodedBle['adjusted_tx_power'], -58);

    final handoff = c.parseHuaweiSoftApHandoff(
      utf8.encode(
        '{"ssid":"DIRECT-HW-9A2B","psk":"Nadago2026!","ip":"192.168.49.1","port":5684,"freq":5745}',
      ),
    );
    expect(handoff['ssid'], 'DIRECT-HW-9A2B');
    expect(handoff['gateway_ip'], '192.168.49.1');
    expect(handoff['join_once'], isTrue);

    final smb = c.generateSmbCredentials(shareName: 'Outbox', readOnly: true);
    expect((smb['username'] as String), startsWith('nadago-'));
    expect((smb['password'] as String).length, 32);
    expect(smb['require_signing'], isTrue);
    expect(smb['read_only'], isTrue);
  });

  test('Live bidirectional HuaweiShareAdapter + MtaAdapter + AirDropAdapter through TransferController', () async {
    final root = await Directory.systemTemp.createTemp('nadago-live-e2e-');
    addTearDown(() => root.delete(recursive: true));
    final srcDir = await Directory('${root.path}/src').create();
    final dstDir = await Directory('${root.path}/dst').create();

    final sample1 = File('${srcDir.path}/鸿蒙端到端测试.txt');
    final sample2 = File('${srcDir.path}/payload.bin');
    await sample1.writeAsString('Nadago 0.3 live bidirectional Rust receiver!');
    await sample2.writeAsBytes(List<int>.generate(90000, (i) => i % 251));

    // Spin up live receiver adapters bound to 127.0.0.1 writing into dstDir
    final hwReceiver = HuaweiShareAdapter(
      rustCore: core,
      receiveDirectory: () async => dstDir,
      bindIp: '127.0.0.1',
    );
    final mtaReceiver = MtaAdapter(
      rustCore: core,
      receiveDirectory: () async => dstDir,
      bindIp: '127.0.0.1',
    );
    final adReceiver = AirDropAdapter(
      rustCore: core,
      receiveDirectory: () async => dstDir,
      bindIp: '127.0.0.1',
    );

    final rxController = TransferController(
      CompositeTransferAdapter([
        ProtocolRegistration(prefix: 'hw', label: '华为分享', adapter: hwReceiver),
        ProtocolRegistration(prefix: 'mta', label: '互传联盟', adapter: mtaReceiver),
        ProtocolRegistration(prefix: 'ad', label: 'AirDrop / NAN', adapter: adReceiver),
      ]),
    );
    addTearDown(rxController.dispose);

    // Auto-approve incoming offers as soon as they appear in rxController.offers
    void autoApprove() {
      for (final id in rxController.offers.keys.toList()) {
        if (!rxController.offers[id]!.approved) {
          rxController.approve(id);
        }
      }
    }
    rxController.addListener(autoApprove);
    addTearDown(() => rxController.removeListener(autoApprove));

    await rxController.startReceiving();
    expect(hwReceiver.listeningPort, isNotNull);
    expect(mtaReceiver.listeningPort, isNotNull);
    expect(adReceiver.awdlListeningPort, isNotNull);
    expect(adReceiver.wifiAwareListeningPort, isNotNull);

    // Spin up sender controller targeting all 4 live listening sockets in one queue!
    final hwSender = HuaweiShareAdapter(rustCore: core);
    final mtaSender = MtaAdapter(rustCore: core);
    final adSender = AirDropAdapter(rustCore: core);
    final txController = TransferController(
      CompositeTransferAdapter([
        ProtocolRegistration(prefix: 'hw', label: '华为分享', adapter: hwSender),
        ProtocolRegistration(prefix: 'mta', label: '互传联盟', adapter: mtaSender),
        ProtocolRegistration(prefix: 'ad', label: 'AirDrop / NAN', adapter: adSender),
      ]),
    );
    addTearDown(txController.dispose);

    await txController.discover();
    hwSender.registerResolvedPeer(
      id: 'peer1',
      name: 'peer-phone',
      address: '127.0.0.1',
      port: hwReceiver.listeningPort!,
    );
    mtaSender.registerPeer(
      id: 'mta-peer',
      name: 'MTA Peer',
      address: '127.0.0.1',
      port: mtaReceiver.listeningPort!,
      brand: 'xiaomi',
    );
    adSender.registerPeer(
      id: 'desktop-awdl',
      name: 'Desktop AWDL',
      address: '127.0.0.1',
      port: adReceiver.awdlListeningPort!,
      mode: AirDropRouteMode.awdlDirect,
    );
    adSender.registerPeer(
      id: 'phone-nan',
      name: 'Phone NAN',
      address: '127.0.0.1',
      port: adReceiver.wifiAwareListeningPort!,
      mode: AirDropRouteMode.wifiAwareNan,
      pairingSecret: 'nadago-nan-4.0',
    );
    await Future<void>.delayed(Duration.zero);

    for (final id in ['hw:peer1', 'mta:mta-peer', 'ad:desktop-awdl', 'ad:phone-nan']) {
      txController.select(id);
    }

    await txController.send([sample1.path, sample2.path]);
    expect(
      txController.jobs.map((j) => j.status).toList(),
      everyElement(SendStatus.finished),
    );

    // Wait briefly for final TransferFinished event polling on receiver
    for (var i = 0; i < 60 && rxController.received.length < 8; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    expect(rxController.received, hasLength(8));
    for (final file in rxController.received) {
      expect(await File(file.localPath!).exists(), isTrue);
    }
  });
}
