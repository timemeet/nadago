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

  test('Quick Share BLE Fast Initiation and SMB2/3 ephemeral credentials via FFI', () {
    final c = core!;
    final ble = c.encodeQuickShareBle({
      'version': 0,
      'init_type': 'notify',
      'adjusted_tx_power': -58,
      'endpoint_token': [0xAA, 0xBB, 0xCC, 0xDD],
    });
    expect(ble, hasLength(9));
    expect(ble.sublist(0, 3), [0xFC, 0x12, 0x8E]);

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
      id: 'mi15',
      name: '小米 15',
      address: '127.0.0.1',
      port: mtaReceiver.listeningPort!,
      brand: 'xiaomi',
    );
    adSender.registerPeer(
      id: 'mac-awdl',
      name: 'MacBook Pro AWDL',
      address: '127.0.0.1',
      port: adReceiver.awdlListeningPort!,
      mode: AirDropRouteMode.awdlDirect,
    );
    adSender.registerPeer(
      id: 'pixel-nan',
      name: 'Pixel 10 NAN',
      address: '127.0.0.1',
      port: adReceiver.wifiAwareListeningPort!,
      mode: AirDropRouteMode.wifiAwareNan,
      pairingSecret: 'nadago-nan-4.0',
    );
    await Future<void>.delayed(Duration.zero);

    for (final id in ['hw:peer1', 'mta:mi15', 'ad:mac-awdl', 'ad:pixel-nan']) {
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
