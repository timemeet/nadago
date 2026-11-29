import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:nadago/transfer/composite_adapter.dart';
import 'package:nadago/transfer/transfer_adapter.dart';
import 'package:nadago/transfer_controller.dart';

void main() {
  test('CompositeTransferAdapter namespaces peer IDs and routes send/respond per protocol', () async {
    final qs = _StubAdapter();
    final hw = _StubAdapter();
    final mta = _StubAdapter();
    final composite = CompositeTransferAdapter([
      ProtocolRegistration(prefix: 'qs', label: 'Quick Share', adapter: qs),
      ProtocolRegistration(prefix: 'hw', label: '华为分享', adapter: hw),
      ProtocolRegistration(prefix: 'mta', label: '互传联盟', adapter: mta),
    ]);
    final controller = TransferController(composite);
    addTearDown(controller.dispose);

    await controller.discover();
    // Same raw peer ID "dev1" from two protocols must NOT collide.
    qs.emit(const PeerFound(SharePeer('dev1', DeviceIdentity('Peer Alpha', DeviceType.phone))));
    hw.emit(const PeerFound(SharePeer('dev1', DeviceIdentity('Peer Beta', DeviceType.phone))));
    mta.emit(const PeerFound(SharePeer('dev2', DeviceIdentity('Peer Gamma', DeviceType.phone))));
    await Future<void>.delayed(Duration.zero);

    expect(controller.devices.keys, containsAll(['qs:dev1', 'hw:dev1', 'mta:dev2']));
    expect(controller.devices['hw:dev1']!.protocolLabel, '华为分享');
    expect(controller.devices['mta:dev2']!.protocolLabel, '互传联盟');

    // Sequential multi-protocol queue: Huawei Share first, then MTA
    controller.select('hw:dev1');
    controller.select('mta:dev2');
    final sending = controller.send(['/tmp/a.pdf']);
    await Future<void>.delayed(Duration.zero);

    expect(hw.sent, hasLength(1));
    expect(hw.sent.single.deviceId, 'dev1');
    expect(mta.sent, isEmpty);

    hw.emit(TransferFinished(hw.sent.single.transferId, TransferOutcome.complete));
    await Future<void>.delayed(Duration.zero);

    expect(mta.sent, hasLength(1));
    expect(mta.sent.single.deviceId, 'dev2');
    mta.emit(TransferFinished(mta.sent.single.transferId, TransferOutcome.complete));
    await sending;

    expect(controller.jobs.map((j) => j.status), [SendStatus.finished, SendStatus.finished]);
  });

  test('CompositeTransferAdapter routes concurrent incoming offers independently', () async {
    final hw = _StubAdapter();
    final mta = _StubAdapter();
    final composite = CompositeTransferAdapter([
      ProtocolRegistration(prefix: 'hw', label: '华为分享', adapter: hw),
      ProtocolRegistration(prefix: 'mta', label: '互传联盟', adapter: mta),
    ]);
    final controller = TransferController(composite);
    addTearDown(controller.dispose);

    await controller.startReceiving();
    const files = [SharedFile(name: 'doc.pdf', size: 100, mimeType: 'application/pdf')];
    hw.emit(const IncomingOffer('s1', SharePeer('p1', DeviceIdentity('peer1', DeviceType.phone)), files, '1234'));
    mta.emit(const IncomingOffer('s1', SharePeer('p1', DeviceIdentity('OPPO', DeviceType.phone)), files, '5678'));
    await Future<void>.delayed(Duration.zero);

    expect(controller.offers.keys, containsAll(['hw:s1', 'mta:s1']));
    controller.approve('mta:s1');
    expect(mta.responses, [('s1', true)]);
    expect(hw.responses, isEmpty);

    mta.emit(const TransferFinished('s1', TransferOutcome.complete, files: files));
    await Future<void>.delayed(Duration.zero);
    expect(controller.received, hasLength(1));
  });
}

class _StubAdapter implements TransferAdapter {
  final _events = StreamController<TransferEvent>.broadcast();
  final sent = <({String transferId, String deviceId})>[];
  final responses = <(String, bool)>[];

  void emit(TransferEvent e) => _events.add(e);

  @override
  Stream<TransferEvent> get events => _events.stream;
  @override
  Future<void> startDiscovery() async {}
  @override
  Future<void> stopDiscovery() async {}
  @override
  Future<void> startReceiving(DeviceIdentity identity) async {}
  @override
  Future<void> stopReceiving() async {}
  @override
  Future<void> send(
    String transferId,
    String deviceId,
    DeviceIdentity sender,
    List<String> paths,
  ) async {
    sent.add((transferId: transferId, deviceId: deviceId));
  }
  @override
  bool respond(String transferId, bool accept) {
    responses.add((transferId, accept));
    return true;
  }
  @override
  Future<void> cancel(String transferId) async {}
  @override
  Future<void> dispose() => _events.close();
}
