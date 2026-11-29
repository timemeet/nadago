import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:nadago/transfer/transfer_adapter.dart';
import 'package:nadago/transfer_controller.dart';

const _identity = DeviceIdentity('Nearby device', DeviceType.phone);

void main() {
  test('send queue respects order and moves on after a refusal', () async {
    final adapter = _FakeAdapter();
    final controller = TransferController(adapter);
    addTearDown(controller.dispose);
    await controller.discover();
    adapter.emit(const PeerFound(SharePeer('one', _identity)));
    adapter.emit(const PeerFound(SharePeer('two', _identity)));
    await _flushEvents();
    controller.select('one');
    controller.select('two');
    controller.moveUp('two');

    final running = controller.send(['/test/document.pdf']);
    expect(adapter.sent.map((entry) => entry.device), ['two']);
    adapter.emit(
      TransferFinished(adapter.sent.first.id, TransferOutcome.declined),
    );
    await _flushEvents();
    expect(adapter.sent.map((entry) => entry.device), ['two', 'one']);
    adapter.emit(
      TransferFinished(adapter.sent.last.id, TransferOutcome.complete),
    );
    await running;

    expect(controller.jobs.map((job) => job.status), [
      SendStatus.failed,
      SendStatus.finished,
    ]);
  });

  test(
    'receive queue accepts a later request first and waits for its completion',
    () async {
      final adapter = _FakeAdapter();
      final controller = TransferController(adapter);
      addTearDown(controller.dispose);
      await controller.startReceiving();
      const files = [
        SharedFile(name: 'offer.pdf', size: 42, mimeType: 'application/pdf'),
      ];
      adapter.emit(
        const IncomingOffer('first', SharePeer('a', _identity), files, '0123'),
      );
      adapter.emit(
        const IncomingOffer('second', SharePeer('b', _identity), files, '4567'),
      );
      await _flushEvents();

      controller.approve('second');
      controller.approve('first');
      expect(adapter.decisions, [('second', true)]);
      adapter.emit(const TransferFinished('second', TransferOutcome.cancelled));
      await _flushEvents();
      expect(adapter.decisions, [('second', true), ('first', true)]);
      adapter.emit(const TransferFinished('first', TransferOutcome.cancelled));
      await _flushEvents();
      expect(controller.offers, isEmpty);
    },
  );

  test(
    '1-to-3 sequential send queue covers success, decline, success, and single retry',
    () async {
      final adapter = _FakeAdapter();
      final controller = TransferController(adapter);
      addTearDown(controller.dispose);
      await controller.discover();
      adapter.emit(const PeerFound(SharePeer('d1', DeviceIdentity('Phone A', DeviceType.phone))));
      adapter.emit(const PeerFound(SharePeer('d2', DeviceIdentity('Phone B', DeviceType.phone))));
      adapter.emit(const PeerFound(SharePeer('d3', DeviceIdentity('Phone C', DeviceType.phone))));
      await _flushEvents();
      controller.select('d1');
      controller.select('d2');
      controller.select('d3');

      final running = controller.send(['/test/video.mp4']);
      expect(adapter.sent.last.device, 'd1');
      adapter.emit(TransferFinished(adapter.sent.last.id, TransferOutcome.complete));
      await _flushEvents();

      expect(adapter.sent.last.device, 'd2');
      adapter.emit(TransferFinished(adapter.sent.last.id, TransferOutcome.declined));
      await _flushEvents();

      expect(adapter.sent.last.device, 'd3');
      adapter.emit(TransferFinished(adapter.sent.last.id, TransferOutcome.complete));
      await running;

      expect(controller.jobs.map((j) => j.status), [
        SendStatus.finished,
        SendStatus.failed,
        SendStatus.finished,
      ]);

      // Individually retry only failed d2
      final failedId = controller.jobs[1].id;
      final retryRun = controller.retryJob(failedId, ['/test/video.mp4']);
      expect(adapter.sent.last.device, 'd2');
      adapter.emit(TransferFinished(adapter.sent.last.id, TransferOutcome.complete));
      await retryRun;
      expect(controller.jobs.map((j) => j.status), [
        SendStatus.finished,
        SendStatus.finished,
        SendStatus.finished,
      ]);
    },
  );

  test(
    '3-to-1 concurrent receive disambiguates same-name devices, picks last first, and checks disk space',
    () async {
      var freeBytes = 1000;
      final adapter = _FakeAdapter();
      final controller = TransferController(
        adapter,
        availableDiskBytes: () => freeBytes,
      );
      addTearDown(controller.dispose);
      await controller.startReceiving();

      const small = [SharedFile(name: 'a.txt', size: 200, mimeType: 'text/plain')];
      const huge = [SharedFile(name: 'big.mp4', size: 5000, mimeType: 'video/mp4')];
      // Two senders share the exact same display name ("My Phone")
      adapter.emit(const IncomingOffer('o1', SharePeer('id-1', DeviceIdentity('My Phone', DeviceType.phone)), small, '1111'));
      adapter.emit(const IncomingOffer('o2', SharePeer('id-2', DeviceIdentity('My Phone', DeviceType.phone)), huge, '2222'));
      adapter.emit(const IncomingOffer('o3', SharePeer('id-3', DeviceIdentity('iPad', DeviceType.tablet)), small, '3333'));
      await _flushEvents();
      expect(controller.offers.keys, ['o1', 'o2', 'o3']);

      // Approve o2 with insufficient space -> rejected immediately before transfer
      controller.approve('o2');
      await _flushEvents();
      expect(adapter.decisions, [('o2', false)]);
      expect(controller.message, contains('存储空间不足'));

      // Accept o3 (last arrived) first, then approve o1
      controller.approve('o3');
      controller.approve('o1');
      expect(adapter.decisions, [('o2', false), ('o3', true)]);
      adapter.emit(const TransferFinished('o3', TransferOutcome.complete, files: small));
      await _flushEvents();
      expect(adapter.decisions, [('o2', false), ('o3', true), ('o1', true)]);
      adapter.emit(const TransferFinished('o1', TransferOutcome.complete, files: small));
      await _flushEvents();
      expect(controller.offers, isEmpty);
      expect(controller.received, hasLength(2));
    },
  );

  test(
    'async queryAvailableDiskBytes refreshes on startReceiving and rejects oversized offers',
    () async {
      final adapter = _FakeAdapter();
      final controller = TransferController(
        adapter,
        queryAvailableDiskBytes: () async => 512,
      );
      addTearDown(controller.dispose);
      await controller.startReceiving();
      await _flushEvents();

      const oversized = [
        SharedFile(name: 'archive.zip', size: 4096, mimeType: 'application/zip'),
      ];
      adapter.emit(
        const IncomingOffer('o-big', SharePeer('p1', _identity), oversized, '9999'),
      );
      await _flushEvents();

      controller.approve('o-big');
      await _flushEvents();
      expect(adapter.decisions, [('o-big', false)]);
      expect(controller.message, contains('存储空间不足'));
    },
  );
}

Future<void> _flushEvents() => Future<void>.delayed(Duration.zero);

class _FakeAdapter implements TransferAdapter {
  final _events = StreamController<TransferEvent>.broadcast();
  final sent = <({String id, String device})>[];
  final decisions = <(String, bool)>[];
  void emit(TransferEvent event) => _events.add(event);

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
  Future<void> cancel(String transferId) async {}
  @override
  Future<void> dispose() => _events.close();

  @override
  bool respond(String transferId, bool accept) {
    decisions.add((transferId, accept));
    return true;
  }

  @override
  Future<void> send(
    String transferId,
    String deviceId,
    DeviceIdentity sender,
    List<String> paths,
  ) async {
    sent.add((id: transferId, device: deviceId));
  }
}
