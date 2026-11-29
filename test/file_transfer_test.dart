import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:nadago/transfer/quick_share/framed_socket.dart';
import 'package:nadago/transfer/quick_share/proto.dart';
import 'package:nadago/transfer/quick_share/quick_share_session.dart';
import 'package:nadago/transfer/quick_share/secure_channel.dart';
import 'package:nadago/transfer/quick_share/share_channel.dart';
import 'package:nadago/transfer/quick_share/ukey2.dart';
import 'package:nadago/transfer/quick_share/wire.dart';
import 'package:nadago/transfer/transfer_adapter.dart';

const _identity = DeviceIdentity('Nadago test', DeviceType.computer);

void main() {
  test('confirmation PIN uses the peer signed remainder convention', () {
    expect(Ukey2.confirmationPin([255]), '0001');
    expect(Ukey2.confirmationPin([0, 255]), '0031');
  });

  test(
    'confirmation precedes writes and a multi-file batch keeps duplicate names',
    () async {
      final test = await _TestTransfer.create();
      addTearDown(test.dispose);
      final firstBytes = List<int>.generate(780000, (index) => index % 251);
      final files = [
        await test.fixture('one', firstBytes),
        await test.fixture('two', [8, 6, 7, 5, 3]),
        await test.fixture('empty', []),
      ];
      final sending = test.send(files);
      final offer = await test.offer.future;
      expect(offer.peer.name, 'Nadago test');
      expect(offer.files.map((file) => file.size), [firstBytes.length, 5, 0]);
      expect(offer.pin, await test.senderPin.future);
      expect(await test.destination.list().toList(), isEmpty);

      test.decision.complete(true);
      final received = await test.received.future;
      await sending;
      expect(received.map((file) => file.name).toSet(), hasLength(3));
      for (var i = 0; i < files.length; i++) {
        expect(
          await File(received[i].localPath!).readAsBytes(),
          await files[i].readAsBytes(),
        );
      }
      final rootEntries = await test.destination.list().toList();
      expect(rootEntries, hasLength(1));
      expect(rootEntries.single.path, isNot(contains('.receiving-')));
    },
  );

  test('rejecting a live offer does not reserve a file or directory', () async {
    final test = await _TestTransfer.create();
    addTearDown(test.dispose);
    final sending = test.send([
      await test.fixture('one', [1, 2, 3]),
    ]);
    final senderResult = expectLater(sending, throwsA(isA<ShareDeclined>()));
    final receiverResult = expectLater(
      test.received.future,
      throwsA(isA<ShareDeclined>()),
    );
    await test.offer.future;
    test.decision.complete(false);
    await senderResult;
    await receiverResult;
    expect(await test.destination.list().toList(), isEmpty);
  });

  test('a native sender ACCEPT still requires local consent', () async {
    final test = await _TestTransfer.create();
    addTearDown(test.dispose);
    final socket = FramedSocket(
      await Socket.connect(test.server.address, test.server.port),
    );
    addTearDown(socket.close);
    final endpoint = QuickShareEndpoint('TEST', _identity);
    await socket.write(
      OfflineKind.connect.frame(
        encodeProto({1: endpoint.id, 6: endpoint.encodeIdentity()}),
      ),
    );
    final handshake = await Ukey2.initiate(socket);
    await socket.write(OfflineKind.connected.frame(encodeProto({3: 1})));
    expect(OfflineKind.read(await socket.read()).$1, OfflineKind.connected);
    final channel = ShareChannel(
      await SecureChannel.establish(socket, handshake.secret, true),
    );
    await channel.sendControl(ShareKind.pairing, encodeProto({}));
    expect((await channel.next() as ControlPacket).kind, ShareKind.pairing);
    await channel.sendControl(ShareKind.pairingResult, encodeProto({1: 3}));
    expect(
      (await channel.next() as ControlPacket).kind,
      ShareKind.pairingResult,
    );
    await channel.sendControl(
      ShareKind.offer,
      encodeProto({
        1: const FileOffer(
          42,
          SharedFile(name: 'fixture.txt', size: 1, mimeType: 'text/plain'),
        ).encode(),
      }),
    );
    await channel.sendControl(ShareKind.answer, encodeProto({1: 1}));

    expect((await test.offer.future).files.single.name, 'fixture.txt');
    expect(await test.destination.list().toList(), isEmpty);
    test.decision.complete(true);
    final answer = await channel.next() as ControlPacket;
    expect(answer.kind, ShareKind.answer);
    expect(answer.data.number(1), 1);
    await channel.sendChunk(
      PayloadChunk(
        id: 42,
        kind: PayloadKind.file,
        size: 1,
        offset: 0,
        last: true,
        data: Uint8List.fromList([65]),
      ),
    );
    final received = (await test.received.future).single;
    expect(await File(received.localPath!).readAsString(), 'A');
  });
}

class _TestTransfer {
  _TestTransfer(this.root, this.destination, this.server);
  final Directory root;
  final Directory destination;
  final ServerSocket server;
  final decision = Completer<bool>();
  final offer =
      Completer<({SharePeer peer, List<SharedFile> files, String pin})>();
  final received = Completer<List<SharedFile>>();
  final senderPin = Completer<String>();
  QuickShareSession? sender;
  QuickShareSession? receiver;

  static Future<_TestTransfer> create() async {
    final root = await Directory.systemTemp.createTemp('nadago-test-');
    final destination = await Directory('${root.path}/received').create();
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final test = _TestTransfer(root, destination, server);
    server.listen((socket) {
      final session = test.receiver = QuickShareSession(socket);
      test.received.complete(
        session.receive(
          decide: (peer, files, pin) {
            test.offer.complete((peer: peer, files: files, pin: pin));
            return test.decision.future;
          },
          onProgress: (_) {},
          receiveDirectory: () async => destination,
        ),
      );
    });
    return test;
  }

  Future<File> fixture(String folder, List<int> bytes) async {
    final dir = await Directory('${root.path}/$folder').create();
    return File('${dir.path}/test.bin').writeAsBytes(bytes);
  }

  Future<void> send(List<File> files) async {
    final connection = await Socket.connect(server.address, server.port);
    final session = sender = QuickShareSession(connection);
    await session.send(
      local: QuickShareEndpoint('TEST', _identity),
      paths: files.map((file) => file.path).toList(),
      onPin: senderPin.complete,
      onProgress: (_) {},
    );
  }

  Future<void> dispose() async {
    await sender?.close();
    await receiver?.close();
    await server.close();
    await root.delete(recursive: true);
  }
}
