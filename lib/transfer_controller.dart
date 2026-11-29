import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:uuid/uuid.dart';

import 'device.dart';
import 'transfer/transfer_adapter.dart';

enum SendStatus { queued, connecting, sending, finished, failed, skipped }

class SendJob {
  SendJob(this.device);
  final SharePeer device;
  final id = const Uuid().v4();
  final result = Completer<TransferOutcome>();
  SendStatus status = SendStatus.queued;
  double progress = 0;
  String? pin;
  Timer? idle;
  bool skip = false;
}

class ReceiveOffer {
  ReceiveOffer(this.transfer);
  final IncomingOffer transfer;
  SharePeer get device => transfer.peer;
  Timer? expiry;
  bool approved = false;
  double progress = 0;
}

/// Owns ordering and view state. The adapter handles the wire protocol and
/// emits results; it never chooses a target or accepts a request on its own.
class TransferController extends ChangeNotifier {
  TransferController(
    this._adapter, {
    int? Function()? availableDiskBytes,
    Future<int?> Function()? queryAvailableDiskBytes,
  }) : _availableDiskBytes = availableDiskBytes,
       _queryAvailableDiskBytes = queryAvailableDiskBytes {
    _events = _adapter.events.listen(_onEvent);
  }

  final TransferAdapter _adapter;
  final int? Function()? _availableDiskBytes;
  final Future<int?> Function()? _queryAvailableDiskBytes;
  int? _cachedDiskBytes;
  late final StreamSubscription<TransferEvent> _events;
  final devices = <String, SharePeer>{};
  final selected = <String>[];
  final jobs = <SendJob>[];
  final offers = <String, ReceiveOffer>{};
  final received = <SharedFile>[];
  final _approved = <String>[];
  String? _activeReceive;
  SendJob? _activeSend;
  Timer? _visibilityExpiry;
  bool _stopQueue = false;
  bool _closed = false;
  String name = defaultDeviceName;
  int avatar = 0;
  bool discovering = false;
  bool broadcasting = false;
  bool changingVisibility = false;
  bool sending = false;
  String? message;

  DeviceIdentity get _identity => DeviceIdentity(name, localDeviceType);

  Future<void> loadProfile() async {
    try {
      name = await getDeviceName();
      final prefs = await SharedPreferences.getInstance();
      avatar = (prefs.getInt('avatar') ?? 0).clamp(0, 3);
      final seen = received.map((file) => file.localPath).toSet();
      for (final item in prefs.getStringList('received-files') ?? <String>[]) {
        try {
          final data = jsonDecode(item) as Map<String, dynamic>;
          final path = data['path'] as String;
          if (await File(path).exists() && seen.add(path)) {
            received.add(
              SharedFile(
                name: data['name'] as String,
                size: data['size'] as int,
                mimeType: data['mime'] as String,
                localPath: path,
              ),
            );
          }
        } catch (_) {
          // A stale or corrupted entry should not hide the remaining files.
        }
      }
    } catch (_) {
      report('无法读取本机资料。');
    }
    _update();
  }

  Future<void> saveProfile(String newName, int newAvatar) async {
    try {
      await setDeviceName(newName);
      await (await SharedPreferences.getInstance()).setInt('avatar', newAvatar);
      name = newName.trim();
      avatar = newAvatar;
      if (broadcasting) {
        await stopReceiving();
        await startReceiving();
      }
    } catch (_) {
      report('无法保存本机资料。');
    }
    _update();
  }

  Future<void> discover() async {
    if (discovering) return;
    discovering = true;
    message = null;
    _update();
    try {
      await _adapter.startDiscovery();
    } catch (_) {
      discovering = false;
      report('无法搜索设备，请检查本地网络权限。');
    }
  }

  Future<void> stopDiscovery() async {
    if (!discovering || sending) return;
    discovering = false;
    devices.clear();
    selected.clear();
    _update();
    try {
      await _adapter.stopDiscovery();
    } catch (_) {
      report('无法停止设备搜索。');
    }
  }

  void select(String id) {
    if (sending || !devices.containsKey(id)) return;
    if (!selected.remove(id)) selected.add(id);
    _update();
  }

  void moveUp(String id) {
    if (sending) return;
    final index = selected.indexOf(id);
    if (index <= 0) return;
    selected.removeAt(index);
    selected.insert(index - 1, id);
    _update();
  }

  Future<void> send(List<String> files) async {
    if (sending || files.isEmpty || selected.isEmpty) return;
    final targets = selected.map((id) => devices[id]).nonNulls.toList();
    if (targets.isEmpty) return;
    jobs
      ..clear()
      ..addAll(targets.map(SendJob.new));
    sending = true;
    _stopQueue = false;
    message = null;
    _update();
    try {
      for (final job in jobs) {
        if (_stopQueue || _closed) {
          job.status = SendStatus.skipped;
          continue;
        }
        _activeSend = job;
        job.status = SendStatus.connecting;
        _restartSendTimer(job);
        _update();
        unawaited(
          _adapter
              .send(job.id, job.device.id, _identity, files)
              .catchError(
                (Object _) => _finishSend(job, TransferOutcome.failed),
              ),
        );
        final outcome = await job.result.future;
        job.status = job.skip
            ? SendStatus.skipped
            : outcome == TransferOutcome.complete
            ? SendStatus.finished
            : SendStatus.failed;
        job.idle?.cancel();
        _activeSend = null;
        _update();
      }
    } finally {
      _activeSend = null;
      sending = false;
      _update();
    }
  }

  void _finishSend(SendJob job, TransferOutcome result) {
    if (!job.result.isCompleted) job.result.complete(result);
  }

  void _restartSendTimer(SendJob job) {
    job.idle?.cancel();
    job.idle = Timer(const Duration(seconds: 75), () async {
      try {
        await _adapter.cancel(job.id);
      } finally {
        _finishSend(job, TransferOutcome.timedOut);
      }
    });
  }

  Future<void> skipCurrent({bool rest = false}) async {
    if (rest) _stopQueue = true;
    final job = _activeSend;
    if (job == null || job.result.isCompleted) return;
    job.skip = true;
    try {
      await _adapter.cancel(job.id);
    } finally {
      _finishSend(job, TransferOutcome.cancelled);
    }
  }

  /// Retry a single failed or skipped send job after queue completion (发送队列规格).
  Future<void> retryJob(String jobId, List<String> files) async {
    if (sending || files.isEmpty) return;
    final index = jobs.indexWhere((j) => j.id == jobId);
    if (index < 0) return;
    final old = jobs[index];
    if (old.status != SendStatus.failed && old.status != SendStatus.skipped) {
      return;
    }
    final fresh = SendJob(old.device);
    jobs[index] = fresh;
    sending = true;
    _stopQueue = false;
    message = null;
    _activeSend = fresh;
    fresh.status = SendStatus.connecting;
    _restartSendTimer(fresh);
    _update();
    try {
      unawaited(
        _adapter
            .send(fresh.id, fresh.device.id, _identity, files)
            .catchError(
              (Object _) => _finishSend(fresh, TransferOutcome.failed),
            ),
      );
      final outcome = await fresh.result.future;
      fresh.status = fresh.skip
          ? SendStatus.skipped
          : outcome == TransferOutcome.complete
          ? SendStatus.finished
          : SendStatus.failed;
      fresh.idle?.cancel();
    } finally {
      _activeSend = null;
      sending = false;
      _update();
    }
  }

  Future<void> startReceiving() async {
    if (changingVisibility || broadcasting) return;
    changingVisibility = true;
    message = null;
    _update();
    try {
      await _adapter.startReceiving(_identity);
      broadcasting = true;
      unawaited(refreshAvailableDiskBytes());
      _visibilityExpiry = Timer(const Duration(minutes: 10), stopReceiving);
    } catch (error) {
      if (kDebugMode) debugPrint('Local receiver registration failed: $error');
      report('无法开启接收，请检查本地网络权限。');
    } finally {
      changingVisibility = false;
      _update();
    }
  }

  Future<void> stopReceiving() async {
    if (changingVisibility || !broadcasting) return;
    changingVisibility = true;
    _visibilityExpiry?.cancel();
    broadcasting = false;
    try {
      await _adapter.stopReceiving();
    } catch (_) {
      report('关闭接收时遇到网络错误。');
    } finally {
      changingVisibility = false;
      for (final id in offers.keys.toList()) {
        if (id != _activeReceive && !_approved.contains(id)) {
          await reject(id);
        }
      }
      _update();
    }
  }

  bool isReceiving(String id) => id == _activeReceive;

  Future<void> refreshAvailableDiskBytes() async {
    final query = _queryAvailableDiskBytes;
    if (query == null) return;
    try {
      final bytes = await query();
      if (bytes != null) _cachedDiskBytes = bytes;
    } catch (_) {}
  }

  bool _hasSufficientSpace(ReceiveOffer offer) {
    final avail = _availableDiskBytes?.call() ?? _cachedDiskBytes;
    if (avail == null) return true;
    final needed = offer.transfer.files.fold<int>(0, (sum, f) => sum + f.size);
    return avail >= needed;
  }

  void approve(String id) {
    final offer = offers[id];
    if (offer == null || offer.approved) return;
    if (!_hasSufficientSpace(offer)) {
      report('本机剩余存储空间不足，无法接收该批次文件。');
      unawaited(reject(id));
      return;
    }
    offer.approved = true;
    _approved.add(id);
    _startNextReceive();
    _update();
  }

  void _startNextReceive() {
    while (_activeReceive == null && _approved.isNotEmpty) {
      final id = _approved.removeAt(0);
      final offer = offers[id];
      if (offer == null) continue;
      if (!_hasSufficientSpace(offer)) {
        report('本机剩余存储空间不足，无法接收该批次文件。');
        _adapter.respond(id, false);
        offers.remove(id)?.expiry?.cancel();
        continue;
      }
      if (_adapter.respond(id, true)) {
        offer.expiry?.cancel();
        _activeReceive = id;
      } else {
        offers.remove(id)?.expiry?.cancel();
      }
    }
  }

  Future<void> reject(String id) async {
    if (_activeReceive == id) {
      await _adapter.cancel(id);
    } else {
      _adapter.respond(id, false);
      offers.remove(id)?.expiry?.cancel();
      _approved.remove(id);
    }
    _update();
  }

  void report(String value) {
    message = value;
    _update();
  }

  void _onEvent(TransferEvent event) {
    switch (event) {
      case PeerFound(:final peer):
        if (discovering) devices[peer.id] = peer;
      case PeerLost(:final deviceId):
        devices.remove(deviceId);
        selected.remove(deviceId);
      case IncomingOffer(:final id):
        if ((!broadcasting && !changingVisibility) || offers.length >= 8) {
          _adapter.respond(id, false);
        } else {
          unawaited(refreshAvailableDiskBytes());
          offers[id] = ReceiveOffer(event)
            ..expiry = Timer(const Duration(seconds: 60), () => reject(id));
        }
      case PinReady(:final id, :final pin):
        if (_activeSend case final job? when job.id == id) job.pin = pin;
      case TransferProgress(:final id, :final fraction):
        if (_activeSend case final job? when job.id == id) {
          job.status = SendStatus.sending;
          job.progress = fraction;
          _restartSendTimer(job);
        }
        if (offers[id] case final offer?) offer.progress = fraction;
      case TransferFinished(:final id, :final outcome, :final files):
        if (_activeSend case final job? when job.id == id) {
          _finishSend(job, outcome);
        } else {
          final offer = offers.remove(id);
          offer?.expiry?.cancel();
          _approved.remove(id);
          if (_activeReceive == id) {
            _activeReceive = null;
            if (outcome == TransferOutcome.complete) {
              received.insertAll(0, files);
              unawaited(_saveReceivedFiles());
            } else if (offer != null) {
              message = '来自 ${offer.device.name} 的接收已中断。';
            }
            _startNextReceive();
          }
        }
      case ReceivingStopped():
        broadcasting = false;
        _visibilityExpiry?.cancel();
        message = '本地网络已中断，请重新开启接收。';
    }
    _update();
  }

  Future<void> _saveReceivedFiles() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setStringList('received-files', [
        for (final file in received)
          jsonEncode({
            'name': file.name,
            'size': file.size,
            'mime': file.mimeType,
            'path': file.localPath,
          }),
      ]);
    } catch (_) {
      report('文件已接收，历史记录保存失败。');
    }
  }

  void _update() {
    if (!_closed) notifyListeners();
  }

  @override
  void dispose() {
    _closed = true;
    _visibilityExpiry?.cancel();
    _activeSend?.idle?.cancel();
    if (_activeSend case final job?) {
      _finishSend(job, TransferOutcome.cancelled);
    }
    for (final offer in offers.values) {
      offer.expiry?.cancel();
    }
    unawaited(_events.cancel());
    unawaited(_adapter.dispose().catchError((Object _) {}));
    super.dispose();
  }
}
