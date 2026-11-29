import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:file_selector/file_selector.dart';
// Keep compatibility with the Flutter versions used by downstream platforms.
// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path/path.dart' as p;

import 'device.dart';
import 'launch_files.dart';
import 'transfer/airdrop/airdrop_adapter.dart';
import 'transfer/bearer/platform_bearer.dart';
import 'transfer/capability_router.dart';
import 'transfer/composite_adapter.dart';
import 'transfer/huawei_share/huawei_share_adapter.dart';
import 'transfer/mta/mta_adapter.dart';
import 'transfer/quick_share/quick_share_adapter.dart';
import 'transfer/transfer_adapter.dart';
import 'transfer_controller.dart';

void main(List<String> arguments) => runApp(
  NadagoApp(launchArguments: Platform.isWindows ? arguments : const []),
);

class NadagoApp extends StatelessWidget {
  const NadagoApp({super.key, this.launchArguments = const []});

  final List<String> launchArguments;

  @override
  Widget build(BuildContext context) => MaterialApp(
    debugShowCheckedModeBanner: false,
    title: 'Nadago',
    theme: ThemeData(colorSchemeSeed: const Color(0xff005f55)),
    darkTheme: ThemeData(
      colorSchemeSeed: const Color(0xff64dacf),
      brightness: Brightness.dark,
    ),
    home: _TransferHome(launchArguments: launchArguments),
  );
}

enum _Page { home, send, receive }

const _avatars = [
  Icons.person_outline,
  Icons.face,
  Icons.pets,
  Icons.rocket_launch_outlined,
];

class _TransferHome extends StatefulWidget {
  const _TransferHome({required this.launchArguments});

  final List<String> launchArguments;
  @override
  State<_TransferHome> createState() => _TransferHomeState();
}

class _TransferHomeState extends State<_TransferHome> {
  static const _channel = MethodChannel('app.nadago/files');
  final _bearer = PlatformRadioBearer();
  final _router = CapabilityRouter();
  late final QuickShareAdapter _quickShareAdapter = QuickShareAdapter(
    bearer: _bearer,
  );
  late final HuaweiShareAdapter _huaweiAdapter = HuaweiShareAdapter(
    bearer: _bearer,
  );
  late final MtaAdapter _mtaAdapter = MtaAdapter(bearer: _bearer);
  late final AirDropAdapter _airDropAdapter = AirDropAdapter(bearer: _bearer);
  late final TransferController controller = TransferController(
    CompositeTransferAdapter([
      ProtocolRegistration(
        prefix: 'qs',
        label: 'Quick Share',
        defaultBearerLabel: 'Wi-Fi LAN',
        adapter: _quickShareAdapter,
      ),
      ProtocolRegistration(
        prefix: 'hw',
        label: '华为分享',
        defaultBearerLabel: 'CoAP / DFile',
        adapter: _huaweiAdapter,
      ),
      ProtocolRegistration(
        prefix: 'mta',
        label: '互传联盟',
        defaultBearerLabel: 'BLE + P2P',
        adapter: _mtaAdapter,
      ),
      ProtocolRegistration(
        prefix: 'ad',
        label: 'AirDrop / NAN',
        defaultBearerLabel: 'AWDL / Wi-Fi Aware',
        adapter: _airDropAdapter,
      ),
    ]),
    queryAvailableDiskBytes: () => _bearer.getAvailableDiskBytes(),
  );
  final files = <String>[];
  final _fileSizes = <String, int>{};
  final _expandedOffers = <String>{};
  final _pendingShared = <String>[];
  HostRadioCapabilities? _hostCaps;
  SmartRoutePlan? _routeHint;
  Map<String, Object?>? _activeP2pGroup;
  bool _readingShared = false;
  _Page page = _Page.home;
  bool importing = false;
  bool get hasNativeFiles =>
      Platform.isAndroid || Platform.isIOS || Platform.isMacOS || isHarmonyOS;

  @override
  void initState() {
    super.initState();
    unawaited(controller.loadProfile());
    unawaited(_refreshHostCapabilities());
    if (widget.launchArguments.isNotEmpty) unawaited(_readLaunchArguments());
    if (hasNativeFiles) {
      _channel.setMethodCallHandler((call) async {
        if (call.method == 'incoming') {
          await _handleIncomingBatch((call.arguments as List).cast<String>());
        }
        if (call.method == 'importError') controller.report('无法读取分享的文件。');
        if (call.method == 'shareInboxChanged') await _readShared();
      });
      unawaited(_readPending());
    }
  }

  Future<void> _refreshHostCapabilities() async {
    final caps = await _bearer.probeCapabilities();
    final hint = _router.recommend(
      local: caps,
      peer: const PeerEcosystemProfile(
        platform: 'harmony_os',
        supportsHuaweiShare: true,
        supportsQuickShare: true,
      ),
    );
    if (!mounted) return;
    setState(() {
      _hostCaps = caps;
      _routeHint = hint;
    });
  }

  Future<void> _handleIncomingBatch(List<String> incoming) async {
    if (!mounted || incoming.isEmpty) return;
    if (files.isEmpty || controller.sending) {
      _importPaths(incoming);
      return;
    }
    final action = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('收到新的待发送文件'),
        content: Text('当前已有 ${files.length} 个文件，是否追加新传入的 ${incoming.length} 个文件，或替换为新批次？'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('保持当前'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(context, 'replace'),
            child: const Text('替换为新批次'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, 'append'),
            child: const Text('追加'),
          ),
        ],
      ),
    );
    if (!mounted || action == null) return;
    if (action == 'replace') {
      files.clear();
      _fileSizes.clear();
    }
    _importPaths(incoming);
  }

  Future<void> _readLaunchArguments() async {
    final paths = await readLaunchFiles(widget.launchArguments);
    if (!mounted) return;
    if (paths.isNotEmpty) {
      _importPaths(paths);
    } else if (widget.launchArguments.first == sendFilesArgument) {
      controller.report('无法读取资源管理器传来的文件。');
    }
  }

  Future<void> _readPending() async {
    try {
      final paths = await _channel.invokeListMethod<String>('takeIncoming');
      if (paths != null && paths.isNotEmpty && mounted) _importPaths(paths);
      await _readShared();
    } on MissingPluginException {
      // System share ingress is not registered on this host.
    }
  }

  Future<void> _readShared() async {
    if (!Platform.isIOS || !mounted || _readingShared || files.length >= 50) {
      return;
    }
    _readingShared = true;
    try {
      if (_pendingShared.isEmpty) {
        final paths = await _channel.invokeListMethod<String>(
          'takeShared',
          50 - files.length,
        );
        _pendingShared.addAll(paths ?? const <String>[]);
      }
      if (!mounted || _pendingShared.isEmpty) return;
      final count = (50 - files.length).clamp(0, _pendingShared.length);
      if (count == 0) return;
      final paths = _pendingShared.sublist(0, count);
      _pendingShared.removeRange(0, count);
      _importPaths(paths);
    } on PlatformException {
      controller.report('无法读取分享的文件。');
    } finally {
      _readingShared = false;
    }
  }

  void _importPaths(List<String> paths) {
    if (!mounted) return;
    for (final path in paths) {
      if (!files.contains(path) && files.length < 50) {
        files.add(path);
        unawaited(_loadFileSize(path));
      }
    }
    _go(_Page.send);
  }

  Future<void> _loadFileSize(String path) async {
    try {
      final stat = await File(path).stat();
      if (!mounted) return;
      if (stat.type == FileSystemEntityType.file) {
        setState(() => _fileSizes[path] = stat.size);
      }
    } catch (_) {}
  }

  int get _totalSelectedBytes =>
      files.fold<int>(0, (sum, path) => sum + (_fileSizes[path] ?? 0));

  Future<void> _shareViaSystem() async {
    if (files.isEmpty) return;
    final opened = await _bearer.openSystemBridge(List.of(files));
    if (!opened && mounted) {
      controller.report('当前平台暂未提供系统分享直达入口，请从附近设备列表直接发送。');
    }
  }

  Future<void> _toggleOffRouterP2p() async {
    if (_activeP2pGroup != null) {
      await _bearer.removeTemporaryP2pGroup();
      if (mounted) {
        setState(() => _activeP2pGroup = null);
        controller.report('已关闭临时直连热点组。');
      }
      return;
    }
    final group = await _quickShareAdapter.startOffRouterP2pGroup();
    if (!mounted) return;
    if (group == null) {
      controller.report('当前设备不支持创建临时 Wi-Fi Direct 组，请使用个人热点或同局域网。');
      return;
    }
    setState(() => _activeP2pGroup = group);
    final ssid = (group['ssid'] as String?) ?? '';
    final pass = (group['passphrase'] as String?) ?? '';
    final goIp = (group['goIp'] as String?) ?? '192.168.49.1';
    controller.report('临时直连组已就绪：$ssid（密码 $pass，网关 $goIp）');
  }

  Future<void> _showSystemReceiveGuide() async {
    final guide = Platform.isIOS || Platform.isMacOS
        ? '在控制中心或设置中打开「隔空投送 → 所有人（10 分钟）」，免装发送端即可直接通过系统面板向本机投送。'
        : isHarmonyOS
        ? '下拉控制中心点开「华为分享」并选择「所有人可见（10 分钟）」，保持弹层开启以接收免装对端来件。'
        : Platform.isAndroid
        ? '在快捷设置中打开「Quick Share / 附近分享」并设为「所有人可见（10 分钟）」即可接收系统原生分享。'
        : '在系统「设置 → 就近共享」中开启「附近所有人」以接收系统原生分享。';
    await showDialog<void>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('使用系统原生接收'),
        content: Text(guide),
        actions: [
          FilledButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('知道了'),
          ),
        ],
      ),
    );
  }

  void _go(_Page next) {
    setState(() => page = next);
    if (next == _Page.send) {
      unawaited(controller.discover());
    } else {
      unawaited(controller.stopDiscovery());
    }
  }

  Future<void> _pick() async {
    setState(() => importing = true);
    try {
      final paths = isHarmonyOS
          ? await _channel.invokeListMethod<String>('pick') ?? const <String>[]
          : (await openFiles()).map((file) => file.path).toList();
      if (paths.isNotEmpty) _importPaths(paths);
    } catch (_) {
      controller.report('无法打开文件选择器。');
    } finally {
      if (mounted) setState(() => importing = false);
    }
  }

  Future<void> _addDirectedPeer() async {
    var ip = '';
    final entered = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('直连鸿蒙 / 热点设备'),
        content: TextField(
          autofocus: true,
          keyboardType: TextInputType.number,
          decoration: const InputDecoration(
            labelText: '对端局域网或热点 IPv4',
            hintText: '例如 192.168.43.1',
          ),
          onChanged: (value) => ip = value.trim(),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, ip),
            child: const Text('探测'),
          ),
        ],
      ),
    );
    if (entered != null && entered.isNotEmpty && mounted) {
      _huaweiAdapter.registerDirectedPeer(entered);
      controller.report('已向 $entered 发起定向 CoAP 5684 发现（免 Multicast 权限）。');
    }
  }

  Future<void> _editProfile() async {
    var name = controller.name;
    var choice = controller.avatar;
    final result = await showDialog<(String, int)>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, local) {
          final length = utf8.encode(name.trim()).length;
          return AlertDialog(
            title: const Text('本机资料'),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Wrap(
                  children: [
                    for (var i = 0; i < _avatars.length; i++)
                      IconButton(
                        tooltip: '头像 ${i + 1}',
                        isSelected: choice == i,
                        onPressed: () => local(() => choice = i),
                        icon: Icon(_avatars[i]),
                        selectedIcon: Icon(
                          _avatars[i],
                          color: Theme.of(context).colorScheme.primary,
                        ),
                      ),
                  ],
                ),
                TextFormField(
                  initialValue: name,
                  decoration: InputDecoration(
                    labelText: '附近设备看到的昵称',
                    counterText: '$length / $maxDeviceNameBytes 字节',
                  ),
                  onChanged: (value) => local(() => name = value),
                ),
              ],
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(context),
                child: const Text('取消'),
              ),
              FilledButton(
                onPressed: length == 0 || length > maxDeviceNameBytes
                    ? null
                    : () => Navigator.pop(context, (name, choice)),
                child: const Text('保存'),
              ),
            ],
          );
        },
      ),
    );
    if (result != null && mounted) {
      await controller.saveProfile(result.$1, result.$2);
    }
  }

  Future<void> _export(SharedFile file) async {
    final path = file.localPath;
    if (path == null) return;
    try {
      if (hasNativeFiles) {
        await _channel.invokeMethod<void>('export', {
          'path': path,
          'name': file.name,
          'type': file.mimeType,
        });
      } else {
        final target = await getSaveLocation(suggestedName: file.name);
        if (target != null) await File(path).copy(target.path);
      }
    } catch (_) {
      controller.report('无法保存该文件。');
    }
  }

  @override
  void dispose() {
    if (hasNativeFiles) _channel.setMethodCallHandler(null);
    unawaited(_bearer.dispose());
    controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: controller,
    builder: (context, _) => Scaffold(
      appBar: AppBar(
        title: Text(switch (page) {
          _Page.home => 'Nadago',
          _Page.send => '发送',
          _Page.receive => '接收',
        }),
        leading: page == _Page.home
            ? null
            : IconButton(
                tooltip: '首页',
                icon: const Icon(Icons.arrow_back_rounded),
                onPressed: () => _go(_Page.home),
              ),
        actions: [
          if (page != _Page.receive && controller.offers.isNotEmpty)
            TextButton(
              onPressed: () => _go(_Page.receive),
              child: Text('${controller.offers.length} 个来件'),
            ),
        ],
      ),
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 600),
            child: ListView(
              padding: const EdgeInsets.fromLTRB(24, 16, 24, 32),
              children: [
                if (controller.message case final message?)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 12),
                    child: Text(message),
                  ),
                ...switch (page) {
                  _Page.home => _home(context),
                  _Page.send => _send(context),
                  _Page.receive => _receive(context),
                },
              ],
            ),
          ),
        ),
      ),
    ),
  );

  List<Widget> _home(BuildContext context) => [
    const SizedBox(height: 24),
    Text('附近文件互传', style: Theme.of(context).textTheme.headlineMedium),
    const SizedBox(height: 8),
    const Text(
      '离线跨生态直传：支持 Quick Share、华为分享、互传联盟、AirDrop/AWDL 与 Wi-Fi Aware。',
    ),
    const SizedBox(height: 28),
    FilledButton.icon(
      key: const Key('open-send'),
      icon: const Icon(Icons.arrow_upward_rounded),
      onPressed: () => _go(_Page.send),
      label: const Padding(
        padding: EdgeInsets.symmetric(vertical: 16),
        child: Text('发送'),
      ),
    ),
    const SizedBox(height: 12),
    FilledButton.tonalIcon(
      key: const Key('open-receive'),
      icon: const Icon(Icons.arrow_downward_rounded),
      onPressed: () => _go(_Page.receive),
      label: const Padding(
        padding: EdgeInsets.symmetric(vertical: 16),
        child: Text('接收'),
      ),
    ),
  ];

  List<Widget> _send(BuildContext context) => [
    Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        OutlinedButton.icon(
          icon: const Icon(Icons.attach_file_rounded),
          onPressed: importing || controller.sending ? null : _pick,
          label: Text(files.isEmpty ? '选择文件' : '添加文件'),
        ),
        if (files.isNotEmpty &&
            (Platform.isAndroid || Platform.isMacOS))
          OutlinedButton.icon(
            icon: const Icon(Icons.ios_share_rounded),
            onPressed: controller.sending ? null : _shareViaSystem,
            label: const Text('通过系统分享'),
          ),
      ],
    ),
    if (files.isNotEmpty)
      Padding(
        padding: const EdgeInsets.only(top: 8, bottom: 4),
        child: Text(
          '已选 ${files.length} 个文件 · 共 ${_size(_totalSelectedBytes)}',
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ),
    for (final path in files)
      ListTile(
        dense: true,
        leading: const Icon(Icons.description_outlined),
        title: Text(
          p.basename(path),
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
        subtitle: _fileSizes.containsKey(path)
            ? Text(_size(_fileSizes[path]!))
            : null,
        trailing: IconButton(
          tooltip: '移除文件',
          onPressed: controller.sending
              ? null
              : () {
                  setState(() {
                    files.remove(path);
                    _fileSizes.remove(path);
                  });
                  unawaited(_readShared());
                },
          icon: const Icon(Icons.close),
        ),
      ),
    const SizedBox(height: 16),
    Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Text('附近设备', style: Theme.of(context).textTheme.titleLarge),
        Wrap(
          spacing: 4,
          children: [
            if (_hostCaps?.hasWifiDirectGo == true)
              TextButton.icon(
                onPressed: controller.sending ? null : _toggleOffRouterP2p,
                icon: Icon(
                  _activeP2pGroup != null
                      ? Icons.portable_wifi_off_rounded
                      : Icons.wifi_protected_setup_rounded,
                  size: 18,
                ),
                label: Text(_activeP2pGroup != null ? '关闭直连组' : '临时直连'),
              ),
            TextButton.icon(
              onPressed: controller.sending ? null : _addDirectedPeer,
              icon: const Icon(Icons.wifi_tethering_rounded, size: 18),
              label: const Text('定向 / 热点探测'),
            ),
          ],
        ),
      ],
    ),
    if (_routeHint case final hint? when hint.rationale.isNotEmpty)
      Padding(
        padding: const EdgeInsets.only(bottom: 4),
        child: Text(
          '当前策略：${hint.rationale}',
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ),
    if (controller.devices.isEmpty)
      const Padding(
        padding: EdgeInsets.symmetric(vertical: 12),
        child: Text('请让对方开启 Quick Share、华为分享、互传或隔空投送（所有人可见）。'),
      ),
    for (final device in controller.devices.values)
      ListTile(
        leading: Icon(switch (device.type) {
          DeviceType.phone => Icons.smartphone,
          DeviceType.tablet => Icons.tablet,
          DeviceType.computer => Icons.computer,
          DeviceType.unknown => Icons.devices_other,
        }),
        title: Text(device.name),
        subtitle: Text(
          [
            _deviceLabel(device.type),
            if (device.protocolLabel != null) device.protocolLabel!,
            if (device.bearerLabel != null) device.bearerLabel!,
          ].join(' · '),
        ),
        onTap: () => controller.select(device.id),
        trailing: controller.selected.contains(device.id)
            ? TextButton(
                onPressed: () => controller.moveUp(device.id),
                child: Text('${controller.selected.indexOf(device.id) + 1}  ↑'),
              )
            : const Icon(Icons.add_circle_outline_rounded),
      ),
    const SizedBox(height: 12),
    if (!controller.sending)
      FilledButton.icon(
        onPressed: files.isEmpty || controller.selected.isEmpty
            ? null
            : () => controller.send(List.of(files)),
        icon: const Icon(Icons.send_rounded),
        label: Text(
          controller.selected.isEmpty
              ? '发送'
              : '发送给 ${controller.selected.length} 台设备',
        ),
      ),
    for (final job in controller.jobs)
      ListTile(
        title: Text(job.device.name),
        subtitle: Text(switch (job.status) {
          SendStatus.queued => '排队中',
          SendStatus.connecting =>
            job.pin == null ? '连接中' : '等待对方确认 · 核对码 ${job.pin}',
          SendStatus.sending => '发送中 · ${(job.progress * 100).round()}%',
          SendStatus.finished => '已发送',
          SendStatus.failed => '发送未完成',
          SendStatus.skipped => '已跳过',
        }),
        trailing:
            !controller.sending &&
                (job.status == SendStatus.failed ||
                    job.status == SendStatus.skipped) &&
                files.isNotEmpty
            ? TextButton(
                key: Key('retry-${job.device.id}'),
                onPressed: () => controller.retryJob(job.id, List.of(files)),
                child: const Text('重试'),
              )
            : null,
      ),
    if (controller.sending)
      Wrap(
        spacing: 12,
        children: [
          TextButton(
            onPressed: controller.skipCurrent,
            child: const Text('跳过当前设备'),
          ),
          TextButton(
            onPressed: () => controller.skipCurrent(rest: true),
            child: const Text('取消余下发送'),
          ),
        ],
      ),
  ];

  List<Widget> _receive(BuildContext context) => [
    ListTile(
      leading: CircleAvatar(child: Icon(_avatars[controller.avatar])),
      contentPadding: EdgeInsets.zero,
      title: Text(controller.name),
      subtitle: Text(
        controller.broadcasting ? '附近设备可发现（多协议就绪）' : '等待开启接收',
      ),
      trailing: IconButton(
        tooltip: '编辑昵称和头像',
        icon: const Icon(Icons.edit_outlined),
        onPressed: _editProfile,
      ),
    ),
    const SizedBox(height: 12),
    Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        FilledButton.icon(
          key: const Key('toggle-receive'),
          onPressed: controller.changingVisibility
              ? null
              : controller.broadcasting
              ? controller.stopReceiving
              : controller.startReceiving,
          icon: Icon(
            controller.broadcasting
                ? Icons.stop_circle_outlined
                : Icons.radar_rounded,
          ),
          label: Text(controller.broadcasting ? '结束接收' : '开始接收'),
        ),
        OutlinedButton.icon(
          onPressed: _showSystemReceiveGuide,
          icon: const Icon(Icons.info_outline_rounded),
          label: const Text('用系统接收'),
        ),
      ],
    ),
    const SizedBox(height: 24),
    for (final entry in controller.offers.entries)
      _offer(context, entry.key, entry.value),
    if (controller.received.isNotEmpty)
      Text('已接收', style: Theme.of(context).textTheme.titleLarge),
    for (final file in controller.received)
      ListTile(
        leading: const Icon(Icons.check_circle_outline),
        title: Text(file.name),
        subtitle: Text(_size(file.size)),
        trailing: IconButton(
          tooltip: '保存或查看',
          onPressed: () => _export(file),
          icon: const Icon(Icons.download_rounded),
        ),
      ),
  ];

  Widget _offer(BuildContext context, String id, ReceiveOffer offer) {
    final active = controller.isReceiving(id);
    final expanded = _expandedOffers.contains(id);
    final total = offer.transfer.files.fold<int>(
      0,
      (sum, file) => sum + file.size,
    );
    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              offer.device.name,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            Text(
              '${_deviceLabel(offer.device.type)} · ${offer.transfer.files.length} 个文件 · ${_size(total)}',
            ),
            Text('核对码 ${offer.transfer.pin}（确认与发送方一致）'),
            TextButton(
              onPressed: () => setState(() {
                if (!_expandedOffers.remove(id)) _expandedOffers.add(id);
              }),
              child: Text(expanded ? '收起文件明细' : '查看文件明细'),
            ),
            if (expanded)
              for (final file in offer.transfer.files)
                Text('${file.name} · ${file.mimeType} · ${_size(file.size)}'),
            if (active)
              LinearProgressIndicator(value: offer.progress.clamp(0, 1)),
            OverflowBar(
              alignment: MainAxisAlignment.end,
              children: [
                TextButton(
                  onPressed: () => controller.reject(id),
                  child: Text(active ? '取消' : '拒绝'),
                ),
                if (!offer.approved)
                  FilledButton(
                    onPressed: () => controller.approve(id),
                    child: const Text('接收'),
                  )
                else if (!active)
                  const Text('等待传输'),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

String _deviceLabel(DeviceType type) => switch (type) {
  DeviceType.phone => '手机',
  DeviceType.tablet => '平板',
  DeviceType.computer => '电脑',
  DeviceType.unknown => '附近设备',
};

String _size(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KiB';
  return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MiB';
}
