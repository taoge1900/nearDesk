import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:flutter/material.dart';
import 'package:flutter/material.dart' as material;
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/desk_tokens.dart';
import 'package:flutter_hbb/common/widgets/chat_page.dart';
import 'package:flutter_hbb/models/chat_model.dart';
import 'package:flutter_hbb/models/cm_file_model.dart';
import 'package:flutter_hbb/models/connection_path.dart';
import 'package:flutter_hbb/models/file_model.dart' show JobState;
import 'package:flutter_hbb/models/folder_sync_model.dart' show SyncTarget;
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/quick_transfer_model.dart';
import 'package:flutter_hbb/models/server_model.dart';
import 'package:flutter_hbb/models/workspace_connections.dart';
import 'package:get/get.dart';
import 'package:path/path.dart' as path;

import 'connection_map.dart';
import 'connection_art.dart';
import '../widgets/ipv6_advice.dart';
import 'contact_list_actions.dart';
import 'session_widgets.dart'
    show FileTransferLogPage, PrivilegeBoard, checkSessionClick;
import 'workspace_data.dart';

class WorkspaceSessions extends StatelessWidget {
  final List<Client> clients;
  final List<WorkspaceHost> hosts;
  final Iterable<SyncTarget> folderPeers;
  final String localId;
  final bool localReady, allowApproval;
  final VoidCallback? onNew, onLocal, onSaved;
  final void Function(WorkspaceHost, ContactListAction)? onAction;
  final Future<void> Function(Client)? onViewOnly;
  final CmFileModel? fileModel;
  final WorkspaceConnections? connections;
  const WorkspaceSessions(
      {required this.clients,
      required this.hosts,
      this.folderPeers = const [],
      this.localId = '',
      this.localReady = false,
      this.onNew,
      this.onSaved,
      this.onLocal,
      this.onAction,
      this.onViewOnly,
      this.allowApproval = false,
      this.connections,
      this.fileModel,
      super.key});

  String _hostname(Client client) {
    final id = client.peerId;
    final reported = SyncTarget.validHostname(id, client.hostname);
    if (reported.isNotEmpty) return reported;
    final contact = hosts.where((h) => h.id == id).firstOrNull;
    final saved = SyncTarget.validHostname(id, contact?.hostname);
    if (saved.isNotEmpty) return saved;
    final shared =
        folderPeers.where((t) => t.peer == id && t.hostname.isNotEmpty);
    final first = shared.firstOrNull?.hostname ?? '';
    return shared.every((t) => t.hostname.toLowerCase() == first.toLowerCase())
        ? SyncTarget.validHostname(id, first)
        : '';
  }

  @override
  Widget build(BuildContext context) {
    final p = DeskPalette.of(context);
    final outgoing = connections ?? WorkspaceConnections.instance;
    final transfers = QuickTransferManager.instance;
    final totals = _SessionCounts();
    final byPeer = <String, List<Client>>{};
    for (final c in clients) {
      (byPeer[c.peerId] ??= []).add(c);
      if (c.disconnected) {
        totals.ended++;
      } else if (!c.authorized) {
        totals.pending++;
      } else {
        totals.add(
            desktop: c.type_() == ClientType.remote,
            file: c.isFileTransfer,
            sync: c.isFolderSync);
      }
    }
    final left = <ConnectionNode>[];
    for (final entry in byPeer.entries) {
      final group = entry.value;
      final active = group.where((c) => !c.disconnected && c.authorized);
      final live = active.isNotEmpty;
      final waiting = group.any((c) => !c.disconnected && !c.authorized);
      final filesOnly = live && active.every((c) => c.isFileTransfer);
      final compact =
          filesOnly && !waiting && !group.any((c) => c.disconnected);
      final host = group
          .map(_hostname)
          .firstWhere((s) => s.isNotEmpty, orElse: () => '主机名未知');
      left.add((
        line: filesOnly
            ? ConnectionLine.fileLink(
                transfer: active.any((c) => !c.isFolderSync),
                sync: active.any((c) => c.isFolderSync))
            : live
                ? ConnectionLine.live
                : waiting
                    ? ConnectionLine.waiting
                    : ConnectionLine.none,
        child: _Peer(
            key: ValueKey('in-${entry.key}'),
            name: host,
            id: entry.key,
            pending: waiting,
            compact: compact,
            status: live
                ? '已连接'
                : waiting
                    ? ''
                    : '已结束',
            children: [
              for (final c in _orderedSessions(group,
                  (c) => c.type_() == ClientType.remote, (c) => c.isFolderSync))
                _Incoming(
                    compact: compact && group.length == 1,
                    key: ObjectKey(c),
                    client: c,
                    hostname: host,
                    fileModel: fileModel,
                    allowApproval: allowApproval,
                    onViewOnly: onViewOnly)
            ])
      ));
    }
    if (left.isEmpty) {
      left.add((
        line: ConnectionLine.none,
        child: Column(children: [
          Icon(Icons.shield_outlined, color: p.muted, size: 30),
          const SizedBox(height: 10),
          Text('当前没有电脑连接本机',
              textAlign: TextAlign.center,
              style: TextStyle(color: p.muted, fontSize: 13)),
          if (onLocal != null)
            TextButton(onPressed: onLocal, child: const Text('本机访问设置')),
        ])
      ));
    }
    final control = clients
        .where((c) =>
            !c.disconnected &&
            c.authorized &&
            c.type_() == ClientType.remote &&
            c.keyboard)
        .toList();
    final viewing = clients.where((c) =>
        !c.disconnected && c.authorized && c.type_() == ClientType.remote);
    String names(Iterable<Client> list) => list
        .map((c) => _hostname(c).isEmpty ? c.peerId : _hostname(c))
        .toSet()
        .join('、');
    final safety = control.isNotEmpty
        ? '${names(control)} 可控制本机键鼠。'
        : viewing.isNotEmpty
            ? '${names(viewing)}可以查看屏幕。无人可控制本机。'
            : '当前无人通过远程桌面访问本机';
    return ColoredBox(
        color: p.background,
        child:
            Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Container(
              constraints: const BoxConstraints(minHeight: 56),
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
              decoration: BoxDecoration(
                  color: p.surface,
                  border: Border(bottom: BorderSide(color: p.border))),
              child: Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  runAlignment: WrapAlignment.center,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 18,
                  runSpacing: 8,
                  children: [
                    FittedBox(
                        fit: BoxFit.scaleDown,
                        child: Row(mainAxisSize: MainAxisSize.min, children: [
                          Text('nearDesk',
                              style: TextStyle(
                                  color: p.text,
                                  fontSize: 21,
                                  fontWeight: FontWeight.w700,
                                  letterSpacing: -.8)),
                          Container(
                              width: 1,
                              height: 23,
                              color: p.outline,
                              margin:
                                  const EdgeInsets.symmetric(horizontal: 18)),
                          Text('连接概览',
                              style: TextStyle(
                                  color: p.text,
                                  fontSize: 15,
                                  fontWeight: FontWeight.bold)),
                        ])),
                    Wrap(
                        spacing: 14,
                        runSpacing: 5,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          Row(mainAxisSize: MainAxisSize.min, children: [
                            _legend(context, ConnectionGlyph.connected, '已连接'),
                            const SizedBox(width: 14),
                            _legend(context, ConnectionGlyph.pending,
                                totals.pending > 0 ? '等待允许' : '等待连接'),
                          ]),
                          Row(mainAxisSize: MainAxisSize.min, children: [
                            _legend(context, ConnectionGlyph.folder, '文件传输'),
                            const SizedBox(width: 14),
                            _legend(context, ConnectionGlyph.sync, '文件同步'),
                          ]),
                        ]),
                  ])),
          Expanded(child: LayoutBuilder(builder: (context, bounds) {
            final narrow = bounds.maxWidth < 700;
            return SingleChildScrollView(
                key: const PageStorageKey('connection-map'),
                padding: EdgeInsets.all(narrow ? 12 : 20),
                child: Center(
                    child: ConstrainedBox(
                        constraints: BoxConstraints(
                            maxWidth: 1320,
                            minHeight: narrow
                                ? 0
                                : (bounds.maxHeight - 40)
                                    .clamp(0, 480)
                                    .toDouble()),
                        child: ListenableBuilder(
                            listenable: Listenable.merge([outgoing, transfers]),
                            builder: (context, _) {
                              final right = _outgoing(
                                  context, outgoing.sessions, transfers.items);
                              return ConnectionMap(
                                  live: p.wire,
                                  muted: p.muted,
                                  background: p.background,
                                  local: _local(context, narrow),
                                  left: [
                                    (
                                      line: ConnectionLine.none,
                                      child: _heading(
                                          context, '谁在访问我', totals.summary)
                                    ),
                                    ...left
                                  ],
                                  right: right);
                            }))));
          })),
          Container(
              padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 12),
              decoration: BoxDecoration(
                  color: p.surface,
                  border: Border(top: BorderSide(color: p.border))),
              child: Row(children: [
                ConnectionIcon(
                    control.isEmpty
                        ? ConnectionGlyph.guard
                        : ConnectionGlyph.pointer,
                    size: 20,
                    color: control.isEmpty ? p.success : p.amber),
                const SizedBox(width: 9),
                Expanded(
                    child: Text(safety,
                        style: TextStyle(color: p.body, fontSize: 13),
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis)),
                if (control.isNotEmpty && onViewOnly != null)
                  TextButton(
                      onPressed: () {
                        for (final c in control) {
                          _restrict(context, c, onViewOnly!);
                        }
                      },
                      child: const Text('收回控制权')),
              ])),
        ]));
  }

  Widget _legend(BuildContext context, ConnectionGlyph glyph, String label) {
    final p = DeskPalette.of(context);
    return Row(mainAxisSize: MainAxisSize.min, children: [
      ConnectionIcon(glyph,
          color: glyph == ConnectionGlyph.connected ? p.wire : p.muted,
          size: glyph == ConnectionGlyph.folder || glyph == ConnectionGlyph.sync
              ? 17
              : 30),
      const SizedBox(width: 8),
      Text(label, style: TextStyle(fontSize: 12, color: p.body))
    ]);
  }

  Widget _heading(BuildContext context, String title, [String summary = '']) {
    final p = DeskPalette.of(context);
    return Wrap(
        spacing: 10,
        runSpacing: 4,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          Text(title,
              style: TextStyle(
                  fontSize: 16, fontWeight: FontWeight.w700, color: p.text)),
          if (summary.isNotEmpty)
            Text(summary, style: TextStyle(fontSize: 12, color: p.muted))
        ]);
  }

  Widget _local(BuildContext context, bool narrow) {
    final p = DeskPalette.of(context);
    const ink = Color(0xffeff8ff);
    return Container(
        key: const ValueKey('map-local'),
        padding:
            EdgeInsets.symmetric(horizontal: 10, vertical: narrow ? 14 : 21),
        decoration: BoxDecoration(
            color: p.navy,
            border: Border.all(color: const Color(0xff466281)),
            borderRadius: BorderRadius.circular(16)),
        child: Wrap(
            direction: Axis.horizontal,
            alignment: WrapAlignment.center,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 16,
            runSpacing: 16,
            children: [
              if (!narrow)
                const ConnectionIcon(ConnectionGlyph.local,
                    color: ink, size: 70),
              Column(mainAxisSize: MainAxisSize.min, children: [
                Wrap(
                    alignment: WrapAlignment.center,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    spacing: 7,
                    children: [
                      Container(
                          width: 8,
                          height: 8,
                          decoration: BoxDecoration(
                              color: localReady ? p.cyan : Colors.white54,
                              shape: BoxShape.circle)),
                      Text(localReady ? '本机在线' : '本机未就绪',
                          style: const TextStyle(
                              color: ink,
                              fontSize: 17,
                              fontWeight: FontWeight.bold))
                    ]),
                if (localId.isNotEmpty)
                  Padding(
                      padding: const EdgeInsets.only(top: 4),
                      child: Tooltip(
                          message: '复制本机连接码',
                          child: InkWell(
                              onTap: () {
                                Clipboard.setData(ClipboardData(text: localId));
                                ScaffoldMessenger.of(context).showSnackBar(
                                    const SnackBar(
                                        content: Text('已复制本机连接码'),
                                        duration: Duration(seconds: 1)));
                              },
                              child: Text('ID ${_displayId(localId)}',
                                  textAlign: TextAlign.center,
                                  style: const TextStyle(
                                      fontFeatures: [
                                        FontFeature.tabularFigures()
                                      ],
                                      letterSpacing: .6,
                                      fontSize: 13,
                                      color: Color(0xffcedbec)))))),
              ]),
              if (onSaved != null)
                IconButton(
                    tooltip: '已保存连接',
                    onPressed: onSaved,
                    color: ink,
                    icon: const Icon(Icons.bookmarks_outlined)),
              if (onNew != null)
                FilledButton.icon(
                    onPressed: onNew,
                    icon: const Icon(Icons.add, size: 19),
                    label: const Text('新建连接'),
                    style: FilledButton.styleFrom(
                        backgroundColor: ink,
                        foregroundColor: p.navy,
                        padding: const EdgeInsets.symmetric(horizontal: 14),
                        minimumSize: const Size(100, 36),
                        tapTargetSize: MaterialTapTargetSize.shrinkWrap)),
            ]));
  }

  List<ConnectionNode> _outgoing(BuildContext context,
      Iterable<WorkspaceConnection> sessions, List<QuickTransferItem> items) {
    final p = DeskPalette.of(context);
    final groups = <String, List<WorkspaceConnection>>{};
    final totals = _SessionCounts();
    final sends = <String, List<QuickTransferItem>>{};
    for (final s in sessions) {
      (groups[s.peer] ??= []).add(s);
      if (s.connected) {
        totals.add(
            desktop: _isDesktop(s),
            file: s.fileSession,
            sync: s.kind == SessionKind.sync);
      }
    }
    for (final item in items) {
      if (item.done) continue;
      groups.putIfAbsent(item.peer, () => []);
      (sends[item.peer] ??= []).add(item);
    }
    // Quick sends to the same computer share one file session.
    for (final batch in sends.values) {
      if (batch.any((item) => item.jobId != null)) totals.files++;
    }
    final result = <ConnectionNode>[
      (
        line: ConnectionLine.none,
        child: _heading(
            context,
            groups.isEmpty && hosts.isNotEmpty ? '常用电脑' : '我在访问谁',
            totals.summary)
      )
    ];
    for (final entry in groups.entries) {
      final id = entry.key;
      final host = hosts.firstWhereOrNull((h) => h.id == id);
      final sending = sends[id] ?? const <QuickTransferItem>[];
      final active = entry.value.where((s) => s.connected);
      final quickSend = sending.any((s) => s.jobId != null);
      final connected = active.isNotEmpty || quickSend;
      final pending =
          entry.value.any((s) => s.phase != SessionPhase.interrupted) ||
              sending.isNotEmpty;
      final filesOnly = connected && active.every((s) => s.fileSession);
      final compact =
          filesOnly && entry.value.every((s) => s.fileSession && s.connected);
      final name = host?.name ?? id;
      final fileHost =
          compact && entry.value.length + sending.length == 1 ? name : null;
      result.add((
        line: filesOnly
            ? ConnectionLine.fileLink(
                transfer:
                    quickSend || active.any((s) => s.kind == SessionKind.files),
                sync: active.any((s) => s.kind == SessionKind.sync))
            : connected
                ? ConnectionLine.live
                : pending
                    ? ConnectionLine.waiting
                    : ConnectionLine.none,
        child: _Peer(
            key: ValueKey('out-$id'),
            name: name,
            compact: compact,
            id: id,
            pending: !connected && pending,
            platform: host?.platform ?? '',
            server: entry.value.isNotEmpty &&
                entry.value.every((s) =>
                    s.kind == SessionKind.terminal ||
                    s.kind == SessionKind.ssh),
            status: connected
                ? !quickSend &&
                        active.every((s) => s.direct && s.streamType.isEmpty)
                    ? '直连'
                    : '已连接'
                : pending
                    ? '连接中'
                    : '已中断',
            delay: entry.value
                .firstWhereOrNull((s) => s.connected && s.delay != null)
                ?.delay,
            children: [
              for (final s in _orderedSessions(
                  entry.value, _isDesktop, (s) => s.kind == SessionKind.sync))
                _SessionRow(
                    key: ValueKey((s.window, s.id)),
                    session: s,
                    fileHost: fileHost),
              for (final item in sending)
                _FileRow(
                    route: item.connectionPath,
                    host: fileHost,
                    detail:
                        '${item.paused ? "已暂停" : item.jobId == null ? "等待发送" : "发送"} ${item.name}',
                    progress: (item.totalBytes ?? 0) > 0
                        ? item.finishedBytes / item.totalBytes!
                        : null,
                    actions: [
                      _rowButton(
                          tooltip: item.paused ? '继续发送' : '暂停发送',
                          icon: item.paused
                              ? const Icon(Icons.play_arrow, size: 18)
                              : const ConnectionIcon(ConnectionGlyph.pause),
                          onPressed: () =>
                              QuickTransferManager.instance.togglePause(item))
                    ]),
            ])
      ));
    }
    if (groups.isNotEmpty) return result;
    final known = hosts
        .where((h) => h.id != localId && !groups.containsKey(h.id))
        .toList();
    int rank(WorkspaceHost h) =>
        (h.favorite ? 0 : 4) +
        (h.standbyTransport.isNotEmpty || h.online == true
            ? 0
            : h.online == null
                ? 1
                : 2);
    known.sort((a, b) => rank(a).compareTo(rank(b)));
    if (known.isNotEmpty) {
      for (final host in known.take(3)) {
        result.add((
          line: ConnectionLine.none,
          child: _Peer(
              key: ValueKey('known-${host.id}'),
              name: host.name,
              id: host.id,
              status: host.status,
              platform: host.platform,
              children: [if (onAction != null) _shortcuts(host)])
        ));
      }
    } else {
      result.add((
        line: ConnectionLine.none,
        child: Text('要访问其他电脑，请新建连接，或在「电脑」中选择联系人。',
            style: TextStyle(fontSize: 13, color: p.muted))
      ));
    }
    return result;
  }

  Widget _shortcuts(WorkspaceHost host) {
    final choices = [
      if (host.requiresVerification)
        (ContactListAction.verify, '验证连接')
      else ...[
        (ContactListAction.desktop, '桌面'),
        (ContactListAction.files, '文件'),
        (ContactListAction.terminal, '终端'),
      ],
      (ContactListAction.conversation, '聊天'),
    ];
    return Wrap(spacing: 4, runSpacing: 5, children: [
      for (final (action, label) in choices)
        TextButton(
            style: TextButton.styleFrom(
                minimumSize: const Size(42, 32),
                padding: const EdgeInsets.symmetric(horizontal: 8),
                tapTargetSize: MaterialTapTargetSize.shrinkWrap),
            onPressed: () => onAction!(host, action),
            child: Text(label, style: const TextStyle(fontSize: 13)))
    ]);
  }
}

String _displayId(String value) {
  final id = value.split('?').first;
  if (id.length != 9 || int.tryParse(id) == null) return id;
  return '${id.substring(0, 3)} ${id.substring(3, 6)} ${id.substring(6)}';
}

bool _isDesktop(WorkspaceConnection s) =>
    s.kind == SessionKind.desktop || s.kind == SessionKind.rdp;

Iterable<T> _orderedSessions<T>(
    List<T> sessions, bool Function(T) desktop, bool Function(T) sync) sync* {
  if (sessions.length < 2) {
    yield* sessions;
  } else {
    yield* sessions.where(desktop);
    yield* sessions.where((s) => !desktop(s) && !sync(s));
    yield* sessions.where(sync);
  }
}

class _SessionCounts {
  int desktops = 0, files = 0, syncs = 0, others = 0, pending = 0, ended = 0;

  void add({required bool desktop, required bool file, required bool sync}) {
    if (desktop) {
      desktops++;
    } else if (sync) {
      syncs++;
    } else if (file) {
      files++;
    } else {
      others++;
    }
  }

  String get summary => [
        if (desktops > 0) '桌面 $desktops',
        if (files > 0) '文件传输 $files',
        if (syncs > 0) '文件同步 $syncs',
        if (others > 0)
          desktops + files + syncs > 0 ? '其他 $others' : '$others 条已连接',
        if (pending > 0) '$pending 条待确认',
        if (ended > 0) '$ended 条已结束',
      ].join(' · ');
}

class _Peer extends StatelessWidget {
  final String name, id, platform, status;
  final bool pending, server, compact;
  final int? delay;
  final List<Widget> children;
  const _Peer(
      {required this.name,
      required this.id,
      required this.children,
      this.platform = '',
      this.pending = false,
      this.server = false,
      this.compact = false,
      this.status = '',
      this.delay,
      super.key});
  @override
  Widget build(BuildContext context) {
    final p = DeskPalette.of(context);
    final live = status == '直连' || status == '已连接';
    return Material(
        color: p.surface,
        borderRadius: BorderRadius.circular(13),
        child: CustomPaint(
            foregroundPainter: _Outline(pending ? p.muted : p.outline, pending),
            child: Padding(
                padding: compact
                    ? const EdgeInsets.symmetric(horizontal: 12, vertical: 8)
                    : const EdgeInsets.all(13),
                child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      if (compact && children.length > 1)
                        Tooltip(
                            message: '$name · ID ${_displayId(id)}',
                            child: Text(name,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                    fontSize: 13.5,
                                    fontWeight: FontWeight.w600,
                                    color: p.body)))
                      else if (!compact)
                        ConstrainedBox(
                            constraints: const BoxConstraints(minHeight: 39),
                            child: Row(children: [
                              ConnectionIcon(
                                  deviceGlyph(name,
                                      platform: platform, server: server),
                                  size: 36,
                                  color: p.text),
                              const SizedBox(width: 9),
                              Expanded(
                                  child: Tooltip(
                                      message: '$name · ID ${_displayId(id)}',
                                      child: Column(
                                          crossAxisAlignment:
                                              CrossAxisAlignment.start,
                                          children: [
                                            Text(name,
                                                maxLines: 2,
                                                overflow: TextOverflow.ellipsis,
                                                style: TextStyle(
                                                    color: p.text,
                                                    fontWeight: FontWeight.bold,
                                                    fontSize: 15,
                                                    height: 1.4)),
                                            if (pending && name != id)
                                              Text('ID ${_displayId(id)}',
                                                  style: TextStyle(
                                                      color: p.muted,
                                                      fontSize: 12,
                                                      letterSpacing: .6)),
                                          ]))),
                              if (status.isNotEmpty) ...[
                                const SizedBox(width: 5),
                                if (live) ...[
                                  ConnectionIcon(ConnectionGlyph.signal,
                                      color: p.success, size: 13),
                                  const SizedBox(width: 5)
                                ],
                                Text(status,
                                    style: TextStyle(
                                        color: live ? p.success : p.muted,
                                        fontSize: 12)),
                                if (delay != null)
                                  Text('  $delay ms',
                                      style: TextStyle(
                                          color: p.muted, fontSize: 12)),
                              ],
                            ])),
                      for (int i = 0; i < children.length; i++) ...[
                        if (pending && i == 0)
                          const SizedBox(height: 15)
                        else if (!compact || children.length > 1)
                          Divider(
                              height: compact ? 12 : 20,
                              thickness: 1,
                              color: p.border),
                        children[i],
                      ],
                    ]))));
  }
}

class _Outline extends CustomPainter {
  final Color color;
  final bool dashed;
  const _Outline(this.color, this.dashed);
  @override
  bool shouldRepaint(_Outline old) =>
      color != old.color || dashed != old.dashed;
  @override
  void paint(Canvas canvas, Size size) {
    final border = RRect.fromRectAndRadius(
        (Offset.zero & size).deflate(.75), const Radius.circular(13));
    final pen = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = dashed ? 1.5 : 1
      ..color = color;
    if (!dashed) {
      canvas.drawRRect(border, pen);
      return;
    }
    final metric = (Path()..addRRect(border)).computeMetrics().first;
    final dashes = Path();
    for (double x = 0; x < metric.length; x += 5) {
      dashes.addPath(metric.extractPath(x, x + 3), Offset.zero);
    }
    canvas.drawPath(dashes, pen);
  }
}

Widget _rowButton(
        {required String tooltip,
        required Widget icon,
        required VoidCallback onPressed}) =>
    IconButton(
        tooltip: tooltip,
        icon: icon,
        onPressed: onPressed,
        padding: EdgeInsets.zero,
        constraints: const BoxConstraints.tightFor(width: 28, height: 30));

/// An established file session needs only one row. On its own it also
/// carries the host name, so it never needs a second device header.
class _FileRow extends StatelessWidget {
  final String? host;
  final ConnectionPath? route;
  final bool sync;
  final String detail, hint;
  final double? progress;
  final VoidCallback? onTap;
  final List<Widget> actions;
  const _FileRow(
      {this.host,
      this.route,
      this.sync = false,
      this.detail = '',
      this.hint = '',
      this.progress,
      this.onTap,
      required this.actions});

  @override
  Widget build(BuildContext context) {
    final p = DeskPalette.of(context);
    final fraction = progress?.clamp(0.0, 1.0);
    final tip = [
      if (host != null) host!,
      if (route != null) route!.label,
      if (detail.isNotEmpty) detail,
      if (hint.isNotEmpty) hint
    ].join(' · ');
    return Column(children: [
      Row(children: [
        Expanded(
            child: Tooltip(
                message: tip,
                child: InkWell(
                    onTap: onTap,
                    child: ConstrainedBox(
                        constraints: const BoxConstraints(minHeight: 32),
                        child: LayoutBuilder(builder: (context, bounds) {
                          final tight =
                              bounds.maxWidth < (fraction == null ? 155 : 190);
                          final label = Text(
                              sync
                                  ? '文件同步'
                                  : host == null
                                      ? '文件传输'
                                      : _fileLabel(tight),
                              style: TextStyle(
                                  fontSize: 12.5,
                                  fontWeight: FontWeight.w500,
                                  color: p.muted));
                          return Row(children: [
                            ConnectionIcon(
                                sync
                                    ? ConnectionGlyph.sync
                                    : ConnectionGlyph.folder,
                                size: 19,
                                color: p.muted),
                            const SizedBox(width: 7),
                            Expanded(
                                child: Column(
                              mainAxisSize: MainAxisSize.min,
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Row(children: [
                                  if (host == null) label,
                                  Expanded(
                                      child: Padding(
                                          padding: EdgeInsets.only(
                                              left: host == null ? 8 : 0,
                                              right: 5),
                                          child: Text(host ?? detail,
                                              maxLines: 1,
                                              overflow: TextOverflow.ellipsis,
                                              style: TextStyle(
                                                  height: route == null
                                                      ? null
                                                      : 1.2,
                                                  fontSize:
                                                      host == null ? 12 : 13.5,
                                                  fontWeight: host == null
                                                      ? FontWeight.normal
                                                      : FontWeight.w600,
                                                  color: p.body)))),
                                ]),
                                if (route != null)
                                  Text(route!.label,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                          fontSize: 11.5,
                                          height: 1.2,
                                          color: p.muted)),
                              ],
                            )),
                            if (host != null && (fraction == null || !tight))
                              label,
                            if (fraction != null) ...[
                              const SizedBox(width: 5),
                              Text('${(fraction * 100).floor()}%',
                                  style: TextStyle(
                                      fontSize: 12,
                                      fontWeight: FontWeight.w600,
                                      color: p.success))
                            ],
                          ]);
                        }))))),
        ...actions,
      ]),
      if (fraction != null)
        LinearProgressIndicator(
            value: fraction,
            minHeight: 3,
            borderRadius: BorderRadius.circular(3),
            backgroundColor: p.border,
            color: p.wire),
    ]);
  }

  String _fileLabel(bool tight) {
    if (detail.isEmpty) return tight ? '文件' : '文件传输';
    if (detail.startsWith('已暂停')) return '已暂停';
    if (detail.startsWith('等待发送')) return '等待发送';
    if (detail.endsWith('项传输中')) return detail;
    if (progress == null) return '传输中';
    return '文件传输';
  }
}

class _SessionPath extends StatelessWidget {
  final ConnectionPath? path;
  final Widget child;
  final bool suggestIpv6;
  final LatencyComparison? comparison;
  const _SessionPath(
      {required this.path,
      required this.child,
      this.suggestIpv6 = false,
      this.comparison});

  @override
  Widget build(BuildContext context) {
    final route = path;
    if (route == null) return child;
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      child,
      Padding(
          padding: const EdgeInsets.only(left: 26, top: 2),
          child: Wrap(
              spacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(route.label,
                    style: TextStyle(
                        fontSize: 12, color: DeskPalette.of(context).muted)),
                if (route.family == 'IPv4')
                  Ipv6Advice(visible: suggestIpv6, comparison: comparison),
              ])),
    ]);
  }
}

class _SessionRow extends StatelessWidget {
  final WorkspaceConnection session;
  final String? fileHost;
  const _SessionRow({super.key, required this.session, this.fileHost});
  Future<void> _activate(BuildContext context, {bool close = false}) async {
    final ok = await session.activate(close: close);
    if (context.mounted && !ok) {
      ScaffoldMessenger.of(context)
          .showSnackBar(const SnackBar(content: Text('会话窗口不可用，请检查连接状态。')));
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = DeskPalette.of(context);
    final (title, short, glyph) = switch (session.kind) {
      SessionKind.files => ('文件传输', '文件', ConnectionGlyph.folder),
      SessionKind.sync => ('文件同步', '同步', ConnectionGlyph.sync),
      SessionKind.terminal => ('远程终端', '终端', ConnectionGlyph.terminal),
      SessionKind.ssh => ('SSH 终端', '终端', ConnectionGlyph.terminal),
      SessionKind.tunnel => ('端口转发', '转发', ConnectionGlyph.terminal),
      SessionKind.rdp => ('RDP 桌面', '桌面', ConnectionGlyph.screen),
      SessionKind.camera => ('摄像头', '视频', ConnectionGlyph.eye),
      SessionKind.desktop => ('远程桌面', '桌面', ConnectionGlyph.screen),
    };
    if (session.kind == SessionKind.sync) {
      return _FileRow(
          host: fileHost,
          route: session.path,
          sync: true,
          hint: title,
          actions: const []);
    }
    final state = switch (session.phase) {
      SessionPhase.connected => '',
      SessionPhase.connecting => '连接中',
      SessionPhase.verifying => '验证中',
      SessionPhase.retrying => '正在重连',
      SessionPhase.interrupted => '已中断'
    };
    Future<void> open() => _activate(context);
    if (session.kind == SessionKind.files && session.connected) {
      return _FileRow(
          host: fileHost,
          route: session.path,
          detail: session.transfer,
          hint: [
            if (fileHost != null) ...[
              'ID ${_displayId(session.peer)}',
              if (session.path == null) session.direct ? '直连' : '已连接',
              if (session.delay != null) '${session.delay} ms',
            ],
            '打开文件传输',
          ].join(' · '),
          progress: session.progress,
          onTap: open,
          actions: [
            if (session.transfer.isNotEmpty)
              _rowButton(
                  tooltip: '打开文件传输',
                  onPressed: open,
                  icon: const Icon(Icons.open_in_new, size: 16))
            else
              _action(context, '断开', () => _activate(context, close: true),
                  quiet: true),
          ]);
    }
    return _SessionPath(
        path: session.path,
        suggestIpv6: session.suggestIpv6,
        comparison: session.comparison,
        child: Row(children: [
          Expanded(
              child: Tooltip(
                  message: '打开$title',
                  child: InkWell(
                      onTap: open,
                      child: Padding(
                          padding: const EdgeInsets.symmetric(vertical: 6),
                          child: Row(children: [
                            ConnectionIcon(glyph,
                                size: 18,
                                color:
                                    _isDesktop(session) ? p.success : p.muted),
                            const SizedBox(width: 7),
                            Expanded(
                                child: Text(
                                    state.isEmpty ? title : '$title · $state',
                                    style: TextStyle(
                                        fontSize: 13,
                                        fontWeight: _isDesktop(session)
                                            ? FontWeight.w600
                                            : FontWeight.normal,
                                        color: p.body)))
                          ]))))),
          const SizedBox(width: 4),
          _action(context, session.connected ? '断开$short' : '关闭',
              () => _activate(context, close: true))
        ]));
  }
}

Widget _action(BuildContext context, String label, VoidCallback press,
    {bool primary = false, bool quiet = false}) {
  final p = DeskPalette.of(context);
  return TextButton(
      onPressed: press,
      style: TextButton.styleFrom(
          tapTargetSize: MaterialTapTargetSize.shrinkWrap,
          minimumSize: Size(0, primary || label == '允许控制' ? 35 : 32),
          padding:
              EdgeInsets.symmetric(horizontal: quiet ? 6 : 10, vertical: 6),
          foregroundColor: primary ? p.surface : p.body,
          backgroundColor: primary ? p.text : Colors.transparent,
          side:
              primary || quiet ? BorderSide.none : BorderSide(color: p.outline),
          shape:
              RoundedRectangleBorder(borderRadius: BorderRadius.circular(7))),
      child: Text(label,
          style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w500)));
}

void _restrict(
    BuildContext context, Client client, Future<void> Function(Client) apply) {
  final wasAuthorized = client.authorized;
  checkSessionClick(client.id, () async {
    if (!context.mounted ||
        client.disconnected ||
        wasAuthorized != client.authorized) return;
    try {
      await apply(client);
    } catch (_) {
      if (context.mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(const SnackBar(content: Text('无法切换为仅查看，请检查会话权限。')));
      }
    }
  });
}

class _Incoming extends StatefulWidget {
  final Client client;
  final String hostname;
  final bool allowApproval, compact;
  final Future<void> Function(Client)? onViewOnly;
  final CmFileModel? fileModel;
  const _Incoming(
      {required this.client,
      required this.hostname,
      required this.compact,
      required this.allowApproval,
      required this.onViewOnly,
      this.fileModel,
      super.key});
  @override
  State<_Incoming> createState() => _IncomingState();
}

class _IncomingState extends State<_Incoming> {
  Client get client => widget.client;
  bool _expanded = false;
  @override
  Widget build(BuildContext context) {
    final p = DeskPalette.of(context);
    final desktop = client.type_() == ClientType.remote;
    final pending = !client.authorized && !client.disconnected;
    final name = client.name == client.peerId
        ? ''
        : SyncTarget.validHostname(client.peerId, client.name);
    final file =
        client.isFileTransfer && client.authorized && !client.disconnected;
    final detailed = _expanded || (!desktop && !file) || client.disconnected;
    final description = client.disconnected
        ? '${_typeLabel()} · 已结束'
        : !desktop
            ? _typeLabel()
            : pending
                ? client.keyboard
                    ? '请求查看并控制本机'
                    : '请求查看屏幕'
                : client.keyboard
                    ? '可控制本机键鼠'
                    : '仅可查看屏幕';
    final glyph = desktop
        ? (client.keyboard ? ConnectionGlyph.pointer : ConnectionGlyph.eye)
        : switch (client.type_()) {
            ClientType.file => client.isFolderSync
                ? ConnectionGlyph.sync
                : ConnectionGlyph.folder,
            ClientType.camera => ConnectionGlyph.eye,
            _ => ConnectionGlyph.terminal
          };
    final extra =
        !client.disconnected && (_showsChatButton || _showsPermissions);
    void toggle() => setState(() => _expanded = !_expanded);
    void close() => bind.cmCloseConnection(connId: client.id);
    final actions = [
      if (extra)
        Obx(() => Badge(
            isLabelVisible: client.unreadChatMessageCount.value > 0,
            label: Text('${client.unreadChatMessageCount.value}'),
            child: _rowButton(
                tooltip: _expanded
                    ? '收起详情'
                    : file
                        ? '${_typeLabel()}详情'
                        : '权限与会话详情',
                onPressed: toggle,
                icon: Icon(_expanded ? Icons.expand_less : Icons.expand_more,
                    color: p.muted, size: 17)))),
      if (!pending && !client.disconnected)
        Tooltip(
            message: '断开${_typeLabel()}',
            child: _action(context, desktop || file ? '断开' : '断开连接', close,
                quiet: file)),
    ];
    final path =
        !pending && !client.disconnected && client.streamType.isNotEmpty
            ? ConnectionPath(client.streamType,
                direct: client.streamType != 'PeerRelay')
            : null;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      if (file)
        _fileSession(actions, toggle, path)
      else
        _SessionPath(
            path: path,
            child: Row(children: [
              Expanded(
                  child: InkWell(
                      onTap: extra ? toggle : null,
                      child: Row(children: [
                        ConnectionIcon(glyph,
                            color: desktop && !client.disconnected
                                ? p.success
                                : p.muted),
                        const SizedBox(width: 7),
                        Expanded(
                            child: Wrap(
                                spacing: 7,
                                runSpacing: 2,
                                crossAxisAlignment: WrapCrossAlignment.center,
                                children: [
                              if (desktop && !client.disconnected)
                                Text('远程桌面',
                                    style: TextStyle(
                                        fontSize: 13,
                                        fontWeight: FontWeight.w600,
                                        color: p.text)),
                              Text(description,
                                  style: TextStyle(
                                      fontSize: pending
                                          ? 14
                                          : desktop
                                              ? 12
                                              : 13,
                                      color: desktop && !pending
                                          ? p.muted
                                          : p.body))
                            ])),
                      ]))),
              ...actions,
            ])),
      if (detailed) ...[
        const SizedBox(height: 6),
        SelectableText('设备 ID  ${client.peerId.split('?').first}',
            style: TextStyle(color: p.muted, fontSize: 12)),
        if (name.isNotEmpty &&
            name.toLowerCase() != widget.hostname.toLowerCase())
          Text('对方名称  $name', style: TextStyle(color: p.muted, fontSize: 12)),
      ],
      if (_expanded && _showsPermissions)
        PrivilegeBoard(
            client: client,
            onChanged: () {
              if (mounted) gFFI.serverModel.permissionsChanged();
            }),
      if (pending) ...[
        const SizedBox(height: 12),
        Wrap(
            spacing: 5,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              if (widget.allowApproval) ...[
                if (desktop && widget.onViewOnly != null)
                  _action(context, '仅允许查看',
                      () => _restrict(context, client, widget.onViewOnly!),
                      primary: true),
                _action(context, desktop && client.keyboard ? '允许控制' : '接受',
                    () {
                  final request = client;
                  checkSessionClick(request.id, () {
                    if (!mounted ||
                        !widget.allowApproval ||
                        request.disconnected ||
                        request.authorized ||
                        !gFFI.serverModel.clients.contains(request) ||
                        gFFI.serverModel.approveMode == 'password') return;
                    gFFI.serverModel.sendLoginResponse(request, true);
                  });
                }, primary: !desktop || widget.onViewOnly == null),
              ] else
                Text('等待密码验证', style: TextStyle(color: p.muted, fontSize: 13)),
              _action(context, '拒绝',
                  () => bind.cmCloseConnection(connId: client.id),
                  quiet: true)
            ])
      ],
      if (client.disconnected)
        _action(context, '移除记录',
            () => bind.cmRemoveDisconnectedConnection(connId: client.id)),
      if (!client.disconnected &&
          (_expanded || client.incomingVoiceCall || client.inVoiceCall))
        Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Wrap(spacing: 6, runSpacing: 6, children: [
              if (client.incomingVoiceCall) ...[
                _action(context, '接听通话',
                    () => gFFI.serverModel.handleVoiceCall(client, true),
                    primary: true),
                _action(context, '拒绝通话',
                    () => gFFI.serverModel.handleVoiceCall(client, false)),
              ] else if (client.inVoiceCall)
                _action(context, '挂断通话',
                    () => bind.cmCloseVoiceCall(id: client.id)),
              if (client.type_() == ClientType.file && !client.isFolderSync)
                _action(context, '传输进度', () => _openTransfer(context)),
              if (_showsChatButton)
                _action(context, '聊天', () => _openChat(context)),
            ])),
    ]);
  }

  Widget _fileSession(
      List<Widget> actions, VoidCallback toggle, ConnectionPath? route) {
    Widget row([CmFileLog? job, int count = 0]) {
      final detail = count > 1
          ? '$count 项传输中'
          : job == null
              ? ''
              : '${job.action == CmFileAction.remoteToLocal ? "发送" : "接收"} ${path.basename(job.fileName)}';
      return _FileRow(
          host: widget.compact ? widget.hostname : null,
          route: route,
          sync: client.isFolderSync,
          detail: detail,
          progress: job != null && count == 1 && job.totalSize > 0
              ? job.finishedSize / job.totalSize
              : null,
          hint: _expanded ? '收起详情' : '${_typeLabel()}详情',
          onTap: toggle,
          actions: actions);
    }

    final files = widget.fileModel;
    if (files == null || client.isFolderSync) return row();
    return Obx(() {
      CmFileLog? first;
      var count = 0;
      for (final job in files.jobsFor(client.id)) {
        if (job.state != JobState.inProgress) continue;
        first ??= job;
        count++;
      }
      return row(first, count);
    });
  }

  bool get _showsPermissions =>
      !client.disconnected &&
      client.type_() != ClientType.file &&
      client.type_() != ClientType.portForward &&
      client.type_() != ClientType.terminal;

  bool get _showsChatButton =>
      client.type_() == ClientType.remote ||
      client.type_() == ClientType.file ||
      client.type_() == ClientType.camera;

  String _typeLabel() {
    switch (client.type_()) {
      case ClientType.remote:
        return '远程桌面';
      case ClientType.file:
        return client.isFolderSync ? '文件同步' : '文件传输';
      case ClientType.camera:
        return '摄像头';
      case ClientType.terminal:
        return '终端';
      case ClientType.portForward:
        return '端口转发';
    }
  }

  Future<void> _openTransfer(BuildContext context) async {
    client.unreadChatMessageCount.value = 0;
    gFFI.cmFileModel.updateCurrentClientId(client.id);
    await showDialog<void>(
      context: context,
      builder: (context) => material.Dialog(
        clipBehavior: Clip.antiAlias,
        child: SizedBox(
          width: 560,
          height: 520,
          child: FileTransferLogPage(),
        ),
      ),
    );
  }

  Future<void> _openChat(BuildContext context) async {
    // The chat model keys by peer, not by connection, so restoring the previous
    // key keeps whatever conversation the main window showed before untouched.
    final previous = gFFI.chatModel.currentKey;
    client.unreadChatMessageCount.value = 0;
    gFFI.chatModel.changeCurrentKey(MessageKey(client.peerId, client.id));
    await showDialog<void>(
      context: context,
      builder: (context) => material.Dialog(
        clipBehavior: Clip.antiAlias,
        child: SizedBox(
          width: 560,
          height: 600,
          child: ChatPage(
            chatModel: gFFI.chatModel,
            type: ChatPageType.desktopSession,
          ),
        ),
      ),
    );
    gFFI.chatModel.changeCurrentKey(previous);
  }
}
