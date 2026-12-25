import 'package:flutter_hbb/consts.dart';
import '../../models/contact_workspace_owner.dart';
import '../../models/agent_workspace.dart';
import '../../models/contact_ssh.dart';
import '../../models/contact_model.dart';
import '../../utils/multi_window_manager.dart' show openConversationWindow, rustDeskWinManager;
import 'dart:async';
import 'dart:convert';
import 'package:flutter/services.dart';
import 'package:file_picker/file_picker.dart';
import '../../models/contact_groups.dart';
import 'contact_list_actions.dart';
import 'contact_access_panel.dart';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/peer_model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/state_model.dart';
import 'package:get/get.dart';

import 'connection_page.dart';
import 'desktop_tab_page.dart';
import 'workspace_data.dart';
import 'workspace_sessions.dart';
import 'workspace_view.dart';
import 'contact_devices.dart';
import 'remote_folders_page.dart';
import 'sync_folders_page.dart';
import 'conversation_page.dart';
import 'contact_pair_dialog.dart';
import '../../common/widgets/apple_connections.dart';
import '../widgets/automatic_updates.dart';
import '../widgets/copyable_contact_name.dart';
import '../../models/received_files.dart';
import 'workspace_local_access.dart';
import '../widgets/local_config_guard.dart';
import '../../models/folder_sync_model.dart';
import '../../models/folder_sync_access.dart';
import '../../models/contact_release.dart';
import '../../models/peer_auth_identity.dart';
import '../../models/workspace_files_runtime.dart';
import '../../models/quick_transfer_model.dart';

const bool kEnableWorkspaceShell = true;

class WorkspaceShell extends StatefulWidget {
  final WidgetBuilder localAccessBuilder;
  const WorkspaceShell({required this.localAccessBuilder, super.key});
  @override
  State<WorkspaceShell> createState() => _WorkspaceShellState();
}

class _WorkspaceShellState extends State<WorkspaceShell> {
  static const _listener = 'neardesk-workspace';
  static const _onlineError = '暂时无法更新在线状态，请稍后刷新。';
  final _online = WorkspacePresence();
  late final _localVersion = bind.mainGetVersion();
  final _restoredOutboxes = <String>{};
  final _peerListeners = <Peers, VoidCallback>{};
  late final FolderSyncModel _folderSync;
  late final AgentWorkspace _agentWorkspace;
  late final _releaseChecks = ContactReleaseScheduler(
      enabled: contactReleaseEnabled,
      recent: (peer) => _folderSync.hasSessionWith(peer) || contactReleaseChecks.recent(peer),
      open: NativeFolderSyncRun.contactRelease);
  late final ContactGroupsStore _groups;
  late final ContactWorkspaceOwner _contacts;
  Future<void> _favoriteQueue = Future.value();
  final _favorites = <String>{};
  Timer? _timer;
  bool _refreshing = false, _addingContact = false;
  String? _error;
  int _hostGeneration = 0;
  Future<void>? _buildingHosts;
  List<WorkspaceHost> _hosts = [];

  @override
  void initState() {
    super.initState();
    _groups = ContactGroupsStore(
        read: () async => bind.mainGetLocalOption(key: contactGroupsOption),
        write: (value) =>
            bind.mainSetLocalOption(key: contactGroupsOption, value: value));
    _groups.addListener(_contactChanged);
    _groups.load();
    _folderSync = createFolderSyncModel(
        peerHostname: (id) =>
            _hosts.where((h) => h.id == id).firstOrNull?.hostname ?? '');
    FolderSyncAccess.instance.addListener(_contactChanged);
    _contacts = ContactWorkspaceOwner(
        hosts: () => _hosts,
        open: _open,
        openConnection: _openConnection,
        verifyContact: (id) async {
          await windowOnTop(null);
          await _addContact(id);
        },
        refreshHosts: _refresh);
    _contacts.addListener(_contactChanged);
    _agentWorkspace = AgentWorkspace(_folderSync);
    unawaited(_folderSync.load().then((_) => _agentWorkspace.start()));
    for (final model in _models) {
      void onChange() {
        if (model.event == UpdateEvent.load) _rebuildHosts();
      }
      _peerListeners[model] = onChange;
      model.addListener(onChange);
    }
    platformFFI.registerEventHandler('callback_query_onlines', _listener,
        (event) async {
      if (!mounted) return;
      final returned = <String>[];
      for (final field in ['onlines', 'offlines']) {
        final ids = event[field];
        if (ids is String) {
          for (final id in ids.split(',').where((id) => id.isNotEmpty)) {
            final online = field == 'onlines';
            if (online && _online.status(id) != true) {
              if (_online.status(id) == false) returned.add(id);
              _folderSync.peerCameOnline(id);
              unawaited(QuickTransferManager.instance.outbox.wake(id));
            }
            _online.record(id, online);
          }
        }
      }
      if (returned.isNotEmpty) {
        unawaited(_standbyHint('online', returned.join(',')));
      }
      final next = <WorkspaceHost>[];
      var changed = false;
      for (final host in _hosts) {
        final status = _online.status(host.id);
        if (host.online == status) {
          next.add(host);
        } else {
          next.add(host.withOnline(status));
          changed = true;
        }
      }
      if (changed || _error == _onlineError) {
        setState(() {
          _hosts = next;
          if (_error == _onlineError) _error = null;
        });
      }
      _checkContactReleases();
    });
    _rebuildHosts();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _refresh();
    });
    _timer = Timer.periodic(const Duration(seconds: 15), (_) => _refresh());
  }

  void _contactChanged() {
    if (mounted) setState(() {});
  }

  Future<void> _standbyHint(String kind, String value) async {
    if (!isWindows) return;
    try {
      await bind.mainSetCommon(key: 'neardesk-standby-$kind', value: value);
    } catch (error) {
      debugPrint('NearDesk standby hint unavailable: $error');
    }
  }

  List<Peers> get _models =>
      [gFFI.recentPeersModel, gFFI.favoritePeersModel, gFFI.lanPeersModel];

  Future<void> _rebuildHosts() {
    ++_hostGeneration;
    // Model loads can arrive together. Read one snapshot at a time, then
    // catch up if the models changed while the native options were loading.
    return _buildingHosts ??= Future.microtask(() async {
      try {
        int generation;
        do {
          generation = _hostGeneration;
          await _loadHosts(generation);
        } while (mounted && generation != _hostGeneration);
      } finally {
        _buildingHosts = null;
      }
    });
  }

  Future<void> _loadHosts(int generation) async {
    if (!mounted) return;
    final String localId;
    try {
      localId = await gFFI.serverModel.getOrFetchDeviceId();
    } catch (_) {
      if (mounted && generation == _hostGeneration) {
        setState(() => _error = '无法读取本机连接码，请稍后刷新。');
      }
      return;
    }
    if (!mounted || generation != _hostGeneration || localId.isEmpty) return;
    final merged = <String, Peer>{};
    // Stable NearDesk IDs identify hosts. Names and addresses are display metadata.
    for (final model in _models) {
      for (final peer in model.peers) {
        if (peer.id.isEmpty || peer.id == localId) continue;
        final existing = merged[peer.id];
        if (existing == null) {
          merged[peer.id] = Peer.copy(peer);
        } else {
          if (existing.alias.isEmpty) existing.alias = peer.alias;
          if (existing.hostname.isEmpty) existing.hostname = peer.hostname;
          if (existing.ip.isEmpty) existing.ip = peer.ip;
          if (existing.platform.isEmpty) existing.platform = peer.platform;
        }
      }
    }
    final verified = <String, bool>{};
    final incoming = <String, String>{};
    final standby = <String, String>{};
    if (isWindows) {
      try {
        final raw = await bind.mainGetCommon(key: 'neardesk-standby');
        if (raw.isNotEmpty) {
          standby.addAll(Map<String, String>.from(jsonDecode(raw)));
        }
      } catch (error) {
        debugPrint('NearDesk standby status unavailable: $error');
      }
    }
    try {
      final entries = await Future.wait(merged.keys.map((id) async =>
          MapEntry(id, await bind.mainPeerHasPassword(id: id))));
      verified.addEntries(entries);
      final unnamed = merged.values.where((p) => p.alias.isEmpty && p.hostname.isEmpty);
      incoming.addEntries(await Future.wait(unnamed.map((p) async =>
          MapEntry(p.id, await bind.mainGetPeerOption(
              id: p.id, key: 'neardesk-incoming-contact-name')))));
    } catch (_) {
      if (mounted && generation == _hostGeneration) {
        setState(() => _error = '无法读取联系人验证状态，请稍后刷新。');
      }
      return;
    }
    if (!mounted || generation != _hostGeneration) return;
    _online.retain(merged.keys.toSet());
    _restoredOutboxes.retainAll(merged.keys.toSet());
    final unverified = {for (final host in _hosts) if (host.requiresVerification) host.id};
    for (final id in merged.keys) {
      final becameVerified = verified[id] == true && unverified.contains(id);
      if (_restoredOutboxes.add(id) || becameVerified) {
        unawaited(QuickTransferManager.instance.outbox.wake(id, verified: becameVerified));
      }
    }
    setState(() {
      _hosts = merged.values
          .map((p) => WorkspaceHost(
              id: p.id,
              name: p.alias.isEmpty && p.hostname.isEmpty && (incoming[p.id]?.isNotEmpty ?? false)
                  ? incoming[p.id]! : p.displayName,
              hostname: p.hostname,
              addresses: p.ip,
              standbyTransport: standby[p.id] ?? '',
              platform: p.platform,
              online: _online.status(p.id),
              favorite: _favorites.contains(p.id),
              requiresVerification: verified[p.id] != true))
          .toList();
    });
    _contacts.refresh();
    unawaited(_folderSync.refreshParticipantHostnames());
    _checkContactReleases();
  }

  void _checkContactReleases() {
    if (!isWindows || _folderSync.deviceId.isEmpty) return;
    _releaseChecks.refresh({
      for (final host in _hosts)
        if (host.id != _folderSync.deviceId && !host.requiresVerification &&
            (host.platform.isEmpty || host.platform.toLowerCase() == 'windows'))
          host.id: host.standbyTransport.isNotEmpty ? true : host.online,
    });
  }

  Future<void> _queryOnline() async {
    if (!mounted || _hosts.isEmpty) return;
    try {
      await bind.queryOnlines(ids: _online.nextQuery(_hosts));
    } catch (_) {
      if (mounted) setState(() => _error = _onlineError);
    }
  }

  Future<void> _refresh() async {
    if (_refreshing) return;
    setState(() {
      _refreshing = true;
      _error = null;
    });
    try {
      final syncPeers = _folderSync.folders
          .expand((f) => f.participants)
          .map((p) => p.peer)
          .where((id) => id != _folderSync.deviceId)
          .toSet();
      for (final peer in syncPeers) {
        FolderSyncAccess.instance.refresh(peer);
      }
      final favorites = await bind.mainGetFav();
      if (!mounted) return;
      _favorites
        ..clear()
        ..addAll(favorites);
      await Future.wait([
        bind.mainLoadRecentPeers(),
        bind.mainLoadFavPeers(),
        bind.mainLoadLanPeers(),
        // Loading cached discoveries does not send a discovery request.
        bind.mainDiscover()
      ]);
      if (!mounted) return;
      await _rebuildHosts();
      await _queryOnline();
    } catch (_) {
      if (mounted) setState(() => _error = '主机列表刷新失败，已保留上次记录。');
    } finally {
      if (mounted) setState(() => _refreshing = false);
    }
  }

  // Serialize read-modify-write updates so rapid clicks cannot lose favorites.
  Future<void> _favorite(WorkspaceHost host) =>
      _favoriteQueue = _favoriteQueue.then((_) => _saveFavorite(host));

  Future<void> _saveFavorite(WorkspaceHost host) async {
    if (!mounted) return;
    try {
      final favorites = (await bind.mainGetFav()).toList();
      if (favorites.contains(host.id)) {
        favorites.remove(host.id);
      } else {
        favorites.add(host.id);
      }
      await bind.mainStoreFav(favs: favorites);
      if (!mounted) return;
      _favorites
        ..clear()
        ..addAll(favorites);
      _rebuildHosts();
      await bind.mainLoadFavPeers();
    } catch (_) {
      if (mounted) setState(() => _error = '收藏保存失败，请重试。');
    }
  }

  Future<void> _openRemoteFolder(String peer, String absolutePath) async {
    final host = _hosts.where((host) => host.id == peer).firstOrNull;
    if (host == null) {
      await _addContact(peer);
      return;
    }
    await _open(host, WorkspaceAction.files, remoteFolder: absolutePath);
  }

  List<WorkspaceHost> get _visibleContacts => visibleWorkspaceContacts(
      _folderSync.deviceId, _hosts, _folderSync.folders.expand((f) => f.participants),
      FolderSyncAccess.instance.reasonFor);

  Future<void> _verifySyncAccess(String peer, [String? root]) async {
    final path = root ?? _folderSync.folders.expand((f) => f.participants)
        .where((p) => p.peer == peer).firstOrNull?.root;
    if (path == null) return;
    try {
      await rustDeskWinManager.newFileTransfer(peer, remoteFolder: path);
    } catch (_) {
      if (mounted) setState(() => _error = '无法打开文件验证窗口，请重试。');
    }
  }

  Future<void> _open(WorkspaceHost host, WorkspaceAction action,
      {String? remoteFolder}) async {
    if (host.requiresVerification) {
      await _addContact(host.id);
      return;
    }
    _contacts.recordAction(host, action);
    try {
      await connect(context, host.id,
          isFileTransfer: action == WorkspaceAction.files,
          remoteFolder: remoteFolder,
          isTerminal: action == WorkspaceAction.terminal);
    } catch (_) {
      _contacts.recordAction(host, action, failed: true);
      if (mounted) setState(() => _error = '连接窗口未能打开，请重试。');
      rethrow;
    }
  }

  Future<void> _openConnection(
      WorkspaceHost host, ContactConnectionAction action) async {
    if (host.requiresVerification) {
      await _addContact(host.id);
      return;
    }
    _contacts.recordConnectionAction(host, action);
    try {
      await connect(context, host.id,
          isTcpTunneling: action == ContactConnectionAction.tunnel,
          isRDP: action == ContactConnectionAction.rdp,
          isViewCamera: action == ContactConnectionAction.camera);
    } catch (_) {
      _contacts.recordConnectionAction(host, action, failed: true);
      rethrow;
    }
  }

  void _conversation(WorkspaceHost host) async {
    try {
      await openConversationWindow(host.id);
    } catch (e) {
      if (mounted) setState(() => _error = '会话窗口未能打开：$e');
    }
  }

  void _connect(String target) {
    final id = target.trim();
    if (id.isEmpty) {
      _addContact('');
      return;
    }
    final matches = _hosts
        .where((h) => h.id == id || h.name == id || h.hostname == id)
        .toList();
    if (matches.length > 1) {
      setState(() => _error = '有多台同名主机，请使用连接码或从列表选择。');
      return;
    }
    if (matches.isEmpty) {
      _addContact(id);
    } else {
      _conversation(matches.single);
    }
  }

  Future<void> _addContact(String id, {bool showSaved = false}) async {
    if (_addingContact || !mounted || (id.isNotEmpty && contactConnectionCode(id) == _folderSync.deviceId)) return;
    _addingContact = true;
    try {
      final target = _visibleContacts.where((host) => host.id == id).firstOrNull;
      final name = target == null || contactConnectionCode(id) == null
          ? null : peerAuthLabel(id, hostname: target.hostname);
      final credentials = await showDialog<ContactCredentials>(
          context: context,
          builder: (_) => isMacOS
              ? AppleConnections(initialId: id, localId: _folderSync.deviceId,
                  showSaved: showSaved, targetName: name)
              : ContactPairDialog(initialId: id, localId: _folderSync.deviceId,
                  targetName: name));
      if (credentials == null || !mounted || credentials.id == _folderSync.deviceId) return;
      // Native authentication stores the password hash only after a successful
      // login. A discovery reply or a failed password never makes a contact ready.
      final result = await rustDeskWinManager.newRemoteDesktop(credentials.id,
          pairingPassword: credentials.password);
      if (mounted && result.result == 'next-login') {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
            content: Text('当前连接继续使用；本窗口下次重连时验证并保存新密码。')));
      }
    } catch (_) {
      if (mounted) setState(() => _error = '无法打开验证连接，请重试。');
    } finally {
      _addingContact = false;
    }
  }

  Future<void> _contactAction(
      WorkspaceHost host, ContactListAction action) async {
    final local = action == ContactListAction.copyId || action == ContactListAction.copyName ||
        action == ContactListAction.conversation || action == ContactListAction.permissions ||
        action == ContactListAction.favorite || action == ContactListAction.remove;
    if (host.requiresVerification && !local && action != ContactListAction.ssh && action != ContactListAction.devices) {
      await _addContact(host.id);
      return;
    }
    try {
      switch (action) {
        case ContactListAction.devices:
          await showDialog<void>(context: context, builder: (_) => ContactDevices(host: host));
          break;
        case ContactListAction.verify:
          await _addContact(host.id);
          break;
        case ContactListAction.desktop:
          await _open(host, WorkspaceAction.desktop);
          break;
        case ContactListAction.files:
          await _open(host, WorkspaceAction.files);
          break;
        case ContactListAction.ssh:
          await launchContactSsh(host.id, 'paired', 'auto', stillOpen: () => mounted);
          break;
        case ContactListAction.terminal:
          await _open(host, WorkspaceAction.terminal);
          break;
        case ContactListAction.sendFiles:
        case ContactListAction.sendFolder:
          final paths = <String>[];
          if (action == ContactListAction.sendFolder) {
            final path = await FilePicker.platform.getDirectoryPath();
            if (path != null) paths.add(path);
          } else {
            final files =
                await FilePicker.platform.pickFiles(allowMultiple: true);
            if (files != null) paths.addAll(files.paths.whereType<String>());
          }
          if (paths.isNotEmpty) {
            await QuickTransferManager.instance.sendPaths(host.id, paths);
          }
          break;
        case ContactListAction.permissions:
          if (mounted) await showContactAccessDialog(context, host);
          break;
        case ContactListAction.copyName:
          await copyContactName(context, host.name);
          break;
        case ContactListAction.copyId:
          await Clipboard.setData(ClipboardData(text: host.id));
          break;
        case ContactListAction.conversation:
          _conversation(host);
          break;
        case ContactListAction.favorite:
          await _favorite(host);
          break;
        case ContactListAction.remove:
          await _removeContact(host);
          break;
      }
    } catch (e) {
      if (mounted) setState(() => _error = '联系人操作失败：$e');
    }
  }

  Future<void> _removeContact(WorkspaceHost host) async {
    final confirmed = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
            title: const Text('删除联系人'),
            content: Text('将从本机移除“${host.name}”，并删除与它的会话记录和分组信息。'
                '对方设备不会受到影响。'),
            actions: [
              TextButton(
                  onPressed: () => Navigator.pop(context, false),
                  child: const Text('取消')),
              FilledButton(
                  style: FilledButton.styleFrom(
                      backgroundColor: Theme.of(context).colorScheme.error),
                  onPressed: () => Navigator.pop(context, true),
                  child: const Text('删除')),
            ]));
    if (confirmed != true) return;
    final favorites = (await bind.mainGetFav()).toList()..remove(host.id);
    await bind.mainStoreFav(favs: favorites);
    await _groups.edit((groups) => groups.assign(host.id, ''));
    if (!await bind.mainConversationClear(peer: host.id)) {
      throw StateError('未能清除这台电脑的会话记录');
    }
    await bind.mainRemovePeer(id: host.id);
    bind.mainLoadRecentPeers();
    await _rebuildHosts();
  }

  void _localAccess() {
    showDialog<void>(
        context: context,
        builder: (_) => WorkspaceLocalAccessDialog(
            contentBuilder: (context) => LocalConfigGuard(
                child: widget.localAccessBuilder(context))));
  }

  Future<void> _openReceived() async {
    try {
      await openReceivedFilesDirectory();
    } catch (error) {
      if (mounted) setState(() => _error = error.toString());
    }
  }

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
      animation: gFFI.serverModel,
      builder: (context, _) => Obx(() => WorkspaceView(
            hosts: _visibleContacts,
            syncAccessReason: FolderSyncAccess.instance.reasonFor,
            onVerifySyncAccess: _verifySyncAccess,
            localId: gFFI.serverModel.deviceId,
            localVersion: _localVersion,
            localReady: stateGlobal.svcStatus.value == SvcStatus.ready,
            refreshing: _refreshing,
            error: _error ?? _groups.error ?? _contacts.error,
            summaries: _contacts.summaries,
            onConversation: _conversation,
            onPrepareDesktop: (id) => unawaited(_standbyHint('focus', id)),
            onRefresh: _refresh,
            onConnect: _connect,
            onFavorite: _favorite,
            onSettings: DesktopTabPage.onAddSetting,
            groups: _groups.value,
            onGrouped: (v) =>
                _groups.edit((g) => g.display(v)).catchError((_) {}),
            onManageGroups: () => editContactGroups(context, _groups),
            onAssignGroup: (host, group) async {
              try {
                await _groups.edit((g) => g.assign(host.id, group));
              } catch (_) {}
            },
            onContactAction: _contactAction,
            onLocalAccess: _localAccess,
            onOpenReceived: _openReceived,
            conversationBuilder: (host) => ConversationPage(
                key: ValueKey('workspace-conversation-${host.id}'),
                id: host.id,
                initialHost: host,
                embedded: true),
            syncPage: SyncFoldersPage(
                model: _folderSync, hosts: _hosts,
                syncAccessReason: FolderSyncAccess.instance.reasonFor,
                onVerifySyncAccess: _verifySyncAccess,
                openRemoteFolder: _openRemoteFolder,
                remoteBookmarks: (_) => RemoteFoldersPage(
                    hosts: _hosts,
                    read: () => bind.mainGetLocalOption(key: remoteFoldersOption),
                    write: (value) => bind.mainSetLocalOption(key: remoteFoldersOption, value: value),
                    open: _openRemoteFolder)),
            startOnOverview: true,
            sessionsPage: WorkspaceSessions(
                clients: gFFI.serverModel.clients, hosts: _hosts,
                localId: gFFI.serverModel.deviceId,
                localReady: stateGlobal.svcStatus.value == SvcStatus.ready,
                onNew: () => _addContact(''), onLocal: _localAccess,
                onSaved: isMacOS ? () => _addContact('', showSaved: true) : null,
                onAction: _contactAction,
                onViewOnly: bind.mainGetBuildinOption(key: kOptionEnablePermChangeInAcceptWindow) == 'N'
                    ? null : gFFI.serverModel.viewOnly,
                fileModel: gFFI.cmFileModel,
                allowApproval: gFFI.serverModel.approveMode != 'password',
                folderPeers: _folderSync.folders.expand((f) => f.participants)),
            sessionCount: gFFI.serverModel.clients.where((c) => !c.disconnected).length,
            onDropFiles: (host, paths) async {
              if (!host.canExchange) {
                await _addContact(host.id);
                return;
              }
              try {
                await QuickTransferManager.instance.sendPaths(host.id, paths);
              } catch (e) {
                if (mounted) setState(() => _error = '发送失败：$e');
              }
            },
            statusFooter: Row(mainAxisSize: MainAxisSize.min, children: [
              if (isWindows) const AutomaticUpdates.restartButton(),
              const OnlineStatusWidget(),
            ]),
          )));

  @override
  void dispose() {
    FolderSyncAccess.instance.removeListener(_contactChanged);
    _groups.removeListener(_contactChanged);
    _groups.dispose();
    _contacts.removeListener(_contactChanged);
    _contacts.dispose();
    _agentWorkspace.dispose();
    _folderSync.dispose();
    _releaseChecks.dispose();
    _timer?.cancel();
    _peerListeners.forEach((model, listener) => model.removeListener(listener));
    platformFFI.unregisterEventHandler('callback_query_onlines', _listener);
    super.dispose();
  }
}

List<WorkspaceHost> visibleWorkspaceContacts(String localId, Iterable<WorkspaceHost> hosts,
    Iterable<SyncTarget> participants, String? Function(String) accessReason) {
  if (localId.isEmpty) return const [];
  final rows = {for (final host in hosts) if (host.id != localId) host.id: host};
  for (final target in participants) {
    if (target.peer == localId || accessReason(target.peer) == null) continue;
    final known = rows[target.peer];
    if (known == null) {
      rows[target.peer] = WorkspaceHost(
          id: target.peer,
          name: target.hostname.isEmpty ? '主机名未知（${target.peer}）' : target.hostname,
          hostname: target.hostname,
          requiresVerification: true);
    } else if (known.hostname.isEmpty && target.hostname.isNotEmpty) {
      rows[target.peer] = WorkspaceHost(
          id: known.id,
          name: known.name == known.id ? target.hostname : known.name,
          hostname: target.hostname,
          addresses: known.addresses,
          platform: known.platform,
          online: known.online,
          favorite: known.favorite,
          standbyTransport: known.standbyTransport,
          requiresVerification: known.requiresVerification);
    }
  }
  return rows.values.toList();
}
