import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../desktop/pages/contact_pair_dialog.dart' show ContactCredentials;
import '../../desktop/pages/workspace_data.dart' show contactConnectionCode;

const _channel = MethodChannel('neardesk/saved-connections');

class AppleConnections extends StatefulWidget {
  const AppleConnections(
      {super.key,
      required this.localId,
      this.initialId = '',
      this.targetName,
      this.showSaved = false,
      this.allowPrompt = false});

  final String localId, initialId;
  final String? targetName;
  final bool showSaved, allowPrompt;

  @override
  State<AppleConnections> createState() => _AppleConnectionsState();
}

class _AppleConnectionsState extends State<AppleConnections> {
  final _id = TextEditingController();
  final _secret = TextEditingController();
  final _label = TextEditingController();
  List<Map> _items = [];
  bool _list = false, _editing = false, _save = false, _busy = false;
  String? _error;
  static const _hint =
      '编号、备注和密码保存在 Apple 钥匙串。使用同一 Apple 账户并开启 iCloud「密码与钥匙串」可跨设备同步。';

  @override
  void initState() {
    super.initState();
    _id.text = widget.initialId;
    if (widget.showSaved) _refresh();
  }

  @override
  void dispose() {
    _id.dispose();
    _secret.dispose();
    _label.dispose();
    super.dispose();
  }

  Future<void> _run(Future<void> Function() action) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await action();
    } on PlatformException catch (e) {
      if (mounted) setState(() => _error = e.message ?? '无法访问钥匙串。');
    } catch (_) {
      if (mounted) setState(() => _error = '无法访问已保存连接，请检查应用签名。');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _load() async {
    _list = true;
    _items = [];
    final rows = await _channel.invokeListMethod<Map>('list') ?? [];
    if (!mounted) return;
    _items = rows.toList()..sort((a, b) => _title(a).compareTo(_title(b)));
  }

  String _title(Map item) => item['label'] == '' ? item['id'] : item['label'];

  void _refresh() => _run(_load);

  void _form([Map? item]) {
    setState(() {
      _editing = item != null;
      _save = _editing;
      _list = false;
      _error = null;
      _id.text = item?['id'] ?? '';
      _label.text = item?['label'] ?? '';
      _secret.clear();
    });
  }

  bool _valid(String? id) {
    if (id == null || id == widget.localId) {
      setState(() => _error = id == null ? '请输入有效的连接码或 IP 地址。' : '不能连接本机。');
      return false;
    }
    return true;
  }

  Future<void> _connect(String id) async {
    if (!_valid(contactConnectionCode(id))) return;
    final secret = await _channel.invokeMethod<String>('read', {'id': id});
    if (!mounted) return;
    if (secret == null || secret.isEmpty) {
      setState(() => _error = '未读取到密码，请编辑后重试。');
      return;
    }
    Navigator.pop(context, ContactCredentials(id, secret));
  }

  void _submit({bool onlySave = false}) => _run(() async {
        final id = contactConnectionCode(_id.text);
        if (!_valid(id) || id == null) return;
        final secret = _secret.text;
        if (secret.isEmpty && !_editing && (_save || !widget.allowPrompt)) {
          setState(() => _error = '请输入对方密码。');
          return;
        }
        if (_save) {
          await _channel.invokeMethod<void>(_editing ? 'update' : 'add', {
            'id': id,
            'label': _label.text.trim(),
            if (secret.isNotEmpty) 'secret': secret,
          });
          if (!mounted) return;
          _secret.clear();
          if (onlySave) {
            await _load();
            return;
          }
          if (secret.isEmpty) return _connect(id);
        }
        if (mounted) Navigator.pop(context, ContactCredentials(id, secret));
      });

  Future<void> _delete(Map item) async {
    final yes = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
              title: const Text('删除已保存连接？'),
              content: Text(
                  '将从钥匙串删除「${_title(item)}」的编号、备注和密码，并同步删除其他设备上的这条记录。已验证的联系人不受影响。'),
              actions: [
                TextButton(
                    onPressed: () => Navigator.pop(ctx),
                    child: const Text('取消')),
                FilledButton(
                    onPressed: () => Navigator.pop(ctx, true),
                    child: const Text('删除')),
              ],
            ));
    if (yes != true || !mounted) return;
    await _run(() async {
      await _channel.invokeMethod<void>('delete', {'id': item['id']});
      if (mounted) await _load();
    });
  }

  Widget _row(Map item) => Row(children: [
        Expanded(
            child: TextButton(
          style: TextButton.styleFrom(alignment: Alignment.centerLeft),
          onPressed: () => _run(() => _connect(item['id'])),
          child: Row(children: [
            const Icon(Icons.desktop_mac_outlined, size: 20),
            const SizedBox(width: 10),
            Expanded(
                child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                  Text(_title(item),
                      maxLines: 1, overflow: TextOverflow.ellipsis),
                  if (item['label'] != '')
                    Text(item['id'],
                        style: Theme.of(context).textTheme.bodySmall,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis),
                ])),
          ]),
        )),
        IconButton(
            tooltip: '编辑',
            onPressed: () => _form(item),
            icon: const Icon(Icons.edit_outlined, size: 19)),
        IconButton(
            tooltip: '删除',
            onPressed: () => _delete(item),
            icon: const Icon(Icons.delete_outline, size: 20)),
      ]);

  @override
  Widget build(BuildContext context) {
    final small = Theme.of(context).textTheme.bodySmall;
    return AlertDialog(
      scrollable: true,
      insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 20),
      title: Text(_list
          ? '已保存连接'
          : _editing
              ? '编辑连接'
              : '新建连接'),
      content: SizedBox(
          width: 400,
          child: AbsorbPointer(
              absorbing: _busy,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (_list) ...[
                    Text(_hint, style: small),
                    const Divider(height: 24),
                    if (!_busy && _items.isEmpty && _error == null)
                      const Text('还没有保存的连接。新建时勾选「保存连接」即可。'),
                    if (_items.isNotEmpty)
                      Text('点选设备即可重连。密码已过期时，请先编辑。', style: small),
                    for (final item in _items) _row(item),
                  ] else ...[
                    if (widget.targetName != null &&
                        !_editing &&
                        _id.text == widget.initialId)
                      Text(widget.targetName!),
                    TextField(
                        controller: _id,
                        readOnly: _editing,
                        autocorrect: false,
                        enableSuggestions: false,
                        textInputAction: TextInputAction.next,
                        onChanged: (_) => setState(_secret.clear),
                        decoration:
                            const InputDecoration(labelText: '对方连接码或 IP 地址')),
                    const SizedBox(height: 12),
                    TextField(
                        controller: _secret,
                        obscureText: true,
                        enableSuggestions: false,
                        enableIMEPersonalizedLearning: false,
                        autocorrect: false,
                        decoration: InputDecoration(
                            labelText: _editing
                                ? '新密码（留空保留原密码）'
                                : widget.allowPrompt && !_save
                                    ? '对方密码（可在连接时输入）'
                                    : '对方密码'),
                        onSubmitted: (_) => _submit()),
                    if (!_editing)
                      CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          controlAffinity: ListTileControlAffinity.leading,
                          title: const Text('保存连接'),
                          value: _save,
                          onChanged: (v) => setState(() => _save = v ?? false)),
                    if (_save) ...[
                      TextField(
                          controller: _label,
                          maxLength: 64,
                          decoration:
                              const InputDecoration(labelText: '设备备注（选填）')),
                      Text('$_hint\n连接失败也会保留记录。建议使用固定密码。', style: small),
                    ] else
                      Text('仅在验证成功后按原有规则记录联系人。', style: small),
                  ],
                  if (_busy) const LinearProgressIndicator(),
                  if (_error != null)
                    Text(_error!,
                        style: TextStyle(
                            color: Theme.of(context).colorScheme.error)),
                ],
              ))),
      actions: [
        TextButton(
            onPressed: _busy ? null : () => Navigator.pop(context),
            child: const Text('关闭')),
        if (_list) ...[
          IconButton(
              onPressed: _busy ? null : _refresh,
              tooltip: '刷新',
              icon: const Icon(Icons.refresh)),
          FilledButton(
              onPressed: _busy ? null : () => _form(),
              child: const Text('新建连接')),
        ] else ...[
          TextButton(
              onPressed: _busy ? null : _refresh, child: const Text('已保存')),
          if (_save)
            TextButton(
                onPressed: _busy ? null : () => _submit(onlySave: true),
                child: const Text('仅保存')),
          FilledButton(
              onPressed: _busy ? null : () => _submit(),
              child: Text(_save ? '保存并连接' : '连接')),
        ],
      ],
    );
  }
}
