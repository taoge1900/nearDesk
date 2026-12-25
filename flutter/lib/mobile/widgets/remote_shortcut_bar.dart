import 'package:flutter/material.dart';

/// Keep the toggle reachable even when only one row fits above the keyboard.
class RemoteShortcutBar extends StatelessWidget {
  const RemoteShortcutBar({
    super.key,
    required this.collapsed,
    required this.onToggle,
    required this.child,
  });

  final bool collapsed;
  final VoidCallback onToggle;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    const background = Color(0xAA000000);
    final toggle = SizedBox.square(
      dimension: 44,
      child: IconButton(
        tooltip: collapsed ? '展开快捷键' : '收起快捷键',
        padding: EdgeInsets.zero,
        onPressed: onToggle,
        icon: DecoratedBox(
          decoration: BoxDecoration(
            color: collapsed ? background : Colors.transparent,
            borderRadius: BorderRadius.circular(10),
          ),
          child: Icon(
            collapsed ? Icons.expand_more : Icons.expand_less,
            color: Colors.white,
            size: 28,
          ),
        ),
      ),
    );
    return TextFieldTapRegion(
      child: collapsed
          ? toggle
          : ColoredBox(
              color: background,
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  toggle,
                  Expanded(
                    child: SingleChildScrollView(
                      primary: false,
                      padding: const EdgeInsets.symmetric(vertical: 4),
                      child: child,
                    ),
                  ),
                ],
              ),
            ),
    );
  }
}
