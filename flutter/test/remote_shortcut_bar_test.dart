import 'package:flutter/material.dart';
import 'package:flutter_hbb/mobile/widgets/remote_shortcut_bar.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('collapse releases the canvas, keeps focus and survives rotation',
      (tester) async {
    final focus = FocusNode();
    addTearDown(focus.dispose);
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.binding.setSurfaceSize(const Size(393, 852));
    var collapsed = false;
    var canvasTaps = 0;
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: Stack(fit: StackFit.expand, children: [
          GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTap: () => canvasTaps++,
            child: Align(
              alignment: Alignment.bottomCenter,
              child: TextField(focusNode: focus, autofocus: true),
            ),
          ),
          Align(
            alignment: Alignment.topLeft,
            child: StatefulBuilder(
              builder: (context, setState) => RemoteShortcutBar(
                collapsed: collapsed,
                onToggle: () => setState(() => collapsed = !collapsed),
                child: Wrap(
                  children: [
                    for (var i = 1; i <= 12; i++)
                      Padding(
                        padding: const EdgeInsets.all(12),
                        child: Text('F$i'),
                      ),
                  ],
                ),
              ),
            ),
          ),
        ]),
      ),
    ));
    await tester.pumpAndSettle();
    expect(focus.hasFocus, isTrue);
    final bar = find.byType(RemoteShortcutBar);
    expect(tester.getSize(bar).width, 393);
    await tester.tap(find.byTooltip('收起快捷键'));
    await tester.pumpAndSettle();
    expect(focus.hasFocus, isTrue);
    expect(canvasTaps, 0);
    expect(find.text('F1'), findsNothing);
    expect(tester.getSize(bar), const Size.square(44));
    await tester.tapAt(const Offset(96, 20));
    await tester.pump();
    expect(canvasTaps, 1);

    await tester.binding.setSurfaceSize(const Size(852, 393));
    await tester.pumpAndSettle();
    expect(tester.getSize(bar), const Size.square(44));
    await tester.tap(find.byTooltip('展开快捷键'));
    await tester.pumpAndSettle();
    expect(tester.getSize(bar).width, 852);
    expect(find.text('F12'), findsOneWidget);
    expect(canvasTaps, 1);
    expect(focus.hasFocus, isTrue);

    // A landscape keyboard can leave less space than two rows of keys.
    await tester.binding.setSurfaceSize(const Size(393, 72));
    await tester.pumpAndSettle();
    final toggle = find.byTooltip('收起快捷键');
    final position = tester.getCenter(toggle);
    await tester.drag(find.byType(SingleChildScrollView), const Offset(0, -80));
    await tester.pumpAndSettle();
    expect(tester.getCenter(toggle), position);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(tester.getSize(bar), const Size.square(44));
    expect(canvasTaps, 1);
  });
}
