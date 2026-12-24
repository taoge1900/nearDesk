# NearDesk macOS 本地试用

Flutter 负责工作区和会话窗口，Rust 负责 NearLink 连接、编解码和会话状态，Swift 与 AppKit 处理窗口、键鼠和原生纹理。主程序和同包的 service 使用 NearDesk 身份。安装包注册 `neardesk://`，可与 RustDesk 共存。

## 构建

在仓库根目录执行。确保同级的 `../nearLink` 已就绪。使用完整 Xcode，设置好 `DEVELOPER_DIR` 和 `VCPKG_ROOT`。本次 Apple Silicon 构建使用 Flutter 3.24.5、Rust 1.95.0、CocoaPods、flutter_rust_bridge_codegen 1.80.1 和 cargo-expand 1.0.95。原生依赖包含 arm64-osx 的 libvpx、libyuv、opus、aom 和 libjpeg-turbo。使用仓库的 Flutter 下拉菜单补丁 `.github/patches/flutter_3.24.4_dropdown_menu_enableFilter.diff`。

```sh
(cd flutter && flutter pub get)
RUST_LOG=info flutter_rust_bridge_codegen \
  --rust-input ./src/flutter_ffi.rs \
  --dart-output ./flutter/lib/generated_bridge.dart \
  --c-output ./flutter/macos/Runner/bridge_generated.h
python3 build.py --flutter --screencapturekit --unix-file-copy-paste --dmg
```

默认使用本地 ad hoc 签名。需要开发证书时，在构建前将 `NEARDESK_MAC_SIGN_IDENTITY` 设为钥匙串中有效的 Apple Development 证书指纹。签名脚本会对嵌入的框架、动态库、服务和应用使用同一身份。仅在使用证书时启用强化运行时与时间戳。此流程不提交公证。

## 验收

在 `dist` 运行 `shasum -a 256 -c NearDesk-*.dmg.sha256`，挂载对应架构的 DMG，将 NearDesk 拖到 Applications。保持已安装的 RustDesk 及其服务不变。

```sh
codesign --verify --deep --strict --verbose=1 /Applications/NearDesk.app
open /Applications/NearDesk.app
(cd flutter && flutter test --no-pub test/workspace_sessions_test.dart test/session_reconnect_test.dart test/workspace_view_test.dart)
```

核实工作区可见、重新打开能唤起主窗口，查看 `~/Library/Logs/NearDesk` 下的日志。若在窗口出现前退出，检查 `~/Library/Logs/DiagnosticReports/NearDesk-*.ips` 中的加载错误。分享日志前隐藏设备标识、口令和连接地址。

要让另一台设备控制这台 Mac，需由用户按需开启屏幕录制、辅助功能等系统权限。跨设备验收还需实测画面、键鼠、剪贴板和断线重连。工程部署目标为 macOS 12.3，分发给旧系统前需核对原生依赖的最低系统版本并在目标系统实测。
