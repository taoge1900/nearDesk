# NearDesk 移动端

## 操作

在远程电脑显示画面后，点底部工具栏的旋转按钮，在横屏和竖屏之间切换。长按恢复系统方向，退出远程会话时也会恢复。只改变本机显示方向，对端显示设置保持原样。小屏幕上可横向滚动工具栏。系统多窗口策略、旋转锁定和部分大屏设备可能限制方向请求。

打开软键盘后，点顶部快捷键栏左侧的向上箭头收起整栏，点左上角的向下箭头重新展开。收起时软键盘仍可输入，已选中的 Ctrl、Alt、Shift 和 Cmd 或 Win 会取消选中。本机会在旋转屏幕和下次连接时保留收起或展开的选择。横屏时如果空间不足，可以上下滚动快捷键列表。

移动端不提供应用账号登录。最近连接、收藏、局域网发现和远程设备的身份验证仍然可用。

## Apple 设备上的已保存连接

新建连接时勾选「保存连接」，选择「仅保存」或「保存并连接」。保存操作先于网络连接，失败后仍可在「已保存连接」中重试。保存的记录与已验证联系人分开。修改密码时请在原记录上编辑，修改目标设备时请新建记录。

每个目标在 Apple 钥匙串中占一项，包含连接编号、备注和密码。使用同一 Apple 账户并启用 iCloud「密码与钥匙串」后，系统负责同步。删除也会同步，不能用它恢复已删除的记录。不同签名团队或访问组不能互相读取。对端的权限、设备信任和本机身份不随记录同步。

## 构建要点

沿用 [macOS 构建准备](macos.md) 中的 NearLink 目录、Flutter 版本和桥接生成步骤。两端共用生成的 `flutter/macos/Runner/bridge_generated.h`。在切换平台时，确保 `VCPKG_ROOT/installed` 下有对应架构的原生依赖。

### iOS

使用 iOS 15 或以上版本。为 `arm64-ios` 准备 aom、libvpx、libyuv 和 opus 静态库。libyuv 需编译 arm64 优化实现。在仓库根目录运行以下命令。

```sh
cargo build --locked --release --lib --features flutter --target aarch64-apple-ios
(cd flutter && flutter build ios --release --no-codesign)
```

未签名构建用于编译检查，不能直接装到 iPhone。需要安装时，由构建者使用自己的团队和可用的 Bundle ID 在 Xcode 中签名。共享钥匙串需要两个目标使用相同的 App Identifier Prefix 和首个 Keychain Access Group。macOS 在 Xcode Release 构建时可设置 `NEARDESK_ENTITLEMENTS=Runner/SharedKeychain.entitlements` 并使用支持该组的描述文件。重新签名时需保留展开后的授权项。常规 ad hoc 构建不能保证钥匙串访问可用。

### Android

应用 ID 为 `com.neardesk.mobile`。以 arm64 设备为例，使用 JDK 17、Android SDK 36、NDK r26d 和 Gradle 8.11.1。为 `arm64-android` 准备 aom、libvpx、libyuv、opus 和带 NDK 兼容库的 cpu_features。设置好 NDK 和 Cargo 交叉编译工具链后，在仓库根目录执行以下命令。

```sh
cargo build --locked --release --lib --features flutter --target aarch64-linux-android
jni=flutter/android/app/src/main/jniLibs/arm64-v8a
mkdir -p "$jni"
cp target/aarch64-linux-android/release/libneardesk.so "$jni/"
cp "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/sysroot/usr/lib/aarch64-linux-android/libc++_shared.so "$jni/"
(cd flutter && flutter build apk --debug --target-platform android-arm64)
```

Flutter 3.24 的部分 Gradle 插件使用 Java Properties 读取 SDK 路径。若路径中的非 ASCII 字符被误解码，请使用纯 ASCII 的 SDK 路径或在本地 `local.properties` 中使用 Java Unicode 转义。不要将密钥、签名配置或个人安装包提交到仓库。
