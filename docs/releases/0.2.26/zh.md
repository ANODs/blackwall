BLACKWALL 0.2.26：Android 上的简单模式。粘贴订阅，打开开关即可。

### 新增内容
- Android：新增简单模式，应用现在默认以该模式打开。只有一个界面：开关、当前服务器和速度。还没有订阅时，开关会读取剪贴板中的链接（或请你粘贴链接、扫描二维码），VPN 随后自动连接。
- Android：在简单模式下，服务器从整个订阅中挑选，只有真实请求通过它并且 YouTube、Instagram 和 Telegram 都有回应后才会使用。出口在俄罗斯的服务器不会被选用。服务器失效时由下一台接替，其间不会有任何流量直连。
- Android：俄罗斯的应用（银行、电商、Yandex、VK 等）留在 VPN 之外，使用普通网络，除非它们有自己的规则。在完整界面中，这是设置里的一个开关。
- Android：简单模式随本次更新开启一次。在“设置”→“简单模式”中关闭后，标签页、所选服务器和规则都会恢复原样。

### 下载
| 系统 | 文件 |
|---|---|
| macOS（Apple 芯片） | `BLACKWALL-0.2.26-zh-macos-arm64.zip` |
| Windows（x64） | `BLACKWALL-0.2.26-zh-windows-x86_64.exe` |
| Linux（x64） | `BLACKWALL-0.2.26-zh-linux-x86_64.tar.gz` |
| Android 10+（arm64、x86_64） | `BLACKWALL-0.2.26-android.apk` |

macOS：右键点击应用 → “打开”。Windows：SmartScreen → “更多信息” → “仍要运行”。Linux：解压后运行 `./install.sh`。Android：打开 APK 并允许从该来源安装。

其他语言：[English](../../releases/tag/v0.2.26-en) · [Русский](../../releases/tag/v0.2.26-ru)
