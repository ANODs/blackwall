BLACKWALL 0.2.29：网页打开更快，连接更少。

### 新增内容
- XHTTP 和 TrustTunnel：到服务器的所有请求共用一到四个连接，而不是每个请求单独建立连接。新请求无需再次与服务器握手，网页打开更快；从外部看只有几个连接，而不是几十个。
- 如果这样的连接卡住，BLACKWALL 大约七秒内就会发现，关闭它并建立新的连接。

### 下载
| 系统 | 文件 |
|---|---|
| macOS（Apple 芯片） | `BLACKWALL-0.2.29-zh-macos-arm64.zip` |
| Windows（x64） | `BLACKWALL-0.2.29-zh-windows-x86_64.exe` |
| Linux（x64） | `BLACKWALL-0.2.29-zh-linux-x86_64.tar.gz` |
| Android 10+（arm64、x86_64） | `BLACKWALL-0.2.29-android.apk` |

macOS：右键点击应用 → “打开”。Windows：SmartScreen → “更多信息” → “仍要运行”。Linux：解压后运行 `./install.sh`。Android：打开 APK 并允许从该来源安装。

其他语言：[English](../../releases/tag/v0.2.29-en) · [Русский](../../releases/tag/v0.2.29-ru)
