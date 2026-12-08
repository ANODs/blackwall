BLACKWALL 0.2.26: a simple mode on Android. Paste a subscription and switch on.

### What is new
- Android: a simple mode, and the app now starts in it. One screen: the switch, the server in use and the speed. With no subscription yet, the switch takes the link from the clipboard (or asks for one, or a QR code), and the VPN comes up by itself.
- Android: in the simple mode the server is picked from the whole subscription and used only after a real request went through it and YouTube, Instagram and Telegram answered. A server that exits in Russia is not taken. When the server stops working the next one takes over, and nothing goes direct meanwhile.
- Android: applications of Russia (banks, marketplaces, Yandex, VK and others) stay outside the VPN and see the ordinary network, unless they have a rule of their own. In the full window this is a switch in the settings.
- Android: the simple mode comes on once with this update. Settings → "Simple mode" switches it off, and the tabs, the chosen server and the rules are back as they were.

### Download
| System | File |
|---|---|
| macOS 13+ (Apple Silicon) | `BLACKWALL-0.2.26-en-macos-arm64.zip` |
| Windows (x64) | `BLACKWALL-0.2.26-en-windows-x86_64.exe` |
| Linux (x64) | `BLACKWALL-0.2.26-en-linux-x86_64.tar.gz` |
| Android 10+ (arm64, x86_64) | `BLACKWALL-0.2.26-android.apk` |

macOS: right-click the app → Open. Windows: SmartScreen → More info → Run anyway. Linux: unpack, run `./install.sh`. Android: open the APK and allow installing from that source.

Other languages: [Русский](../../releases/tag/v0.2.26-ru) · [中文](../../releases/tag/v0.2.26-zh)
