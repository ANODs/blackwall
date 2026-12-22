BLACKWALL 0.2.29: pages open faster, over fewer connections.

### What is new
- XHTTP and TrustTunnel: all requests to a server travel inside a few shared connections, one to four, instead of one each. A new request needs no handshake with the server, so pages open faster, and from the outside there are a few connections instead of dozens.
- When such a connection hangs, BLACKWALL notices within about seven seconds, closes it and opens a new one.

### Download
| System | File |
|---|---|
| macOS 13+ (Apple Silicon) | `BLACKWALL-0.2.29-en-macos-arm64.zip` |
| Windows (x64) | `BLACKWALL-0.2.29-en-windows-x86_64.exe` |
| Linux (x64) | `BLACKWALL-0.2.29-en-linux-x86_64.tar.gz` |
| Android 10+ (arm64, x86_64) | `BLACKWALL-0.2.29-android.apk` |

macOS: right-click the app → Open. Windows: SmartScreen → More info → Run anyway. Linux: unpack, run `./install.sh`. Android: open the APK and allow installing from that source.

Other languages: [Русский](../../releases/tag/v0.2.29-ru) · [中文](../../releases/tag/v0.2.29-zh)
