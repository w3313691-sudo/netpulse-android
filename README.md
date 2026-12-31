# NetPulse

On-device Android network debugging app built with Kotlin & Jetpack Compose.

## Direct APK Download

- **[Download NetPulse-v1.0.0.apk](https://github.com/w3313691-sudo/netpulse-android/raw/main/releases/NetPulse-v1.0.0.apk)** (`1.4 MB`, Android 8.0+ / API 26–35)
- **SHA-256:** `b0b36ea7cfc771e63fc1810600ce1f2879e9dd9c838946679511b469acbc3951`

## Features

- **Capture (`VpnService`):** No-root local IPv4 TCP/UDP/DNS capture, per-app UID attribution, TLS SNI/ALPN & HTTP metadata extraction, Hex+ASCII payload inspector, and standard Wireshark `.pcap` (`LINKTYPE_RAW = 101`) export.
- **Diagnostics:** Wire-format DNS Lookup (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `PTR`), TCP/ICMP Ping, and TLS X.509 Certificate Chain Inspector.
- **WebSocket Console:** Interactive `ws://` and `wss://` client with custom headers and real-time frame logs.
