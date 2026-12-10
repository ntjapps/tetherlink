# tetherlink

Host a Wi-Fi hotspot on a Windows PC and share the PC's own internet
connection with connected devices, without Windows Internet Connection
Sharing or IP forwarding.

Client traffic is handled by a user-space network stack inside tetherlink and
re-originated as ordinary connections from the PC, so it follows the PC's
normal routing, DNS and network policy.

## Status

Early development. Stage 1 (CLI and config) is in place; networking is not yet
implemented.

| Stage | Scope |
|---|---|
| 1 | Hotspot via Wi-Fi Direct legacy mode, packet capture, DHCP, ping |
| 2 | TCP and UDP relaying, DNS |
| 3 | CLI commands, client list, allow/block by MAC, watchdog |
| 4 | Probe mode, tray icon, Windows service |

## Requirements

- Windows 10/11 x64 with a Wi-Fi adapter that supports Wi-Fi Direct
- Administrator rights (packet capture loads the WinDivert driver)

## Usage

1. Download a build and unzip it; keep `WinDivert.dll` and `WinDivert64.sys`
   next to `tetherlink.exe`.
2. Copy `config.example.toml` to `tetherlink.toml` and set the network name
   and passphrase.
3. From an elevated terminal:

```
tetherlink check-config
tetherlink start
```

If the PC is also connected to Wi-Fi, the hotspot shares that radio and runs
on the same band and channel; devices that only support 2.4 GHz cannot join a
5 GHz hotspot.

## Building

Builds run on GitHub Actions (`Build (Windows)` workflow, started manually).
Locally on Windows:

```
cargo build --release --target x86_64-pc-windows-msvc
```

## License

Apache-2.0. Release packages bundle WinDivert, see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
