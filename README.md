# tetherlink

Host a Wi-Fi hotspot on a Windows PC and share the PC's own internet
connection with connected devices, without Windows Internet Connection
Sharing or IP forwarding.

Client traffic is handled by a user-space network stack inside tetherlink and
re-originated as ordinary connections from the PC, so it follows the PC's
normal routing, DNS and network policy.

## Status

Early development. Stage 1 is in place: `tetherlink start` brings up the
hotspot, gives it its gateway address and runs a DHCP server, so devices can
join and get an address and the gateway answers ping. Traffic from connected
devices is not relayed yet (stage 2).

| Stage | Scope |
|---|---|
| 1 | Hotspot via Wi-Fi Direct legacy mode, DHCP, client list |
| 2 | Packet capture, TCP and UDP relaying, DNS |
| 3 | CLI commands, client list, allow/block by MAC, watchdog |
| 4 | Probe mode, tray icon, Windows service |

## Requirements

- Windows 10/11 x64 with a Wi-Fi adapter that supports Wi-Fi Direct
- Administrator rights (needed to run the hotspot and assign its address;
  packet capture, added in a later stage, also loads the WinDivert driver)
- Windows Mobile Hotspot and Internet Connection Sharing turned off; they use
  the same Wi-Fi hardware and their own DHCP server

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

`start` runs in the foreground and stops cleanly on Ctrl+C. It starts the
access point, finds the hotspot's network adapter, assigns it the first host
address of `network.subnet` (for example `192.168.137.1`) and serves DHCP from
`network.dhcp_range_start` to `dhcp_range_end`. Each new lease is logged.

Leases are saved next to the config file as `tetherlink-leases.json`, so
devices keep their addresses across restarts. List them with:

```
tetherlink clients
```

Devices listed in `clients.block`, or not in `clients.allow` when that list is
not empty, get no address. The Windows firewall may need to allow ICMP echo
(ping) on the hotspot network for devices to ping the gateway.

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
