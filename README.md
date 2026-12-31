# tetherlink

Host a Wi-Fi hotspot on a Windows PC and share the PC's own internet
connection with connected devices, without Windows Internet Connection
Sharing and without Windows forwarding any packet itself.

Client traffic is handled by a user-space network stack inside tetherlink and
re-originated as ordinary connections from the PC, so it follows the PC's
normal routing, DNS and network policy.

## Status

Early development. Stages 1 and 2 are in place: `tetherlink start` brings up
the hotspot, gives it its gateway address, answers DHCP and relays the
traffic of connected devices to the internet through the PC's own connection
(TCP, UDP, DNS and ping). A first version of the GUI (a window and a tray
icon, `tetherlink-gui.exe`) runs the same engine, see [GUI](#gui).

| Stage | Scope |
|---|---|
| 1 | Hotspot via Windows Mobile Hotspot or Wi-Fi Direct legacy mode, DHCP, client list |
| 2 | Packet capture (WinDivert), TCP, UDP and ICMP relaying, DNS |
| 3 | CLI commands, client list, allow/block by MAC, watchdog |
| 4 | GUI: window and tray icon (first version in place) |
| 5 | Probe mode, Windows service |

## How it works

Packets that devices send on the hotspot network are captured with
[WinDivert](https://github.com/basil00/WinDivert) (hotspot interface only,
IPv4 from the hotspot subnet) and terminated in a user-space TCP/IP stack.
Each TCP connection is then re-created as an ordinary socket of the PC, so it
follows the PC's normal routing, DNS and network policy (or goes out through
the [shared connection](#shared-connection) you chose). UDP is translated the
way a home router does it: each device socket gets one socket of the PC,
whatever it talks to, and answers are let in from any address the device has
sent to. That keeps games, voice and video calls working that need a
"moderate" (type 2) NAT rather than a strict one.
Internet Connection Sharing's NAT is never turned on by tetherlink (with
`hotspot.method = "mobile-hotspot"` Windows switches ICS on itself; see
[Hotspot method](#hotspot-method) for what tetherlink does about that). By
default (`capture.mode = "forward"`) IP forwarding is enabled on the hotspot
interface only, so that Windows hands the packets for other hosts to the
capture; tetherlink takes every one of them and Windows forwards nothing.
tetherlink is the only thing that delivers packets to the devices: every
packet toward a device that tetherlink did not send itself (a reply that
Windows forwards or answers on its own) is captured and dropped, so a device
never sees a second, conflicting copy of an answer. The same goes for the
other direction when Internet Connection Sharing is on (see
[Hotspot method](#hotspot-method)): its copies of the devices' packets are
kept from leaving the PC (the [egress guard](#egress-guard)).

- DHCP: requests are captured before Windows sees them and answered by
  tetherlink (see `dhcp.mode`).
- DNS: queries to port 53, whatever the address, are forwarded unchanged to
  the DNS servers the PC itself uses (those of the interface the default
  route uses first).
- Ping: answered by tetherlink for the gateway address; other hosts are
  pinged from the PC. Other ICMP messages (so traceroute) are not relayed.
- IPv6 is not relayed: the hotspot network is IPv4 only and devices fall back
  to it.
- Devices cannot reach the PC itself through the relay: addresses of the PC,
  loopback, other hotspot devices, multicast and broadcast are refused. Other
  hosts on the PC's own network are reachable.
- At most 1024 flows per device and 4096 in total are open at a time (a UDP
  socket of a device counts as one flow, whatever it talks to). An idle TCP
  connection is closed after 2 hours 4 minutes, an idle UDP one after
  `udp.idle_timeout_secs`.
- Fragmented packets from devices are put back together; UDP answers larger
  than one packet reach the device in fragments.

## Requirements

- Windows 10/11 x64 with a Wi-Fi adapter that supports Mobile Hotspot (the
  default method) or Wi-Fi Direct (`hotspot.method = "wifi-direct"`)
- Administrator rights (needed to run the hotspot, assign its address and load
  the WinDivert driver); `tetherlink-gui.exe` asks for them itself
- `WinDivert.dll` and `WinDivert64.sys` next to `tetherlink.exe` (they are
  part of the release package)
- With the default method Windows' Mobile Hotspot is started and stopped by
  tetherlink; with `"wifi-direct"` it must be off, because it uses the same
  Wi-Fi hardware. The Internet Connection Sharing service may keep running:
  tetherlink takes the hotspot's packets before it sees them

Security software may flag or block the WinDivert driver (a packet-capture
driver is something malware uses too). The files are the unmodified, signed
official release. If `tetherlink start` reports that WinDivert could not be
opened, the message includes the Windows error code and a hint; an antivirus
exclusion for the folder usually helps.

### Updating WinDivert

When the hotspot stops, and when tetherlink exits, it closes its WinDivert
handles and asks Windows to unload the WinDivert driver, so `WinDivert64.sys`
is not left locked and can be replaced right after tetherlink has closed. This
is best effort: if another program still uses WinDivert (another capture or
firewall tool, or a second copy of tetherlink), or Windows refuses, the driver
stays loaded and the file remains locked. Close the other program, then run
`sc stop WinDivert` from an elevated terminal (or reboot) before replacing the
file.

## Usage

1. Download a build and unzip it into a folder that only administrators can
   write to (the programs run with administrator rights and load files from
   their own folder); keep `WinDivert.dll` and `WinDivert64.sys` next to
   `tetherlink.exe`.
2. Copy `config.example.toml` to `tetherlink.toml` next to `tetherlink.exe`
   and set the network name and passphrase (8-63 printable ASCII
   characters; the example's passphrase is refused, choose your own). Without `--config <path>`, tetherlink reads
   `tetherlink.toml` from the folder that holds the executable, whatever the
   terminal's current directory is.
3. From an elevated terminal:

```
tetherlink check-config
tetherlink start
```

`start` runs in the foreground and stops cleanly on Ctrl+C (or when the
console is closed). It starts the access point, finds the hotspot's network
adapter, assigns it the first host address of `network.subnet` (for example
`192.168.137.1`), starts the packet capture and relays traffic. Each new DHCP
lease is logged, and so is the first packet captured from each device ("first
packet from 192.168.137.x"). Every 60 seconds and when it stops, tetherlink
logs a summary with packet counts and the bytes and flows per device; set
`RUST_LOG=debug` to see the packet counts by kind and by reason for dropping.

If Windows stops the access point, or the packet capture fails, tetherlink
tears the whole setup down (the capture first, then the relay, the adapter
address and the access point) and rebuilds it after 2, 4, 8, 16 and 30
seconds, and gives up after five failed attempts in a row. Leases are kept
across rebuilds.

### Hotspot method

`hotspot.method` in the config file decides how the access point is created:

- `"mobile-hotspot"` (default): tetherlink asks Windows to run its own Mobile
  Hotspot (`NetworkOperatorTetheringManager`) with the network name and
  passphrase from the config file. This is the default because it keeps
  devices associated reliably: with a Wi-Fi Direct access point, some
  adapters (seen on a Realtek RTL8822CE that was also connected to a 5 GHz
  network on the same radio) disconnect the devices every few minutes, while
  Windows' Mobile Hotspot on the same radio kept them for as long as it was
  watched.
- `"wifi-direct"`: tetherlink creates a Wi-Fi Direct legacy access point of its
  own (`hotspot.wifi_direct_connections` applies to this method only).
  Windows does not switch Internet Connection Sharing on for it. Choose it if
  Mobile Hotspot does not work on your adapter; if devices keep dropping on an
  adapter such as the Realtek RTL8822CE, go back to `"mobile-hotspot"`.

Either way tetherlink does the rest itself: it answers DHCP, captures the
devices' packets and relays them from the PC. With Mobile Hotspot, Windows
also switches its Internet Connection Sharing on for the hotspot adapter, and
ICS may keep forwarding the devices' traffic (and answering their DNS
queries) next to tetherlink; with a VPN or WARP as the PC's connection those
copies take another path, and the device receives answers from the real
server that it never asked tetherlink for, which resets its connections.
tetherlink therefore captures every packet toward the devices and drops each
one that it did not send itself (the `dropped_foreign_reply` counter, and a
note in the log at Info level the first time), so tetherlink is the only
router in effect. Packets toward the devices on UDP ports 67 and 68 are left
alone when `dhcp.mode = "windows"`.

Dropping those answers is not enough on its own: ICS's NAT also still receives
a copy of every packet a device sends (capturing a packet does not hide it
from ICS) and sends that copy to the internet next to the one tetherlink
relays. A server then sees each connection from two source ports on the PC's
address and answers both, which kills QUIC/HTTP3 (apps such as Instagram and
Threads fail to load) and wastes data on everything else. The
[egress guard](#egress-guard) keeps those copies from leaving the PC. Be aware
of the following with
`"mobile-hotspot"`:

- tetherlink sets the Mobile Hotspot's network name and password. They are
  not put back when tetherlink exits (Windows does not allow reading the old
  password, so it cannot be restored): afterwards Windows' own Mobile Hotspot
  settings show tetherlink's name and password. Mobile Hotspot is stopped on
  exit. If it is already on when tetherlink starts, tetherlink stops it and
  starts it again with its settings (a warning is logged).
- Windows' "turn off hotspot automatically when no device is connected" timer
  is switched off while tetherlink runs (on Windows 10 version 2004 and later)
  and switched back on when it exits.
- Windows needs a connection it can share. By default the one it uses for the
  internet; if that one cannot be shared (a VPN or WARP adapter, for example),
  the first other connected one that can is used. Which one is logged (by
  name only). See [Shared connection](#shared-connection) to choose one
  yourself.
- `network.subnet` must be `192.168.137.0/24`, the address Windows gives its
  Mobile Hotspot (also the default subnet). Use `"wifi-direct"` for another
  subnet.
- If the hotspot is turned off in Windows' settings while tetherlink runs, it
  is treated like any other loss of the access point and rebuilt.
- The radio tuning below applies to both methods.

If you used a custom `network.subnet` before this setting existed, add
`method = "wifi-direct"` to `[hotspot]` to keep that behaviour.

### Shared connection

By default the devices' traffic leaves the PC the way Windows routes it: over
the connection it uses for the internet. To share a particular connection
instead (a second Wi-Fi adapter, Ethernet, a phone's USB tethering, a VPN),
pick it under Settings > Shared connection in the GUI, or set
`hotspot.share_from = "<connection name>"` (the name shown in Settings >
Network). Every relayed connection, DNS query and ping then leaves through
that connection (bound to its address and interface), and the DNS servers of
that connection are asked first. The connection is looked up again every 10
seconds (and at once when a connection to it fails), so a Wi-Fi reconnect, a
new DHCP lease or an adapter that comes back with another interface number is
picked up without restarting. While the chosen connection is down or has no
IPv4 address the log says so once and the devices have no internet; tetherlink
waits for it and does not switch to another connection on its own (only
the automatic choice follows Windows' routing). A name that matches no
connection at all is refused at start. With `"mobile-hotspot"` Windows is asked to share it
too; when it may not (VPNs and tunnels often cannot be shared by Windows),
Mobile Hotspot runs on another connection and the traffic still leaves
through the chosen one.

### DHCP mode

`dhcp.mode` in the config file decides who hands out addresses:

- `"tetherlink"` (default): tetherlink answers DHCP itself, from
  `network.dhcp_range_start` to `dhcp_range_end` (at most 4096 addresses).
  Leases are saved next to the config file as `tetherlink-leases.json`, so
  devices keep their addresses across restarts. List them with
  `tetherlink clients`. Devices listed in `clients.block`, or not in
  `clients.allow` when that list is not empty, get no address: their DHCP
  requests are refused (a NAK, so they drop an address they held) and any
  lease they had is released. Only source addresses with an active lease of
  an allowed device are relayed, so a device that sets a static address by
  hand still gets nothing. It can still join the Wi-Fi network if it knows
  the passphrase, so allow/block is not a substitute for a strong passphrase.
- `"windows"`: tetherlink leaves DHCP (UDP ports 67 and 68) alone and Windows'
  own sharing service hands out the addresses; every packet from the hotspot
  subnet is relayed. The client list and `clients.allow`/`block` do not apply.

### Capture mode

`capture.mode` in the config file decides how packets that are addressed to
other hosts reach tetherlink:

- `"forward"` (default): tetherlink temporarily enables IP forwarding on the hotspot
  interface only (not on any other interface, and not the global setting) and
  captures the forwarded packets as well. All of them are taken by tetherlink
  and relayed like in `"local"` mode; Windows itself forwards nothing. The
  setting is put back when tetherlink exits, also when the hotspot fails and
  is rebuilt. If tetherlink is killed without a chance to clean up, the next
  `tetherlink start` restores it first (a small `tetherlink-forwarding.json`
  next to the lease file records this while forwarding is on).
- `"local"`: tetherlink tries the packet capture without changing any system
  setting. On many systems Windows then hands the capture only the packets
  addressed to the PC itself: devices get an address and DNS answers, but no
  internet access.

Keep `"forward"` unless no system setting may be changed at all. The policy is the same in both modes:
which devices are relayed, and which destinations are refused (this PC,
other devices on the hotspot). In `"forward"` mode the forwarded packets are
selected by their source address, the hotspot subnet; a device that sends
packets with a source address outside it is not covered.

If the PC is also connected to Wi-Fi, the hotspot shares that radio and runs
on the same band and channel; devices that only support 2.4 GHz cannot join a
5 GHz hotspot.

### Egress guard

`capture.block_ics_copies` (default `true`, `capture.mode = "forward"` only)
turns on the egress guard. While Windows' Internet Connection Sharing is on
(`hotspot.method = "mobile-hotspot"`), its NAT sends a translated copy of
every packet a device sends toward the internet, next to the connection
tetherlink makes from the PC. Those copies have the PC's address as source
and keep the device's IP TTL (64 for phones, at most one less after
forwarding), while the packets of the PC's own sockets, tetherlink's included,
leave with the PC's default TTL (normally 128).

The guard therefore also captures outbound TCP and UDP packets (not
multicast or broadcast) with neither address in the hotspot subnet and a TTL
other than the PC's default. For each one tetherlink checks whether a device
sent a packet to the same protocol, address and port in the last 10 seconds:
if so, it is ICS's copy and is dropped; if not (another virtual machine's
traffic, an app that sets its own TTL), it is put back on its way unchanged,
with the WinDivert address it was captured with. Such a packet is only lost
when the capture queue overflows. The `relay stats` line shows
`egress guard: dropped_ics_copy=N (forward=F network=W) egress_passed=P`: copies
dropped, by the capture layer that caught them, and other packets put back. Set
the log level to Trace to see each of them. Set `block_ics_copies = false` to
capture exactly what is described above without the guard.

Limitations: a device whose packets still carry the same TTL as the PC's
default after being forwarded is not covered (its ICS copy cannot be told
from the PC's own traffic by TTL and is not captured). The guard is a
workaround for ICS: with `hotspot.method = "wifi-direct"` ICS is off, there are
no copies, and everything the guard captures is put back unchanged (set
`block_ics_copies = false` to avoid even that).

### Limitations

- A TCP connection that cannot be made is shown to the device as a connection
  that opens and closes at once, not as a refusal.
- DNS answers larger than one packet (1472 bytes) are cut short and flagged
  so the device retries over TCP.
- Fragmented TCP and ICMP packets larger than one packet once put together
  are not relayed (devices do not send those in practice).

### Troubleshooting

If a device gets an address and can ping `192.168.137.1` but has no internet,
check the log. The capture is meant to see packets addressed to hosts other
than the PC (that is what makes the relay work); if tetherlink reports that
clients were heard but no packet for another host was captured, Windows does
not hand those packets to the capture driver on this system. Please open an
issue with the log, and try `dhcp.mode = "windows"` only if the device does
not get an address at all. If `capture.mode` is set to `"local"`, set it to
`"forward"` (the default) first.

If pages keep asking devices to prove they are human (Cloudflare and similar
checks), games lose their connection or voice calls drop, look at the
`relay stats` lines in the log: a growing `capture queue overflow` means
tetherlink could not keep up; set the GUI's log Level to Debug (or `RUST_LOG=tetherlink=debug`) to see the
UDP counters (`udp_queue_full`, `udp_send_failed`, `udp_filtered`). If the PC
has more than one connection (Wi-Fi and Ethernet, a VPN), choose the
[shared connection](#shared-connection) so all traffic leaves through the same
one: sites that see a device's requests arrive from changing addresses tend to
ask it to verify again.

If apps that use QUIC/HTTP3 (Instagram, Threads, YouTube) fail to load while
plain web pages work, or the log at Trace level shows servers answering a
device through ICS (`dropped foreign reply` for nearly every flow), check the
`egress guard:` line of the `relay stats`: `dropped_ics_copy` should be
growing with the traffic. If it stays 0 while `dropped_foreign_reply` grows,
the copies were not caught: check that `capture.block_ics_copies` is not
`false`, that `capture.mode` is `"forward"`, and send the log with an issue
(the device's TTL may equal the PC's default, see
[Egress guard](#egress-guard)).

If devices lose the internet after the PC's own connection changed (Wi-Fi
reconnect, roaming, wake from sleep, a new network), nothing needs doing:
the upstream connection, the DNS servers and the PC's own addresses are read
again every 10 seconds, when an address of the PC changes and when a
connection fails, and the log says what it found. In the `relay stats` lines:

- `upstream: Home Wi-Fi, 192.168.1.50, if 7` is where the devices' traffic
  leaves now (`automatic, ...` follows Windows' routing). `not connected (...)`
  means the shared connection is down or has no IPv4 address.
- `upstream changed: A -> B`, `shared connection "X" is not connected (...);
  waiting for it` and `... is connected again` are logged once per change.
- `details:` lists what failed on the way out, when it is not zero:
  `dns_failed` (DNS queries no server answered), `udp_open_failed` (a UDP
  socket could not be bound to the upstream), `tcp_connect_failed` and
  `tcp_connect_timeout` (connects that failed, and those among them that hung
  until the timeout) and `upstream_not_connected` (attempts refused while the
  shared connection was down). `dropped_foreign_reply` counts packets toward
  a device that Windows sent or forwarded and tetherlink dropped (see
  [Hotspot method](#hotspot-method)); it is not an error. A WARN with the error is logged for each kind
  at most every 30 seconds, and the GUI shows "Upstream not connected" or
  "Upstream errors" under the header. If the numbers keep growing while the
  upstream line looks right, the problem is beyond the PC (its internet
  connection or its DNS servers).

If devices drop off the hotspot now and then (a phone reports "IP
configuration failure" or "no internet" and reconnects or gives up), check
whether `hotspot.method` is `"wifi-direct"`: that kind of access point was
seen to lose its devices every few minutes on some adapters (a Realtek
RTL8822CE, for example), and `"mobile-hotspot"` (the default) does not. With
`"wifi-direct"`, also check
`hotspot.wifi_direct_connections`: answering Wi-Fi Direct connection requests
from nearby devices that never complete was seen to disconnect the other
devices each time a request timed out, so it is off by default; devices
joining with the SSID and passphrase do not need it.

### Wi-Fi band

`hotspot.band` (also "Wi-Fi band" in the GUI) chooses the band of the access
point: `"auto"` (default, Windows chooses), `"2.4ghz"`, `"5ghz"` or `"6ghz"`.
2.4 GHz is the most compatible with devices; 5 GHz is faster but can conflict
when the PC itself is connected to Wi-Fi on another 5 GHz channel (the same
radio can only use one), which Windows reports as "the Wi-Fi band is in use by
another connection": then pick another band. The setting applies to
`"mobile-hotspot"` only. If the adapter or Windows does not support the chosen
band, tetherlink logs a warning and falls back to `"auto"`. Windows has no band
setting for Wi-Fi Direct: with `"wifi-direct"` a band other than `"auto"` is
ignored, with a warning.

### Radio tuning

The hotspot shares the PC's Wi-Fi radio. When the PC is also connected to a
Wi-Fi network, background scanning and Wi-Fi power saving on that connection
can interrupt the hotspot and make its devices drop off for a moment. While
tetherlink runs it therefore asks Windows to pause background Wi-Fi scanning
and disables Wi-Fi power saving; both are restored on exit (and, for the power
setting, at the next start if tetherlink was killed, using a small
`tetherlink-radio.json` next to the lease file). The log says what was
applied. If Windows may still turn the Wi-Fi adapter off to save power, the
log suggests clearing "Allow the computer to turn off this device to save
power" for it in Device Manager. Set `radio.tune = false` to change nothing.

## GUI

`tetherlink-gui.exe` is a small window with a tray icon around the same
engine as `tetherlink start`. Start it by double-clicking it; Windows asks for
administrator rights (the prompt is part of the program, it needs them for the
same reasons as the command line). Keep it in the folder with
`WinDivert.dll` and `WinDivert64.sys`, like `tetherlink.exe`. It reads and
writes `tetherlink.toml` in its own folder; on the first start, when there is
none, it creates one with a randomly generated passphrase.

- Header: the state (stopped, starting, running, restarting, stopping; a
  failure is shown with its reason) and a Start/Stop button. While running, a
  line shows the connection the traffic leaves through, in red when the shared
  connection is not connected and in amber when upstream connections keep
  failing. Starting and
  stopping never freeze the window.
- Hotspot: the network name and the passphrase, which is hidden until you
  press Show. Copy puts the passphrase on the clipboard, where other programs
  and the clipboard history can read it. While the hotspot runs this shows what
  it was started with; settings saved since apply the next time it starts.
- Devices: the current download and upload speed of all devices together
  (and the highest of this run), then per device its address, MAC address and
  host name (when the device was given an address by tetherlink), current
  download and upload speed, bytes received and sent and open flows,
  refreshed every second. Speeds are in bits per second, averaged over the
  last few seconds; they measure what the devices actually use, not the
  connection's capacity. A device counts as connected while it is
  listed: it drops off the list after 3 minutes without a packet from it (or
  an address request), is greyed out as idle after one minute, and the "Last
  seen" column says how long ago it was heard. A phone that is only asleep
  comes back with its next packet.
- Settings: network name, passphrase, hotspot method, capture mode and the
  [shared connection](#shared-connection) (a list of the PC's network
  connections; Refresh reads it again). They are checked with
  the same rules as the config file and written into `tetherlink.toml`; all
  other settings and the comments in the file are kept, and a missing file is
  created from the example. The passphrase of the example config is refused.
  Changes apply the next time the hotspot starts.
- Log: the last 5000 lines. The Level picker above it changes the detail
  while tetherlink runs: Info (the default), Debug (also every failed
  connection and DNS query, the first thing to turn on when something does
  not work) and Trace (also every TCP segment to and from the clients:
  flags, sequence and acknowledgement numbers, window, size and whether
  the checksum is valid; it fills the log in a minute or two). Copy all puts every line, with the version, on the
  clipboard. `RUST_LOG` still sets the starting filter when it is set.

Closing the window hides it in the notification area (it may sit under the
arrow). The tray icon turns green while the hotspot runs, its tooltip shows
the state and the number of devices, a click opens the window again, and its
menu has Open, Start/Stop and Quit. Quit stops the hotspot with the same
cleanup as Ctrl+C in `tetherlink start` (capture first, forwarding restored,
access point stopped) and then exits, waiting at most ten seconds. Logging
off or shutting down Windows stops the hotspot the same way.

The footer shows the version and the commit the build was made from, for
example `tetherlink v0.4.1 (abc1234)` (`-dirty` for uncommitted changes); the
same is in `tetherlink --version` and the first log line.

Only one hotspot can run at a time: if `tetherlink start` or another window is
already running, the second one says so instead of starting.

## Debugging with an MCP client

`tetherlink mcp` is a read-only MCP server over stdio, for looking into a
problem with an assistant. It opens no port, needs no administrator rights (use
a normal terminal) and changes nothing. It does not talk to a running hotspot:
it reads the config file, the files next to it and a log that you saved.

| Tool | What it returns |
|---|---|
| `config_check` | whether the config file is accepted, its settings without names or passphrase, hints |
| `leases` | DHCP leases in pages, MAC addresses cut to the last byte |
| `runtime_state` | the markers of changed settings, the WinDivert files, the lease file |
| `log_lines` | lines of a saved log (**Copy all** in the window, or the console output of `tetherlink start`) in pages |

`log_lines` reads only `.log` and `.txt` files in a folder given at start:

```
claude mcp add --scope local tetherlink-debug -- <folder>\tetherlink.exe mcp --logs <log folder>
```

`.mcp.json` in this repository starts a local build (`TETHERLINK_EXE` names
another program). Network names, the passphrase, host names, MAC addresses,
public addresses, DNS names and user folders are hidden; private addresses stay. A line longer than
16 KiB is not shown at all.
When the config file cannot be read, no log is shown, because the names to hide
are not known. A log from another PC is redacted by its form only, so look at it
before you rely on that. Log text is untrusted data.

## Building

The main build runs on GitHub Actions with GitHub-hosted runners (`Build
(Windows)` workflow, started manually), and releases come from there. CircleCI
is the second option, see below. Locally on Windows:

```
cargo build --release --target x86_64-pc-windows-msvc
```

This builds `tetherlink.exe` and `tetherlink-gui.exe`; both are in the
release package. The GUI's icon and administrator manifest are embedded when
building on Windows (the resource compiler from the Windows SDK is needed;
without it the build warns and the GUI is built without the manifest, so it
does not ask for administrator rights itself).

CircleCI (`.circleci/config.yml`), the second option, runs the same Windows
checks and builds the same zip. It is manual-only, because minutes cost money:
in the CircleCI web app, open the project, choose **Trigger Pipeline** and the
branch, add the parameter `target` = `windows`, then **Run Pipeline** (a tag is
started through the CircleCI API). It costs an estimated 800 credits a run (not
measured). The zip is a job artifact and, like the log, public.

## License

Apache-2.0. Release packages bundle WinDivert, see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
