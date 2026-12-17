//! Packet capture and injection on the hotspot interface with WinDivert.
//!
//! WinDivert's network layer hands tetherlink every IPv4 packet that clients
//! send to this PC on the hotspot interface (the matching packets are taken
//! away from Windows, which therefore never processes them) and lets it inject
//! packets back. With `capture.mode = "forward"` a second handle on the
//! forward layer takes the packets Windows would route to other hosts (there
//! the packets are never reinjected: tetherlink relays them itself). Both
//! handles also take what Windows sends or forwards *to* the clients, which is
//! dropped: tetherlink is the only thing that delivers packets to them. The
//! driver (`WinDivert64.sys`) and `WinDivert.dll` are loaded at runtime from
//! the folder of the executable.
//!
//! Each handle's capture runs on a dedicated blocking thread and one more
//! thread injects, all bridged to the async side by bounded channels (see
//! `Wire`).

use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU32, AtomicU64},
        Arc, Mutex,
    },
};

use tokio::sync::mpsc;

use crate::config::{CaptureMode, DhcpMode, Subnet};

#[cfg(not(windows))]
pub use other::{open, Guard};
#[cfg(windows)]
pub use win::{open, Guard};

/// Packets queued between a WinDivert thread and the relay, per direction.
#[cfg_attr(not(windows), allow(dead_code))]
const CHANNEL_PACKETS: usize = 2048;

/// Where a packet was captured, or has to be injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// Packets addressed to this PC (the gateway address, DHCP, ...) and
    /// injection of packets that come from this PC.
    Network,
    /// Packets Windows would route to another host, and the injection of
    /// packets that come from another host: the kernel sends them on to the
    /// client as if they had been routed.
    Forward,
}

/// The `WINDIVERT_ADDRESS` (WinDivert 2.2, 80 bytes) a packet was captured
/// with, exactly as the driver filled it in: direction, interface indexes,
/// checksum flags and all. Re-injecting a packet with it puts the packet back
/// on its way as if it had never been captured.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RawAddress(pub [u8; 80]);

impl std::fmt::Debug for RawAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RawAddress(flags={:#x})",
            u32::from_ne_bytes([self.0[8], self.0[9], self.0[10], self.0[11],])
        )
    }
}

/// A packet captured from a client (or, with the egress guard, a packet that
/// is on its way out of this PC without being a client's or the PC's own).
#[derive(Debug)]
pub struct Captured {
    pub layer: Layer,
    pub packet: Vec<u8>,
    /// What the driver captured the packet with; `None` for packets that did
    /// not come from the driver (tests).
    pub address: Option<RawAddress>,
}

/// A packet to inject: toward a client, or (with `address`) back where a
/// captured packet was going.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug)]
pub struct Outgoing {
    pub layer: Layer,
    pub packet: Vec<u8>,
    /// `None`: an outbound packet toward a client (the address is built for
    /// the layer). `Some`: injected with exactly this address, for a packet
    /// that is passed on unchanged.
    pub address: Option<RawAddress>,
}

impl Outgoing {
    /// A packet toward a client.
    pub fn new(layer: Layer, packet: Vec<u8>) -> Self {
        Self {
            layer,
            packet,
            address: None,
        }
    }

    /// A captured packet put back unchanged, with the address it had.
    pub fn pass_through(layer: Layer, packet: Vec<u8>, address: Option<RawAddress>) -> Self {
        Self {
            layer,
            packet,
            address,
        }
    }
}

/// The WinDivert filters of a session: one per capture handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filters {
    /// Network layer: traffic addressed to this PC.
    pub network: String,
    /// Forward layer (`capture.mode = "forward"` only).
    pub forward: Option<String>,
}

impl Filters {
    /// `egress_ttl` turns the egress guard on: `Some(ttl)` with the PC's default
    /// IPv4 TTL (see [`capture_filter`] and [`forward_filter`]), `None` leaves
    /// the filters as they were before the guard.
    pub fn new(
        mode: CaptureMode,
        if_index: u32,
        subnet: Subnet,
        dhcp: DhcpMode,
        egress_ttl: Option<u8>,
    ) -> Self {
        Self {
            network: capture_filter(if_index, subnet, dhcp, egress_ttl),
            forward: (mode == CaptureMode::Forward).then(|| forward_filter(subnet, egress_ttl)),
        }
    }
}

/// The egress guard's clause, shared by both filters: a TCP or UDP packet
/// with neither address in the hotspot subnet (so not a client's packet, nor
/// one addressed to a client), not multicast or broadcast, and whose TTL is
/// not `ttl`.
///
/// Internet Connection Sharing's NAT (on with Windows' Mobile Hotspot) still
/// gets its own copy of every client packet and sends it upstream next to the
/// one tetherlink relays. That copy has the PC as its source and keeps the
/// client's TTL (64 or 63 for phones), while the PC's own packets, tetherlink's
/// relay sockets included, leave with the PC's default TTL. The TTL test is
/// what keeps all of the PC's own traffic out of the capture in the kernel;
/// what is captured is judged by the relay (see `relay::ics`).
fn egress_clause(subnet: Subnet, ttl: u8) -> String {
    let (first, last) = (subnet.network(), subnet.broadcast());
    format!(
        "(tcp or udp) and (ip.SrcAddr < {first} or ip.SrcAddr > {last}) and \
         (ip.DstAddr < {first} or ip.DstAddr > {last}) and ip.TTL != {ttl} and \
         ip.DstAddr < {multicast}",
        multicast = Ipv4Addr::new(224, 0, 0, 0)
    )
}

/// The network-layer filter. Two kinds of IPv4 packet are taken:
///
/// - inbound on the hotspot interface from addresses of the hotspot subnet
///   (TCP, UDP and ICMP): what the clients send to this PC;
/// - outbound to an address of the hotspot subnet (any protocol, loopback
///   excluded): what Windows itself sends to a client (Internet Connection
///   Sharing's DNS proxy answers, ICMP errors, its DHCP server, ...). The relay
///   drops all of it, so that the only packets a client receives are the ones
///   tetherlink injects.
///
/// Dropping is safe because tetherlink's own injections are not captured again:
/// both handles open with priority 0, and WinDivert never hands a packet that
/// a handle injected to a handle of equal or higher priority (it only reaches
/// handles of a lower priority, and tetherlink has none). tetherlink
/// also never sends anything to a client through an OS socket: DHCP and DNS
/// replies are injected like the relayed traffic.
///
/// In `Tetherlink` DHCP mode a DHCP request from a client that has no address
/// yet (source 0.0.0.0, UDP port 67) is captured as well. In `Windows` mode UDP
/// ports 67 and 68 are left alone in both directions so that Windows' own
/// sharing service can run the DHCP exchange.
///
/// With the egress guard (`egress_ttl` is `Some`) a third kind is taken:
/// outbound TCP and UDP packets that are neither from nor to the hotspot
/// subnet and whose TTL is not the PC's default (see [`egress_clause`]).
///
/// IPv6 is not captured, so Windows handles it as it normally would and does
/// not forward it: clients fall back to IPv4.
pub fn capture_filter(
    if_index: u32,
    subnet: Subnet,
    dhcp: DhcpMode,
    egress_ttl: Option<u8>,
) -> String {
    let (first, last) = (subnet.network(), subnet.broadcast());
    let from_clients = match dhcp {
        DhcpMode::Tetherlink => format!(
            "((ip.SrcAddr >= {first} and ip.SrcAddr <= {last}) or \
             (udp and udp.DstPort == 67 and ip.SrcAddr == {unspecified}))",
            unspecified = Ipv4Addr::UNSPECIFIED
        ),
        DhcpMode::Windows => format!(
            "ip.SrcAddr >= {first} and ip.SrcAddr <= {last} and \
             (udp? udp.DstPort != 67 and udp.DstPort != 68: true)"
        ),
    };
    let to_clients = match dhcp {
        DhcpMode::Tetherlink => format!("ip.DstAddr >= {first} and ip.DstAddr <= {last}"),
        DhcpMode::Windows => format!(
            "ip.DstAddr >= {first} and ip.DstAddr <= {last} and \
             (udp? udp.SrcPort != 67 and udp.DstPort != 68: true)"
        ),
    };
    let egress = egress_ttl
        .map(|ttl| {
            format!(
                " or (outbound and loopback == 0 and {})",
                egress_clause(subnet, ttl)
            )
        })
        .unwrap_or_default();
    format!(
        "ip and ((inbound and ifIdx == {if_index} and (tcp or udp or icmp) and {from_clients}) \
         or (outbound and loopback == 0 and {to_clients}){egress})"
    )
}

/// The forward-layer filter: every IPv4 packet with an address of the hotspot
/// subnet as its source (a client's packet) or as its destination (a packet
/// Windows forwards to a client, such as Internet Connection Sharing relaying
/// the real server's reply; the relay drops it, since tetherlink delivers the
/// replies itself). There is no interface test: at this layer `ifIdx` is the
/// interface the packet leaves on, not the one it came in on, so the addresses
/// are all that identifies a client's packets. All protocols are taken (not only
/// TCP, UDP and ICMP), so that nothing from or to a client is left for Windows
/// to forward as it is.
///
/// Packets tetherlink injects on this layer are not captured again, see
/// [`capture_filter`].
///
/// The gateway address is the PC itself. Windows can send the PC's own
/// connections with that source address (the hotspot interface has forwarding
/// on), and they then pass this layer on their way to the upstream. They are
/// the PC's traffic, not a client's, so they are left alone; taking them
/// broke the PC's own internet while tetherlink ran.
///
/// With the egress guard (`egress_ttl` is `Some`) the packets that Internet
/// Connection Sharing's NAT forwards on for the clients are taken as well:
/// TCP and UDP with neither address in the subnet and a TTL other than the
/// PC's default (see [`egress_clause`]).
pub fn forward_filter(subnet: Subnet, egress_ttl: Option<u8>) -> String {
    let (first, last, gateway) = (subnet.network(), subnet.broadcast(), subnet.gateway());
    let egress = egress_ttl
        .map(|ttl| format!(" or ({})", egress_clause(subnet, ttl)))
        .unwrap_or_default();
    format!(
        "ip and ip.SrcAddr != {gateway} and ip.DstAddr != {gateway} and \
         ((ip.SrcAddr >= {first} and ip.SrcAddr <= {last}) or \
         (ip.DstAddr >= {first} and ip.DstAddr <= {last}){egress})"
    )
}

/// Counters and the final status shared with the WinDivert threads.
#[derive(Debug, Default)]
pub struct WireIo {
    /// Captured packets dropped because the relay could not keep up.
    pub capture_overflow: AtomicU64,
    pub injected: AtomicU64,
    pub inject_errors: AtomicU64,
    /// Win32 error code of the latest failed injection.
    pub last_inject_error: AtomicU32,
    /// Why the capture stopped, when it was not asked to.
    pub stop_reason: Mutex<Option<String>>,
}

/// The async side of the packet capture: complete IPv4 packets arrive on `rx`,
/// packets to inject toward the hotspot's clients go to `tx`.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Wire {
    pub rx: mpsc::Receiver<Captured>,
    pub tx: mpsc::Sender<Outgoing>,
    pub io: Arc<WireIo>,
}

/// A hint for the Win32 error code `WinDivertOpen` failed with.
#[cfg_attr(not(windows), allow(dead_code))]
fn open_error_hint(code: u32) -> &'static str {
    match code {
        2 | 3 => "WinDivert64.sys is missing: keep it next to tetherlink.exe",
        5 => "access denied: run tetherlink from an elevated (administrator) terminal",
        87 => "the driver rejected the capture filter",
        577 => {
            "Windows rejected the driver's signature: the driver file may be damaged or \
                modified, or Windows is too old"
        }
        654 => "an earlier WinDivert driver is still loading or unloading: try again, or reboot",
        1275 => {
            "the driver was blocked: antivirus or other security software, or the \
                 Windows driver block list, may be preventing it from loading"
        }
        1058 | 1060 | 1062 => "the WinDivert driver service could not be started or was removed",
        _ => "unexpected error",
    }
}

#[cfg(windows)]
mod win {
    use std::{
        ffi::c_void,
        io,
        mem::size_of,
        os::windows::ffi::OsStrExt,
        sync::{
            atomic::{AtomicBool, Ordering},
            OnceLock,
        },
        thread::JoinHandle,
    };

    use anyhow::{anyhow, bail, Context, Result};
    use tracing::{debug, info, warn};
    use windows::{
        core::{PCSTR, PCWSTR},
        Win32::System::LibraryLoader::{
            GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        },
    };

    use super::*;

    const DLL_NAME: &str = "WinDivert.dll";
    /// `WINDIVERT_LAYER_NETWORK`.
    const LAYER_NETWORK: i32 = 0;
    /// `WINDIVERT_LAYER_NETWORK_FORWARD`.
    const LAYER_NETWORK_FORWARD: i32 = 1;
    /// `WINDIVERT_SHUTDOWN_BOTH`.
    const SHUTDOWN_BOTH: i32 = 3;
    /// `WINDIVERT_MTU_MAX`: the largest packet the driver can deliver.
    const MTU_MAX: usize = 40 + 0xffff;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    const ERROR_NO_DATA: i32 = 232;
    /// Logged injection failures: the first few, to show what is going on
    /// without flooding the console.
    const LOGGED_INJECT_ERRORS: u64 = 5;

    // Bits of the 32-bit word that follows the timestamp in WINDIVERT_ADDRESS
    // (WinDivert 2.2 `windivert.h`; MSVC allocates bit-fields from the least
    // significant bit).
    const ADDR_OUTBOUND: u32 = 1 << 17;
    /// IPChecksum, TCPChecksum, UDPChecksum: the checksums are already valid.
    const ADDR_CHECKSUMS_VALID: u32 = (1 << 21) | (1 << 22) | (1 << 23);

    /// `WINDIVERT_ADDRESS` of WinDivert 2.2: 80 bytes. `data` is the layer
    /// union (at the network layer `IfIdx` then `SubIfIdx`, both u32).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Address {
        timestamp: i64,
        /// Layer:8, Event:8, Sniffed, Outbound, Loopback, Impostor, IPv6,
        /// IPChecksum, TCPChecksum, UDPChecksum (1 bit each), Reserved1:8.
        flags: u32,
        reserved2: u32,
        data: [u8; 64],
    }

    const _: () = assert!(size_of::<Address>() == 80);
    const _: () = assert!(std::mem::offset_of!(Address, flags) == 8);
    const _: () = assert!(std::mem::offset_of!(Address, data) == 16);

    impl Address {
        fn zeroed() -> Self {
            Self {
                timestamp: 0,
                flags: 0,
                reserved2: 0,
                data: [0; 64],
            }
        }

        /// The address as the driver filled it in, kept byte for byte.
        fn to_raw(self) -> RawAddress {
            // SAFETY: `Address` is 80 bytes of plain integers without padding
            // (asserted above), so every bit pattern is a valid `[u8; 80]`.
            RawAddress(unsafe { std::mem::transmute::<Address, [u8; 80]>(self) })
        }

        fn from_raw(raw: RawAddress) -> Self {
            // SAFETY: as above, and every bit pattern is a valid `Address`.
            unsafe { std::mem::transmute::<[u8; 80], Address>(raw.0) }
        }

        /// An address for injecting a packet toward the clients. The checksum
        /// flags are set: tetherlink computes valid IP, TCP and UDP checksums
        /// itself, so neither the driver nor the network card's checksum
        /// offload has to touch them.
        ///
        /// On the network layer the packet is injected into the outbound path
        /// and the interface fields are ignored: the route to the client picks
        /// the interface. On the forward layer the packet is injected as a
        /// forwarded one, which leaves on the interface in `IfIdx` (the
        /// hotspot's).
        fn outbound(layer: Layer, hotspot_if: u32) -> Self {
            let mut address = Self::zeroed();
            address.flags = ADDR_OUTBOUND | ADDR_CHECKSUMS_VALID;
            if layer == Layer::Forward {
                address.flags |= LAYER_NETWORK_FORWARD as u32;
                address.data[..4].copy_from_slice(&hotspot_if.to_ne_bytes());
            }
            address
        }
    }

    type OpenFn = unsafe extern "C" fn(*const u8, i32, i16, u64) -> *mut c_void;
    type RecvFn =
        unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut u32, *mut Address) -> i32;
    type SendFn =
        unsafe extern "C" fn(*mut c_void, *const c_void, u32, *mut u32, *const Address) -> i32;
    type ShutdownFn = unsafe extern "C" fn(*mut c_void, i32) -> i32;
    type CloseFn = unsafe extern "C" fn(*mut c_void) -> i32;
    type SetParamFn = unsafe extern "C" fn(*mut c_void, i32, u64) -> i32;

    /// `WINDIVERT_PARAM_QUEUE_LENGTH` and `WINDIVERT_PARAM_QUEUE_SIZE`, and
    /// the largest values WinDivert 2.2 accepts. The driver keeps captured
    /// packets in this queue until tetherlink reads them; the defaults (4096
    /// packets, 4 MiB) can fill during a burst, and the driver then drops
    /// packets without anyone seeing it.
    const PARAM_QUEUE_LENGTH: i32 = 0;
    const PARAM_QUEUE_SIZE: i32 = 2;
    const QUEUE_LENGTH_MAX: u64 = 16_384;
    const QUEUE_SIZE_MAX: u64 = 32 * 1024 * 1024;

    /// What `GetProcAddress` returns, before it is given its real signature.
    type Proc = unsafe extern "system" fn() -> isize;

    /// The WinDivert entry points, resolved from the DLL next to the executable.
    struct Api {
        open: OpenFn,
        recv: RecvFn,
        send: SendFn,
        shutdown: ShutdownFn,
        close: CloseFn,
        /// Optional: only used to enlarge the driver's queue.
        set_param: Option<SetParamFn>,
    }

    fn api() -> Result<&'static Api> {
        static API: OnceLock<std::result::Result<Api, String>> = OnceLock::new();
        API.get_or_init(|| load_api().map_err(|e| format!("{e:#}")))
            .as_ref()
            .map_err(|e| anyhow!("{e}"))
    }

    fn load_api() -> Result<Api> {
        let exe = std::env::current_exe().context("locating the tetherlink executable")?;
        let dll = exe.with_file_name(DLL_NAME);
        if !dll.is_file() {
            bail!(
                "{} not found next to tetherlink.exe ({}); keep WinDivert.dll and \
                 WinDivert64.sys in the same folder as the executable",
                DLL_NAME,
                dll.display()
            );
        }
        let wide: Vec<u16> = dll.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: `wide` is a NUL-terminated absolute path that outlives the call.
        let module = unsafe {
            LoadLibraryExW(
                PCWSTR(wide.as_ptr()),
                None,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .with_context(|| {
            format!(
                "loading {} (antivirus software may have blocked it, or it is not the 64-bit \
                 version)",
                dll.display()
            )
        })?;
        let symbol = |name: &'static [u8]| -> Result<Proc> {
            debug_assert_eq!(name.last(), Some(&0));
            // SAFETY: `module` is a loaded module and `name` is NUL-terminated.
            unsafe { GetProcAddress(module, PCSTR(name.as_ptr())) }.ok_or_else(|| {
                anyhow!(
                    "{DLL_NAME} has no function {}: wrong WinDivert version (2.2 is required)",
                    String::from_utf8_lossy(&name[..name.len() - 1])
                )
            })
        };
        // SAFETY: the signatures match the WinDivert 2.2 header (`windivert.h`);
        // all of them take and return plain integers and pointers.
        unsafe {
            Ok(Api {
                open: std::mem::transmute::<Proc, OpenFn>(symbol(b"WinDivertOpen\0")?),
                recv: std::mem::transmute::<Proc, RecvFn>(symbol(b"WinDivertRecv\0")?),
                send: std::mem::transmute::<Proc, SendFn>(symbol(b"WinDivertSend\0")?),
                shutdown: std::mem::transmute::<Proc, ShutdownFn>(symbol(b"WinDivertShutdown\0")?),
                close: std::mem::transmute::<Proc, CloseFn>(symbol(b"WinDivertClose\0")?),
                set_param: symbol(b"WinDivertSetParam\0")
                    .ok()
                    .map(|proc| std::mem::transmute::<Proc, SetParamFn>(proc)),
            })
        }
    }

    /// An open WinDivert handle, closed when dropped.
    struct Handle {
        raw: *mut c_void,
        api: &'static Api,
    }

    // SAFETY: WinDivert handles may be used from several threads at once
    // (receiving on one while sending on another is the documented use).
    unsafe impl Send for Handle {}
    unsafe impl Sync for Handle {}

    impl Handle {
        fn open(api: &'static Api, filter: &str, layer: i32, name: &str) -> Result<Self> {
            let c_filter: Vec<u8> = filter.bytes().chain([0]).collect();
            // SAFETY: `c_filter` is a NUL-terminated string that outlives the call.
            let raw = unsafe { (api.open)(c_filter.as_ptr(), layer, 0, 0) };
            if raw as isize == -1 || raw.is_null() {
                let error = io::Error::last_os_error();
                let code = error.raw_os_error().unwrap_or(0) as u32;
                bail!(
                    "WinDivertOpen ({name} layer) failed with Win32 error {code}: {} ({error})",
                    open_error_hint(code)
                );
            }
            debug!(%filter, "{name} layer capture filter");
            if let Some(set_param) = api.set_param {
                for (param, value) in [
                    (PARAM_QUEUE_LENGTH, QUEUE_LENGTH_MAX),
                    (PARAM_QUEUE_SIZE, QUEUE_SIZE_MAX),
                ] {
                    // SAFETY: `raw` is the handle just opened; the parameter
                    // ids and values are within WinDivert 2.2's ranges.
                    if unsafe { set_param(raw, param, value) } == 0 {
                        let error = io::Error::last_os_error();
                        warn!("could not enlarge the {name} layer capture queue: {error}");
                    }
                }
            }
            Ok(Self { raw, api })
        }

        fn shutdown(&self) {
            // SAFETY: the handle is open for as long as `self` exists.
            unsafe { (self.api.shutdown)(self.raw, SHUTDOWN_BOTH) };
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: `raw` is a handle returned by WinDivertOpen, closed once.
            unsafe { (self.api.close)(self.raw) };
        }
    }

    /// Stops the WinDivert driver service when dropped. Declared last in
    /// `Handles`, so it runs after the handles are closed: a driver that
    /// still has handles open cannot be unloaded.
    struct DriverRelease;

    impl Drop for DriverRelease {
        fn drop(&mut self) {
            crate::driver::stop_service();
        }
    }

    /// The capture handles of a session, shared by the WinDivert threads.
    /// When the last reference goes the handles are closed (in field order),
    /// and then the driver is stopped. It exists only once WinDivert has been
    /// opened by this process, so a process that never opened it never stops
    /// the driver.
    struct Handles {
        network: Handle,
        forward: Option<Handle>,
        /// Set before the handles are shut down on purpose.
        closing: AtomicBool,
        /// Keep last: dropped after the handles above.
        _release: DriverRelease,
    }

    impl Handles {
        fn handle(&self, layer: Layer) -> &Handle {
            match layer {
                Layer::Network => &self.network,
                Layer::Forward => self.forward.as_ref().unwrap_or(&self.network),
            }
        }

        /// Wake every thread blocked on a handle.
        fn shutdown(&self) {
            self.network.shutdown();
            if let Some(forward) = &self.forward {
                forward.shutdown();
            }
        }
    }

    /// Stops the capture when dropped: the threads are woken and joined, so
    /// nothing is taken from Windows afterwards, then the handles are closed
    /// (they go with the last reference, which this is by then) and the
    /// driver is asked to unload so that `WinDivert64.sys` is not left locked.
    pub struct Guard {
        // Dropped after the `drop` below has joined the threads.
        handles: Arc<Handles>,
        recv_threads: Vec<JoinHandle<()>>,
        send_thread: Option<JoinHandle<()>>,
        /// A sender of the injection channel, to wake the sending thread.
        wake: Option<mpsc::Sender<Outgoing>>,
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            self.handles.closing.store(true, Ordering::SeqCst);
            self.handles.shutdown();
            for thread in self.recv_threads.drain(..) {
                let _ = thread.join();
            }
            // The relay still holds senders, so the sending thread would sit
            // in `blocking_recv`: an empty packet wakes it, it sees `closing`
            // and ends. If the channel is full it is busy and sees the flag
            // on its next packet.
            if let Some(wake) = self.wake.take() {
                let _ = wake.try_send(Outgoing::new(Layer::Network, Vec::new()));
            }
            if let Some(thread) = self.send_thread.take() {
                let _ = thread.join();
            }
            debug!("packet capture stopped");
        }
    }

    /// Start capturing the packets that match `filters`. `hotspot_if` is the
    /// interface index of the hotspot adapter, where forwarded replies go.
    pub fn open(filters: &Filters, hotspot_if: u32) -> Result<(Wire, Guard)> {
        let api = api()?;
        let network = Handle::open(api, &filters.network, LAYER_NETWORK, "network")?;
        // WinDivert is open from here on: if the forward handle cannot be
        // opened, dropping `handles` closes the first one and stops the driver.
        let mut handles = Handles {
            network,
            forward: None,
            closing: AtomicBool::new(false),
            _release: DriverRelease,
        };
        if let Some(filter) = filters.forward.as_deref() {
            handles.forward = Some(Handle::open(api, filter, LAYER_NETWORK_FORWARD, "forward")?);
        }
        info!(
            "packet capture started{}",
            if handles.forward.is_some() {
                " (network and forward layers)"
            } else {
                ""
            }
        );
        let handles = Arc::new(handles);
        let io = Arc::new(WireIo::default());
        let (capture_tx, capture_rx) = mpsc::channel(CHANNEL_PACKETS);
        let (inject_tx, inject_rx) = mpsc::channel(CHANNEL_PACKETS);

        // From here on the guard owns the shutdown: if starting a thread
        // fails, dropping it stops the ones already running.
        let mut guard = Guard {
            handles: handles.clone(),
            recv_threads: Vec::new(),
            send_thread: None,
            wake: Some(inject_tx.clone()),
        };
        let layers = std::iter::once(Layer::Network)
            .chain(handles.forward.is_some().then_some(Layer::Forward));
        for layer in layers {
            let (handles, io, tx) = (handles.clone(), io.clone(), capture_tx.clone());
            let thread = std::thread::Builder::new()
                .name(format!("divert-recv-{layer:?}").to_lowercase())
                .spawn(move || recv_loop(&handles, layer, &tx, &io))
                .context("starting the capture thread")?;
            guard.recv_threads.push(thread);
        }
        drop(capture_tx);
        {
            let (handles, io) = (handles.clone(), io.clone());
            let thread = std::thread::Builder::new()
                .name("divert-send".into())
                .spawn(move || send_loop(&handles, hotspot_if, inject_rx, &io))
                .context("starting the injection thread")?;
            guard.send_thread = Some(thread);
        }
        Ok((
            Wire {
                rx: capture_rx,
                tx: inject_tx,
                io,
            },
            guard,
        ))
    }

    fn recv_loop(handles: &Handles, layer: Layer, tx: &mpsc::Sender<Captured>, io: &WireIo) {
        let handle = handles.handle(layer);
        let mut buffer = vec![0u8; MTU_MAX];
        let mut address = Address::zeroed();
        loop {
            let mut received = 0u32;
            // SAFETY: the buffer and address are valid for the sizes passed.
            let ok = unsafe {
                (handle.api.recv)(
                    handle.raw,
                    buffer.as_mut_ptr().cast(),
                    buffer.len() as u32,
                    &mut received,
                    &mut address,
                )
            };
            if ok == 0 {
                let error = io::Error::last_os_error();
                if handles.closing.load(Ordering::SeqCst) {
                    return;
                }
                match error.raw_os_error() {
                    // A packet larger than the buffer cannot happen; skip it.
                    Some(ERROR_INSUFFICIENT_BUFFER) => continue,
                    Some(ERROR_NO_DATA) => {
                        set_stop_reason(io, "the capture handle was shut down".into());
                    }
                    _ => set_stop_reason(io, format!("WinDivertRecv failed: {error}")),
                }
                // The capture is only useful whole: stop the other handle too,
                // so the relay sees the channel close and reports the reason.
                handles.shutdown();
                return;
            }
            let captured = Captured {
                layer,
                packet: buffer[..received as usize].to_vec(),
                address: Some(address.to_raw()),
            };
            match tx.try_send(captured) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    io.capture_overflow.fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return,
            }
        }
    }

    fn set_stop_reason(io: &WireIo, reason: String) {
        if let Ok(mut slot) = io.stop_reason.lock() {
            slot.get_or_insert(reason);
        }
    }

    fn send_loop(
        handles: &Handles,
        hotspot_if: u32,
        mut rx: mpsc::Receiver<Outgoing>,
        io: &WireIo,
    ) {
        let network = Address::outbound(Layer::Network, hotspot_if);
        let forward = Address::outbound(Layer::Forward, hotspot_if);
        while let Some(Outgoing {
            layer,
            packet,
            address,
        }) = rx.blocking_recv()
        {
            if handles.closing.load(Ordering::SeqCst) {
                return;
            }
            let handle = handles.handle(layer);
            // A packet passed on unchanged keeps the address it was captured
            // with; the others are injected toward the hotspot's clients.
            let passed_on = address.map(Address::from_raw);
            let address = match (&passed_on, layer) {
                (Some(original), _) => original,
                (None, Layer::Forward) if handles.forward.is_some() => &forward,
                (None, _) => &network,
            };
            tracing::trace!(
                "to client ({layer:?} layer) {}",
                crate::packet::describe(&packet)
            );
            let mut sent = 0u32;
            // SAFETY: the packet and address are valid for the call.
            let ok = unsafe {
                (handle.api.send)(
                    handle.raw,
                    packet.as_ptr().cast(),
                    packet.len() as u32,
                    &mut sent,
                    address,
                )
            };
            if ok != 0 {
                io.injected.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let error = io::Error::last_os_error();
            let count = io.inject_errors.fetch_add(1, Ordering::Relaxed) + 1;
            io.last_inject_error
                .store(error.raw_os_error().unwrap_or(0) as u32, Ordering::Relaxed);
            if count <= LOGGED_INJECT_ERRORS {
                warn!(
                    "WinDivertSend failed ({count} so far, {layer:?} layer): {error} (packet of {} bytes)",
                    packet.len()
                );
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn address_layout_matches_windivert_2_2() {
            let address = Address::outbound(Layer::Network, 7);
            assert_eq!(size_of::<Address>(), 80);
            // Outbound is the 10th bit of the flag word after Layer:8, Event:8,
            // Sniffed:1: bit 17. IPChecksum, TCPChecksum, UDPChecksum: bits
            // 21-23.
            assert_eq!(address.flags, 0xE2_0000);
            assert_eq!(Address::zeroed().flags, 0);
        }

        #[test]
        fn a_raw_address_round_trips_byte_for_byte() {
            let mut bytes = [0u8; 80];
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = i as u8 ^ 0x5a;
            }
            let address = Address::from_raw(RawAddress(bytes));
            assert_eq!(
                address.timestamp,
                i64::from_ne_bytes(bytes[..8].try_into().unwrap())
            );
            assert_eq!(
                address.flags,
                u32::from_ne_bytes(bytes[8..12].try_into().unwrap())
            );
            assert_eq!(address.data[..], bytes[16..]);
            assert_eq!(address.to_raw(), RawAddress(bytes));
        }

        #[test]
        fn forward_injection_names_the_hotspot_interface() {
            let address = Address::outbound(Layer::Forward, 0x0102_0304);
            // Layer 1 (network forward), outbound, checksums valid.
            assert_eq!(address.flags, 0xE2_0001);
            assert_eq!(address.data[..4], 0x0102_0304u32.to_ne_bytes());
            assert_eq!(address.data[4..8], [0; 4], "SubIfIdx is 0");
            // The network layer ignores the interface.
            assert_eq!(Address::outbound(Layer::Network, 9).data[..4], [0; 4]);
        }
    }
}

#[cfg(not(windows))]
mod other {
    use anyhow::{bail, Result};

    use super::{Filters, Wire};

    /// Uninhabited: capture only exists on Windows.
    pub enum Guard {}

    pub fn open(_filters: &Filters, _hotspot_if: u32) -> Result<(Wire, Guard)> {
        bail!("tetherlink runs on Windows only")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subnet() -> Subnet {
        Subnet::parse("192.168.137.0/24").unwrap()
    }

    #[test]
    fn tetherlink_mode_filter_captures_clients_address_less_dhcp_and_windows_replies() {
        assert_eq!(
            capture_filter(5, subnet(), DhcpMode::Tetherlink, None),
            "ip and ((inbound and ifIdx == 5 and (tcp or udp or icmp) and \
             ((ip.SrcAddr >= 192.168.137.0 and ip.SrcAddr <= 192.168.137.255) or \
             (udp and udp.DstPort == 67 and ip.SrcAddr == 0.0.0.0))) or \
             (outbound and loopback == 0 and \
             ip.DstAddr >= 192.168.137.0 and ip.DstAddr <= 192.168.137.255))"
        );
    }

    #[test]
    fn windows_mode_filter_leaves_dhcp_ports_alone_in_both_directions() {
        let filter = capture_filter(12, subnet(), DhcpMode::Windows, None);
        assert_eq!(
            filter,
            "ip and ((inbound and ifIdx == 12 and (tcp or udp or icmp) and \
             ip.SrcAddr >= 192.168.137.0 and ip.SrcAddr <= 192.168.137.255 and \
             (udp? udp.DstPort != 67 and udp.DstPort != 68: true)) or \
             (outbound and loopback == 0 and \
             ip.DstAddr >= 192.168.137.0 and ip.DstAddr <= 192.168.137.255 and \
             (udp? udp.SrcPort != 67 and udp.DstPort != 68: true)))"
        );
        assert!(!filter.contains("0.0.0.0"));
    }

    #[test]
    fn filter_follows_the_configured_subnet() {
        let subnet = Subnet::parse("10.20.0.0/16").unwrap();
        let filter = capture_filter(3, subnet, DhcpMode::Tetherlink, None);
        assert!(filter.contains("ip.SrcAddr >= 10.20.0.0 and ip.SrcAddr <= 10.20.255.255"));
        assert!(filter.contains("ip.DstAddr >= 10.20.0.0 and ip.DstAddr <= 10.20.255.255"));
        assert!(filter.starts_with("ip and ((inbound and ifIdx == 3 and "));
    }

    #[test]
    fn outbound_packets_to_clients_are_captured_but_not_loopback() {
        for dhcp in [DhcpMode::Tetherlink, DhcpMode::Windows] {
            let filter = capture_filter(5, subnet(), dhcp, None);
            assert!(filter.contains("outbound and loopback == 0 and ip.DstAddr"));
        }
    }

    #[test]
    fn local_mode_has_only_the_network_layer_filter() {
        let filters = Filters::new(CaptureMode::Local, 5, subnet(), DhcpMode::Tetherlink, None);
        assert_eq!(
            filters.network,
            capture_filter(5, subnet(), DhcpMode::Tetherlink, None)
        );
        assert_eq!(filters.forward, None);
    }

    #[test]
    fn forward_mode_adds_a_subnet_filter_without_interface_or_protocol_tests() {
        let filters = Filters::new(
            CaptureMode::Forward,
            5,
            subnet(),
            DhcpMode::Tetherlink,
            None,
        );
        // The network layer filter is the same as in local mode.
        assert_eq!(
            filters.network,
            capture_filter(5, subnet(), DhcpMode::Tetherlink, None)
        );
        let forward = filters.forward.unwrap();
        assert_eq!(
            forward,
            "ip and ip.SrcAddr != 192.168.137.1 and ip.DstAddr != 192.168.137.1 and \
             ((ip.SrcAddr >= 192.168.137.0 and ip.SrcAddr <= 192.168.137.255) or \
             (ip.DstAddr >= 192.168.137.0 and ip.DstAddr <= 192.168.137.255))"
        );
        // ifIdx is the destination interface at this layer, so it is not used;
        // and every protocol is taken, not only TCP, UDP and ICMP.
        assert!(!forward.contains("ifIdx"));
        assert!(!forward.contains("tcp"));
        assert!(!forward.contains("inbound"));
    }

    #[test]
    fn forward_filter_follows_the_configured_subnet() {
        let subnet = Subnet::parse("10.20.0.0/16").unwrap();
        assert_eq!(
            forward_filter(subnet, None),
            "ip and ip.SrcAddr != 10.20.0.1 and ip.DstAddr != 10.20.0.1 and \
             ((ip.SrcAddr >= 10.20.0.0 and ip.SrcAddr <= 10.20.255.255) or \
             (ip.DstAddr >= 10.20.0.0 and ip.DstAddr <= 10.20.255.255))"
        );
    }

    const EGRESS_FORWARD: &str = "(tcp or udp) and \
         (ip.SrcAddr < 192.168.137.0 or ip.SrcAddr > 192.168.137.255) and \
         (ip.DstAddr < 192.168.137.0 or ip.DstAddr > 192.168.137.255) and \
         ip.TTL != 128 and ip.DstAddr < 224.0.0.0";

    #[test]
    fn the_guard_adds_one_egress_clause_to_the_forward_filter() {
        assert_eq!(
            forward_filter(subnet(), Some(128)),
            format!(
                "ip and ip.SrcAddr != 192.168.137.1 and ip.DstAddr != 192.168.137.1 and \
                 ((ip.SrcAddr >= 192.168.137.0 and ip.SrcAddr <= 192.168.137.255) or \
                 (ip.DstAddr >= 192.168.137.0 and ip.DstAddr <= 192.168.137.255) or \
                 ({EGRESS_FORWARD}))"
            )
        );
        // Without the guard the filter is the one from before.
        assert!(!forward_filter(subnet(), None).contains("TTL"));
    }

    #[test]
    fn the_guard_adds_one_outbound_egress_clause_to_the_network_filter() {
        assert_eq!(
            capture_filter(5, subnet(), DhcpMode::Tetherlink, Some(128)),
            format!(
                "ip and ((inbound and ifIdx == 5 and (tcp or udp or icmp) and \
                 ((ip.SrcAddr >= 192.168.137.0 and ip.SrcAddr <= 192.168.137.255) or \
                 (udp and udp.DstPort == 67 and ip.SrcAddr == 0.0.0.0))) or \
                 (outbound and loopback == 0 and \
                 ip.DstAddr >= 192.168.137.0 and ip.DstAddr <= 192.168.137.255) or \
                 (outbound and loopback == 0 and {EGRESS_FORWARD}))"
            )
        );
        for dhcp in [DhcpMode::Tetherlink, DhcpMode::Windows] {
            let guarded = capture_filter(5, subnet(), dhcp, Some(128));
            let plain = capture_filter(5, subnet(), dhcp, None);
            assert!(
                guarded.starts_with(plain.strip_suffix("))").unwrap()),
                "{dhcp:?}"
            );
            assert!(!plain.contains("TTL"));
            assert!(guarded.contains("(outbound and loopback == 0 and (tcp or udp) and"));
        }
    }

    #[test]
    fn the_egress_clause_uses_the_configured_subnet_and_ttl() {
        let subnet = Subnet::parse("10.20.0.0/16").unwrap();
        for filter in [
            forward_filter(subnet, Some(64)),
            capture_filter(3, subnet, DhcpMode::Windows, Some(64)),
        ] {
            assert!(
                filter.contains("(ip.SrcAddr < 10.20.0.0 or ip.SrcAddr > 10.20.255.255) and "),
                "{filter}"
            );
            assert!(
                filter.contains("(ip.DstAddr < 10.20.0.0 or ip.DstAddr > 10.20.255.255) and "),
                "{filter}"
            );
            assert!(
                filter.contains("ip.TTL != 64 and ip.DstAddr < 224.0.0.0"),
                "{filter}"
            );
            assert!(!filter.contains("TTL != 128"));
        }
    }

    #[test]
    fn filters_new_threads_the_ttl_into_both_filters_and_local_mode_has_no_forward_clause() {
        let both = Filters::new(
            CaptureMode::Forward,
            5,
            subnet(),
            DhcpMode::Tetherlink,
            Some(128),
        );
        assert_eq!(
            both.network,
            capture_filter(5, subnet(), DhcpMode::Tetherlink, Some(128))
        );
        assert_eq!(both.forward, Some(forward_filter(subnet(), Some(128))));
        let local = Filters::new(
            CaptureMode::Local,
            5,
            subnet(),
            DhcpMode::Tetherlink,
            Some(128),
        );
        assert_eq!(local.forward, None);
        assert!(local.network.contains("ip.TTL != 128"));
    }

    #[test]
    fn open_errors_get_a_useful_hint() {
        assert!(open_error_hint(5).contains("elevated"));
        assert!(open_error_hint(2).contains("WinDivert64.sys"));
        assert!(open_error_hint(1275).contains("antivirus"));
        assert!(open_error_hint(577).contains("signature"));
        assert_eq!(open_error_hint(12345), "unexpected error");
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_reports_unsupported() {
        let filters = Filters::new(CaptureMode::Local, 1, subnet(), DhcpMode::Tetherlink, None);
        assert!(open(&filters, 1).is_err());
    }
}
