//! Packet capture and injection on the hotspot interface with WinDivert.
//!
//! WinDivert's network layer hands tetherlink every IPv4 packet that clients
//! send on the hotspot interface (the matching packets are taken away from
//! Windows, which therefore never processes them) and lets it inject packets
//! back. The driver (`WinDivert64.sys`) and `WinDivert.dll` are loaded at
//! runtime from the folder of the executable.
//!
//! The capture and the injection each run on a dedicated blocking thread,
//! bridged to the async side by bounded channels (see `Wire`).

use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU32, AtomicU64},
        Arc, Mutex,
    },
};

use tokio::sync::mpsc;

use crate::config::{DhcpMode, Subnet};

#[cfg(not(windows))]
pub use other::{open, Guard};
#[cfg(windows)]
pub use win::{open, Guard};

/// Packets queued between a WinDivert thread and the relay, per direction.
#[cfg_attr(not(windows), allow(dead_code))]
const CHANNEL_PACKETS: usize = 2048;

/// The WinDivert filter that selects the packets to capture: IPv4 TCP, UDP and
/// ICMP arriving on the hotspot interface from addresses of the hotspot subnet.
///
/// In `Tetherlink` DHCP mode a DHCP request from a client that has no address
/// yet (source 0.0.0.0, UDP port 67) is captured as well. In `Windows` mode UDP
/// ports 67 and 68 are left alone so that Windows' own sharing service sees
/// the DHCP exchange.
///
/// IPv6 is not captured, so Windows handles it as it normally would and does
/// not forward it: clients fall back to IPv4.
pub fn capture_filter(if_index: u32, subnet: Subnet, dhcp: DhcpMode) -> String {
    let (first, last) = (subnet.network(), subnet.broadcast());
    let mut filter =
        format!("inbound and ifIdx == {if_index} and ip and (tcp or udp or icmp) and ");
    match dhcp {
        DhcpMode::Tetherlink => filter.push_str(&format!(
            "((ip.SrcAddr >= {first} and ip.SrcAddr <= {last}) or \
             (udp and udp.DstPort == 67 and ip.SrcAddr == {unspecified}))",
            unspecified = Ipv4Addr::UNSPECIFIED
        )),
        DhcpMode::Windows => filter.push_str(&format!(
            "ip.SrcAddr >= {first} and ip.SrcAddr <= {last} and \
             (udp? udp.DstPort != 67 and udp.DstPort != 68: true)"
        )),
    }
    filter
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
/// packets to inject (outbound on the hotspot interface) go to `tx`.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Wire {
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx: mpsc::Sender<Vec<u8>>,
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

        /// An address for injecting a packet into the outbound path. The
        /// checksum flags stay clear, so the driver recomputes the IP, TCP and
        /// UDP checksums of what it sends. The interface fields are ignored
        /// for outbound packets: the route to the client picks the interface.
        fn outbound() -> Self {
            let mut address = Self::zeroed();
            address.flags = ADDR_OUTBOUND;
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

    /// What `GetProcAddress` returns, before it is given its real signature.
    type Proc = unsafe extern "system" fn() -> isize;

    /// The WinDivert entry points, resolved from the DLL next to the executable.
    struct Api {
        open: OpenFn,
        recv: RecvFn,
        send: SendFn,
        shutdown: ShutdownFn,
        close: CloseFn,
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
            })
        }
    }

    /// An open WinDivert handle; closed when the last reference goes away.
    struct Handle {
        raw: *mut c_void,
        api: &'static Api,
        /// Set before the handle is shut down on purpose.
        closing: AtomicBool,
    }

    // SAFETY: WinDivert handles may be used from several threads at once
    // (receiving on one while sending on another is the documented use).
    unsafe impl Send for Handle {}
    unsafe impl Sync for Handle {}

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: `raw` is a handle returned by WinDivertOpen, closed once.
            unsafe { (self.api.close)(self.raw) };
        }
    }

    /// Stops the capture when dropped: the receiving thread is woken and
    /// joined, so nothing is taken from Windows afterwards. The sending thread
    /// ends once the relay has dropped its end of the channel.
    pub struct Guard {
        handle: Arc<Handle>,
        recv_thread: Option<JoinHandle<()>>,
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            self.handle.closing.store(true, Ordering::SeqCst);
            // SAFETY: the handle is open for as long as this guard holds it.
            unsafe { (self.handle.api.shutdown)(self.handle.raw, SHUTDOWN_BOTH) };
            if let Some(thread) = self.recv_thread.take() {
                let _ = thread.join();
            }
            debug!("packet capture stopped");
        }
    }

    /// Start capturing the packets that match `filter`.
    pub fn open(filter: &str) -> Result<(Wire, Guard)> {
        let api = api()?;
        let c_filter: Vec<u8> = filter.bytes().chain([0]).collect();
        // SAFETY: `c_filter` is a NUL-terminated string that outlives the call.
        let raw = unsafe { (api.open)(c_filter.as_ptr(), LAYER_NETWORK, 0, 0) };
        if raw as isize == -1 || raw.is_null() {
            let error = io::Error::last_os_error();
            let code = error.raw_os_error().unwrap_or(0) as u32;
            bail!(
                "WinDivertOpen failed with Win32 error {code}: {} ({error})",
                open_error_hint(code)
            );
        }
        info!("packet capture started");
        debug!(%filter, "capture filter");
        let handle = Arc::new(Handle {
            raw,
            api,
            closing: AtomicBool::new(false),
        });
        let io = Arc::new(WireIo::default());
        let (capture_tx, capture_rx) = mpsc::channel(CHANNEL_PACKETS);
        let (inject_tx, inject_rx) = mpsc::channel(CHANNEL_PACKETS);

        let recv_thread = {
            let (handle, io) = (handle.clone(), io.clone());
            std::thread::Builder::new()
                .name("divert-recv".into())
                .spawn(move || recv_loop(&handle, &capture_tx, &io))
                .context("starting the capture thread")?
        };
        {
            let (handle, io) = (handle.clone(), io.clone());
            std::thread::Builder::new()
                .name("divert-send".into())
                .spawn(move || send_loop(&handle, inject_rx, &io))
                .context("starting the injection thread")?;
        }
        Ok((
            Wire {
                rx: capture_rx,
                tx: inject_tx,
                io,
            },
            Guard {
                handle,
                recv_thread: Some(recv_thread),
            },
        ))
    }

    fn recv_loop(handle: &Handle, tx: &mpsc::Sender<Vec<u8>>, io: &WireIo) {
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
                if handle.closing.load(Ordering::SeqCst) {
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
                return;
            }
            match tx.try_send(buffer[..received as usize].to_vec()) {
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

    fn send_loop(handle: &Handle, mut rx: mpsc::Receiver<Vec<u8>>, io: &WireIo) {
        let address = Address::outbound();
        while let Some(packet) = rx.blocking_recv() {
            if handle.closing.load(Ordering::SeqCst) {
                return;
            }
            let mut sent = 0u32;
            // SAFETY: the packet and address are valid for the call.
            let ok = unsafe {
                (handle.api.send)(
                    handle.raw,
                    packet.as_ptr().cast(),
                    packet.len() as u32,
                    &mut sent,
                    &address,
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
                    "WinDivertSend failed ({count} so far): {error} (packet of {} bytes)",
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
            let address = Address::outbound();
            assert_eq!(size_of::<Address>(), 80);
            // Outbound is the 10th bit of the flag word after Layer:8, Event:8,
            // Sniffed:1: bit 17.
            assert_eq!(address.flags, 0x2_0000);
            assert_eq!(Address::zeroed().flags, 0);
        }
    }
}

#[cfg(not(windows))]
mod other {
    use anyhow::{bail, Result};

    use super::Wire;

    /// Uninhabited: capture only exists on Windows.
    pub enum Guard {}

    pub fn open(_filter: &str) -> Result<(Wire, Guard)> {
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
    fn tetherlink_mode_filter_captures_clients_and_address_less_dhcp() {
        assert_eq!(
            capture_filter(5, subnet(), DhcpMode::Tetherlink),
            "inbound and ifIdx == 5 and ip and (tcp or udp or icmp) and \
             ((ip.SrcAddr >= 192.168.137.0 and ip.SrcAddr <= 192.168.137.255) or \
             (udp and udp.DstPort == 67 and ip.SrcAddr == 0.0.0.0))"
        );
    }

    #[test]
    fn windows_mode_filter_leaves_dhcp_ports_alone() {
        let filter = capture_filter(12, subnet(), DhcpMode::Windows);
        assert_eq!(
            filter,
            "inbound and ifIdx == 12 and ip and (tcp or udp or icmp) and \
             ip.SrcAddr >= 192.168.137.0 and ip.SrcAddr <= 192.168.137.255 and \
             (udp? udp.DstPort != 67 and udp.DstPort != 68: true)"
        );
        assert!(!filter.contains("0.0.0.0"));
    }

    #[test]
    fn filter_follows_the_configured_subnet() {
        let subnet = Subnet::parse("10.20.0.0/16").unwrap();
        let filter = capture_filter(3, subnet, DhcpMode::Tetherlink);
        assert!(filter.contains("ip.SrcAddr >= 10.20.0.0 and ip.SrcAddr <= 10.20.255.255"));
        assert!(filter.starts_with("inbound and ifIdx == 3 and ip and "));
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
        assert!(open("true").is_err());
    }
}
