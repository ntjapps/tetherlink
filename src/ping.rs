//! ICMP echo (ping) to other hosts on behalf of hotspot clients, using the
//! Windows ICMP helper API: the request leaves from the PC like any other.

use std::{net::Ipv4Addr, time::Duration};

use anyhow::Result;

/// Send one echo request carrying `data` and wait up to `timeout` for the
/// reply. `Ok(Some(data))` is the data the reply carried; `Ok(None)` means no
/// echo reply came back (timeout, unreachable, TTL exceeded). With `source`
/// the request leaves from that address of this PC.
pub async fn echo(
    dst: Ipv4Addr,
    data: Vec<u8>,
    timeout: Duration,
    source: Option<Ipv4Addr>,
) -> Result<Option<Vec<u8>>> {
    tokio::task::spawn_blocking(move || echo_blocking(dst, &data, timeout, source)).await?
}

#[cfg(windows)]
fn echo_blocking(
    dst: Ipv4Addr,
    data: &[u8],
    timeout: Duration,
    source: Option<Ipv4Addr>,
) -> Result<Option<Vec<u8>>> {
    use anyhow::{bail, Context};
    use windows::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2, IcmpSendEcho2Ex, ICMP_ECHO_REPLY,
        IP_SUCCESS,
    };

    /// `IcmpSendEcho2` wants room for an ICMP error message after the reply.
    const ERROR_ROOM: usize = 8;

    struct Handle(windows::Win32::Foundation::HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from IcmpCreateFile and is closed once.
            let _ = unsafe { IcmpCloseHandle(self.0) };
        }
    }

    let size = u16::try_from(data.len()).context("echo data is too long")?;
    // SAFETY: plain API call without arguments.
    let handle = Handle(unsafe { IcmpCreateFile() }.context("opening an ICMP handle")?);
    // u64 elements give the reply structure the alignment it needs.
    let reply_len = std::mem::size_of::<ICMP_ECHO_REPLY>() + data.len() + ERROR_ROOM;
    let mut reply = vec![0u64; reply_len.div_ceil(8)];
    let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    let reply_size = (reply.len() * 8) as u32;
    let replies = match source {
        // SAFETY: without an event or APC the call is synchronous; the request
        // and reply buffers are valid for the sizes passed and outlive it.
        None => unsafe {
            IcmpSendEcho2(
                handle.0,
                None,
                None,
                None,
                u32::from_ne_bytes(dst.octets()),
                data.as_ptr().cast(),
                size,
                None,
                reply.as_mut_ptr().cast(),
                reply_size,
                millis,
            )
        },
        // SAFETY: as above.
        Some(source) => unsafe {
            IcmpSendEcho2Ex(
                handle.0,
                None,
                None,
                None,
                u32::from_ne_bytes(source.octets()),
                u32::from_ne_bytes(dst.octets()),
                data.as_ptr().cast(),
                size,
                None,
                reply.as_mut_ptr().cast(),
                reply_size,
                millis,
            )
        },
    };
    if replies == 0 {
        return Ok(None);
    }
    if source.is_some() {
        // On 64-bit Windows this call may fill in the 32-bit reply layout;
        // both start with Address and Status (u32 each), and an echo reply
        // carries the request's data, so only the status is read.
        let status = u32::from_ne_bytes(reply[0].to_ne_bytes()[4..8].try_into()?);
        return Ok((status == IP_SUCCESS).then(|| data.to_vec()));
    }
    // SAFETY: a nonzero result means the buffer starts with an ICMP_ECHO_REPLY.
    let echo = unsafe { &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>() };
    if echo.Status != IP_SUCCESS {
        return Ok(None);
    }
    let len = usize::from(echo.DataSize);
    if len > data.len() + ERROR_ROOM || echo.Data.is_null() {
        bail!("unexpected echo reply size {len}");
    }
    // SAFETY: `Data` points at `DataSize` bytes inside `reply`.
    Ok(Some(
        unsafe { std::slice::from_raw_parts(echo.Data.cast::<u8>(), len) }.to_vec(),
    ))
}

#[cfg(not(windows))]
fn echo_blocking(
    _dst: Ipv4Addr,
    _data: &[u8],
    _timeout: Duration,
    _source: Option<Ipv4Addr>,
) -> Result<Option<Vec<u8>>> {
    anyhow::bail!("tetherlink runs on Windows only")
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn non_windows_reports_unsupported() {
        let result = echo(
            Ipv4Addr::LOCALHOST,
            vec![1],
            Duration::from_millis(10),
            None,
        )
        .await;
        assert!(result.is_err());
    }
}
