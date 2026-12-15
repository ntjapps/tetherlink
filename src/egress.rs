//! Where the relay's own connections leave this PC. By default they follow the
//! PC's routing like any other program's. With `hotspot.share_from` they are
//! tied to that network connection: bound to its IPv4 address and, with
//! `IP_UNICAST_IF`, to its interface, so the clients' traffic goes out through
//! the connection chosen even when Windows would route it elsewhere.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    time::timeout,
};

/// The network connection the relay's connections leave through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Egress {
    pub if_index: u32,
    /// The connection's IPv4 address, the source of every relayed connection.
    pub addr: Ipv4Addr,
}

/// A socket of this PC for traffic to `dst`, through `egress` if given.
pub async fn connect_tcp(
    egress: Option<Egress>,
    dst: SocketAddr,
    limit: Duration,
) -> io::Result<TcpStream> {
    let socket = match dst {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    if let Some(egress) = egress {
        pin(&socket, egress, dst.is_ipv6())?;
        if dst.is_ipv4() {
            socket.bind((egress.addr, 0).into())?;
        }
    }
    let stream = timeout(limit, socket.connect(dst))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    // Best effort: small writes should not wait for more data.
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// An unconnected UDP socket of this PC for IPv4 (or IPv6) destinations,
/// through `egress` if given.
pub fn bind_udp(egress: Option<Egress>, ipv6: bool) -> io::Result<UdpSocket> {
    let local: SocketAddr = match (egress, ipv6) {
        (_, true) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        (Some(egress), false) => (egress.addr, 0).into(),
        (None, false) => (Ipv4Addr::UNSPECIFIED, 0).into(),
    };
    let socket = std::net::UdpSocket::bind(local)?;
    if let Some(egress) = egress {
        pin(&socket, egress, ipv6)?;
    }
    quiet_connection_resets(&socket);
    enlarge_buffers(&socket);
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

/// Tie a socket to the egress interface (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`).
#[cfg(windows)]
fn pin(
    socket: &impl std::os::windows::io::AsRawSocket,
    egress: Egress,
    ipv6: bool,
) -> io::Result<()> {
    use windows::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
    };
    let raw = SOCKET(socket.as_raw_socket() as usize);
    // IPv4 takes the index in network byte order, IPv6 in host byte order.
    let (level, option, value) = if ipv6 {
        (
            IPPROTO_IPV6.0,
            IPV6_UNICAST_IF,
            egress.if_index.to_ne_bytes(),
        )
    } else {
        (IPPROTO_IP.0, IP_UNICAST_IF, egress.if_index.to_be_bytes())
    };
    // SAFETY: `raw` is an open socket owned by the caller; the value is 4 bytes.
    let rc = unsafe { setsockopt(raw, level, option, Some(&value)) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn pin<S>(_socket: &S, _egress: Egress, _ipv6: bool) -> io::Result<()> {
    Ok(())
}

/// Windows reports an ICMP "port unreachable" for any earlier datagram as an
/// error on the next receive of an unconnected UDP socket (`WSAECONNRESET`).
/// Turn that off, so a socket shared by many destinations keeps working.
#[cfg(windows)]
fn quiet_connection_resets(socket: &std::net::UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{WSAIoctl, SIO_UDP_CONNRESET, SOCKET};
    let off: u32 = 0;
    let mut returned = 0u32;
    // SAFETY: the socket is open; the input buffer is a 4-byte BOOL and no
    // output buffer is used.
    let _ = unsafe {
        WSAIoctl(
            SOCKET(socket.as_raw_socket() as usize),
            SIO_UDP_CONNRESET,
            Some(std::ptr::from_ref(&off).cast()),
            4,
            None,
            0,
            &mut returned,
            None,
            None,
        )
    };
}

#[cfg(not(windows))]
fn quiet_connection_resets(_socket: &std::net::UdpSocket) {}

/// Socket buffers of a relayed UDP socket. Windows' default receive buffer is
/// small: a burst of datagrams arriving while the relay task is busy
/// injecting the previous ones overflowed it, and Windows dropped the rest
/// silently (packet loss in speed tests, games and calls).
const UDP_RECV_BUFFER: u32 = 4 * 1024 * 1024;
const UDP_SEND_BUFFER: u32 = 1024 * 1024;

#[cfg(windows)]
fn enlarge_buffers(socket: &std::net::UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{
        setsockopt, SOCKET, SOL_SOCKET, SO_RCVBUF, SO_SNDBUF,
    };
    let raw = SOCKET(socket.as_raw_socket() as usize);
    for (option, size) in [(SO_RCVBUF, UDP_RECV_BUFFER), (SO_SNDBUF, UDP_SEND_BUFFER)] {
        // SAFETY: the socket is open; the value is a 4-byte int. Best effort:
        // a refusal keeps Windows' default.
        let _ = unsafe { setsockopt(raw, SOL_SOCKET, option, Some(&size.to_ne_bytes())) };
    }
}

#[cfg(not(windows))]
fn enlarge_buffers(_socket: &std::net::UdpSocket) {
    let _ = (UDP_RECV_BUFFER, UDP_SEND_BUFFER);
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn without_egress_sockets_follow_the_routing() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dst = listener.local_addr().unwrap();
        let stream = connect_tcp(None, dst, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(stream.nodelay().unwrap());
        let udp = bind_udp(None, false).unwrap();
        assert!(udp.local_addr().unwrap().is_ipv4());
    }

    #[tokio::test]
    async fn with_egress_sockets_use_its_address() {
        let egress = Egress {
            if_index: 1,
            addr: Ipv4Addr::LOCALHOST,
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dst = listener.local_addr().unwrap();
        let stream = connect_tcp(Some(egress), dst, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
        let udp = bind_udp(Some(egress), false).unwrap();
        assert_eq!(udp.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
    }
}
