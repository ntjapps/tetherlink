//! The packet device the user-space stack reads from and writes to: complete
//! IPv4 packets in both directions, carried over channels.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};
use tokio_util::sync::PollSender;

use super::Shared;
use crate::{
    divert::{Layer, Outgoing},
    packet,
};

pub struct StackDevice {
    /// Packets captured from clients.
    from_clients: mpsc::Receiver<Vec<u8>>,
    /// Packets for the clients, to be injected.
    to_clients: PollSender<Outgoing>,
    shared: Arc<Shared>,
}

impl StackDevice {
    pub fn new(
        from_clients: mpsc::Receiver<Vec<u8>>,
        to_clients: mpsc::Sender<Outgoing>,
        shared: Arc<Shared>,
    ) -> Self {
        Self {
            from_clients,
            to_clients: PollSender::new(to_clients),
            shared,
        }
    }
}

impl AsyncRead for StackDevice {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.from_clients.poll_recv(cx) {
                // One read returns one whole packet; a packet that does not fit
                // is skipped (the capture filter keeps those out anyway).
                Poll::Ready(Some(packet)) if packet.len() > buf.remaining() => continue,
                Poll::Ready(Some(packet)) => {
                    buf.put_slice(&packet);
                    return Poll::Ready(Ok(()));
                }
                // Nothing read: end of the device.
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for StackDevice {
    /// The stack writes one whole packet per call.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.to_clients.poll_reserve(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "packet injection stopped",
                )))
            }
            Poll::Ready(Ok(())) => {}
        }
        // The layer to inject on follows from where the packet comes from.
        let layer = match packet::parse_ipv4(buf) {
            Some(ip) => {
                self.shared.clients.record_down(ip.dst, buf.len());
                if tracing::enabled!(tracing::Level::TRACE) {
                    if let Some(tcp) = packet::tcp_summary(&ip) {
                        tracing::trace!(
                            "to client {}:{} <- {}:{} [{}] seq={} ack={} win={} len={} mss={:?} wscale={:?} csum_ok={} ip_len={}",
                            ip.dst, tcp.dst_port, ip.src, tcp.src_port, tcp.flags, tcp.seq, tcp.ack,
                            tcp.window, tcp.payload, tcp.mss, tcp.window_scale, tcp.checksum_ok, buf.len()
                        );
                    }
                }
                self.shared.rules.reply_layer(ip.src)
            }
            None => Layer::Network,
        };
        let outgoing = Outgoing {
            layer,
            packet: buf.to_vec(),
        };
        match self.to_clients.send_item(outgoing) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
