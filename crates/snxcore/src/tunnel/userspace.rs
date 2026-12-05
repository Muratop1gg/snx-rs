use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures::{Sink, Stream};
use ipnet::Ipv4Net;
use tokio::sync::{Mutex, mpsc};
use tokio_smoltcp::{
    Net, NetConfig, TcpStream, UdpSocket,
    device::AsyncDevice,
    smoltcp::{
        iface::Config,
        phy::{Checksum, DeviceCapabilities, Medium},
        wire::{HardwareAddress, IpAddress, IpCidr},
    },
};
use tokio_util::sync::{PollSendError, PollSender};

const CHANNEL_SIZE: usize = 1024;

struct ChannelDevice {
    from_tunnel: mpsc::Receiver<io::Result<Vec<u8>>>,
    to_tunnel: PollSender<Vec<u8>>,
    caps: DeviceCapabilities,
}

fn map_send_error(e: PollSendError<Vec<u8>>) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, e)
}

impl Stream for ChannelDevice {
    type Item = io::Result<Vec<u8>>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.from_tunnel.poll_recv(cx)
    }
}

impl Sink<Vec<u8>> for ChannelDevice {
    type Error = io::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.to_tunnel.poll_reserve(cx).map_err(map_send_error)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        self.to_tunnel.send_item(item).map_err(map_send_error)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncDevice for ChannelDevice {
    fn capabilities(&self) -> &DeviceCapabilities {
        &self.caps
    }
}

/// A TCP/IP stack in user space, standing in for the tun device when the tunnel is exposed as a SOCKS5 proxy.
/// Packets the stack emits are read with `recv` and go into the tunnel; packets from the tunnel go in with `send`.
pub struct UserspaceStack {
    pub(crate) net: Net,
    address: Ipv4Addr,
    from_tunnel: mpsc::Sender<io::Result<Vec<u8>>>,
    to_tunnel: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl UserspaceStack {
    pub fn new(address: Ipv4Addr, mtu: u16) -> Arc<Self> {
        let (from_tunnel_tx, from_tunnel_rx) = mpsc::channel(CHANNEL_SIZE);
        let (to_tunnel_tx, to_tunnel_rx) = mpsc::channel(CHANNEL_SIZE);

        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = mtu as usize;
        // The gateway sets wrong UDP checksums in its keepalive replies.
        caps.checksum.udp = Checksum::Tx;

        let device = ChannelDevice {
            from_tunnel: from_tunnel_rx,
            to_tunnel: PollSender::new(to_tunnel_tx),
            caps,
        };

        let config = NetConfig::new(
            Config::new(HardwareAddress::Ip),
            IpCidr::new(IpAddress::Ipv4(address), 32),
            vec![IpAddress::Ipv4(address)],
        );

        Arc::new(Self {
            net: Net::new(device, config),
            address,
            from_tunnel: from_tunnel_tx,
            to_tunnel: Mutex::new(to_tunnel_rx),
        })
    }

    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    pub async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        self.from_tunnel
            .send(Ok(packet.to_vec()))
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
        Ok(packet.len())
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let packet = self
            .to_tunnel
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let size = packet.len().min(buf.len());
        buf[..size].copy_from_slice(&packet[..size]);
        Ok(size)
    }

    pub async fn tcp_connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        self.net.tcp_connect(addr).await
    }

    pub async fn udp_bind(&self) -> io::Result<UdpSocket> {
        self.net.udp_bind(SocketAddr::new(IpAddr::V4(self.address), 0)).await
    }
}

/// A UDP socket for the keepalive and SCV runners: an OS socket bound to the tun device,
/// or a socket of the user space stack.
pub enum TunnelUdpSocket {
    Os(tokio::net::UdpSocket),
    Userspace(UdpSocket),
}

impl TunnelUdpSocket {
    pub async fn send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Os(socket) => socket.send_to(data, target).await,
            Self::Userspace(socket) => socket.send_to(data, target).await,
        }
    }

    pub async fn send_receive(&self, data: &[u8], timeout: Duration, target: SocketAddr) -> anyhow::Result<Vec<u8>> {
        match self {
            Self::Os(socket) => {
                use crate::platform::UdpSocketExt;
                socket.send_receive(data, timeout, target).await
            }
            Self::Userspace(socket) => {
                socket.send_to(data, target).await?;
                let mut buf = vec![0u8; 65536];
                let (size, _) = tokio::time::timeout(timeout, socket.recv_from(&mut buf)).await??;
                buf.truncate(size);
                Ok(buf)
            }
        }
    }
}

/// Which destinations go through the tunnel; everything else the SOCKS5 proxy dials directly.
#[derive(Debug, Clone, Default)]
pub struct TunnelRoutes {
    pub full: bool,
    pub subnets: Vec<Ipv4Net>,
}

impl TunnelRoutes {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => self.full || self.subnets.iter().any(|net| net.contains(&ip)),
            IpAddr::V6(_) => false,
        }
    }
}
