use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, anyhow};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tracing::{debug, warn};

use crate::tunnel::userspace::{TunnelRoutes, UserspaceStack};

const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

const REPLY_SUCCEEDED: u8 = 0;
const REPLY_GENERAL_FAILURE: u8 = 1;
const REPLY_HOST_UNREACHABLE: u8 = 4;
const REPLY_COMMAND_NOT_SUPPORTED: u8 = 7;
const REPLY_ADDRESS_NOT_SUPPORTED: u8 = 8;

#[derive(Debug, Clone, PartialEq)]
enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

/// A SOCKS5 proxy (CONNECT, no authentication) that dials destinations inside the tunnel through
/// the user space stack and everything else directly. Names are resolved by the tunnel's DNS servers first.
pub struct SocksServer {
    stack: Arc<UserspaceStack>,
    routes: TunnelRoutes,
    dns_servers: Vec<Ipv4Addr>,
}

impl SocksServer {
    pub fn new(stack: Arc<UserspaceStack>, routes: TunnelRoutes, dns_servers: Vec<Ipv4Addr>) -> Arc<Self> {
        Arc::new(Self {
            stack,
            routes,
            dns_servers,
        })
    }

    pub async fn bind(address: SocketAddr) -> anyhow::Result<TcpListener> {
        TcpListener::bind(address)
            .await
            .with_context(|| format!("SOCKS5 {address}"))
    }

    pub async fn run(self: Arc<Self>, listener: TcpListener) -> anyhow::Result<()> {
        loop {
            let (client, peer) = listener.accept().await?;
            let _ = client.set_nodelay(true);
            let this = self.clone();
            tokio::spawn(async move {
                if let Err(e) = this.serve(client).await {
                    debug!("SOCKS5 client {peer}: {e}");
                }
            });
        }
    }

    async fn serve(&self, mut client: TcpStream) -> anyhow::Result<()> {
        let target = match handshake(&mut client).await? {
            Some(target) => target,
            None => return Ok(()),
        };

        let addr = match self.resolve(&target).await {
            Ok(addr) => addr,
            Err(e) => {
                reply(&mut client, REPLY_HOST_UNREACHABLE).await?;
                return Err(e);
            }
        };

        match tokio::time::timeout(CONNECT_TIMEOUT, self.connect(addr)).await {
            Ok(Ok(mut upstream)) => {
                reply(&mut client, REPLY_SUCCEEDED).await?;
                tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
                Ok(())
            }
            Ok(Err(e)) => {
                reply(&mut client, REPLY_HOST_UNREACHABLE).await?;
                Err(anyhow!("{target:?} ({addr}): {e}"))
            }
            Err(_) => {
                reply(&mut client, REPLY_HOST_UNREACHABLE).await?;
                Err(anyhow!("{target:?} ({addr}): timeout"))
            }
        }
    }

    async fn connect(&self, addr: SocketAddr) -> std::io::Result<Box<dyn Upstream>> {
        if self.routes.contains(addr.ip()) {
            debug!("SOCKS5 {addr} via tunnel");
            Ok(Box::new(self.stack.tcp_connect(addr).await?))
        } else {
            debug!("SOCKS5 {addr} direct");
            let stream = TcpStream::connect(addr).await?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream))
        }
    }

    async fn resolve(&self, target: &Target) -> anyhow::Result<SocketAddr> {
        let (name, port) = match target {
            Target::Ip(addr) => return Ok(*addr),
            Target::Domain(name, port) => (name, *port),
        };

        if let Ok(ip) = name.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }

        for server in &self.dns_servers {
            match self.query_tunnel_dns(*server, name).await {
                Ok(Some(ip)) => return Ok(SocketAddr::new(IpAddr::V4(ip), port)),
                Ok(None) => break,
                Err(e) => warn!("DNS server {server}: {e}"),
            }
        }

        tokio::net::lookup_host((name.as_str(), port))
            .await?
            .find(|a| a.is_ipv4())
            .with_context(|| format!("{name}: no IPv4 address"))
    }

    async fn query_tunnel_dns(&self, server: Ipv4Addr, name: &str) -> anyhow::Result<Option<Ipv4Addr>> {
        let id = rand::random::<u16>();
        let query = dns_query(id, name)?;
        let socket = self.stack.udp_bind().await?;
        socket.send_to(&query, SocketAddr::new(IpAddr::V4(server), 53)).await?;

        let mut buf = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + DNS_TIMEOUT;
        loop {
            let (size, _) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await??;
            if let Some(answer) = parse_dns_response(&buf[..size], id) {
                return Ok(answer);
            }
        }
    }
}

trait Upstream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Upstream for T {}

async fn reply<S: AsyncWrite + Unpin>(stream: &mut S, code: u8) -> anyhow::Result<()> {
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    Ok(())
}

/// Reads the greeting and the request. `None` means a reply has been sent and the client should be dropped.
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> anyhow::Result<Option<Target>> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 {
        anyhow::bail!("not a SOCKS5 client");
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 0xff]).await?;
        return Ok(None);
    }
    stream.write_all(&[5, 0]).await?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 5 {
        anyhow::bail!("bad SOCKS5 request");
    }

    let target = match req[3] {
        1 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            Target::Ip(SocketAddr::new(IpAddr::V4(ip), u16::from_be_bytes([buf[4], buf[5]])))
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            Target::Domain(String::from_utf8_lossy(&name).into_owned(), u16::from_be_bytes(port))
        }
        4 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            Target::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                u16::from_be_bytes([buf[16], buf[17]]),
            ))
        }
        _ => {
            reply(stream, REPLY_ADDRESS_NOT_SUPPORTED).await?;
            return Ok(None);
        }
    };

    if req[1] != 1 {
        reply(stream, REPLY_COMMAND_NOT_SUPPORTED).await?;
        return Ok(None);
    }

    if matches!(&target, Target::Domain(name, _) if name.is_empty()) {
        reply(stream, REPLY_GENERAL_FAILURE).await?;
        return Ok(None);
    }

    Ok(Some(target))
}

fn dns_query(id: u16, name: &str) -> anyhow::Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(name.len() + 18);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            anyhow::bail!("invalid host name: {name}");
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    Ok(packet)
}

fn skip_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *packet.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(pos + 2);
        }
        pos += len + 1;
    }
}

/// `Some(None)` is an authoritative "no such name"; `None` is a response to ignore (wrong id, malformed).
fn parse_dns_response(packet: &[u8], id: u16) -> Option<Option<Ipv4Addr>> {
    if packet.len() < 12 || u16::from_be_bytes([packet[0], packet[1]]) != id || packet[2] & 0x80 == 0 {
        return None;
    }
    let rcode = packet[3] & 0x0f;
    if rcode == 3 {
        return Some(None);
    }
    if rcode != 0 {
        return None;
    }

    let questions = u16::from_be_bytes([packet[4], packet[5]]);
    let answers = u16::from_be_bytes([packet[6], packet[7]]);

    let mut pos = 12;
    for _ in 0..questions {
        pos = skip_name(packet, pos)? + 4;
    }
    for _ in 0..answers {
        pos = skip_name(packet, pos)?;
        let header = packet.get(pos..pos + 10)?;
        let rtype = u16::from_be_bytes([header[0], header[1]]);
        let rdlen = u16::from_be_bytes([header[8], header[9]]) as usize;
        pos += 10;
        let data = packet.get(pos..pos + rdlen)?;
        if rtype == 1 && rdlen == 4 {
            return Some(Some(Ipv4Addr::new(data[0], data[1], data[2], data[3])));
        }
        pos += rdlen;
    }
    Some(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_roundtrip() {
        let query = dns_query(0x1234, "intranet.example.com").unwrap();
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 2;
        response.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 1, 2, 3]);
        assert_eq!(
            parse_dns_response(&response, 0x1234),
            Some(Some(Ipv4Addr::new(10, 1, 2, 3)))
        );
        assert_eq!(parse_dns_response(&response, 0x4321), None);
    }

    #[test]
    fn dns_nxdomain() {
        let mut response = dns_query(7, "nope.example.com").unwrap();
        response[2] = 0x81;
        response[3] = 0x83;
        assert_eq!(parse_dns_response(&response, 7), Some(None));
    }

    #[tokio::test]
    async fn socks_handshake_domain() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move { handshake(&mut server).await.unwrap() });
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut answer = [0u8; 2];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, [5, 0]);
        let mut req = vec![5, 1, 0, 3, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        assert_eq!(task.await.unwrap(), Some(Target::Domain("example.com".to_owned(), 443)));
    }

    fn linked_stacks() -> (Arc<UserspaceStack>, Arc<UserspaceStack>) {
        let a = UserspaceStack::new(Ipv4Addr::new(10, 0, 0, 1), 1400);
        let b = UserspaceStack::new(Ipv4Addr::new(10, 0, 0, 2), 1400);

        for (from, to) in [(a.clone(), b.clone()), (b.clone(), a.clone())] {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2000];
                while let Ok(size) = from.recv(&mut buf).await {
                    if to.send(&buf[..size]).await.is_err() {
                        break;
                    }
                }
            });
        }
        (a, b)
    }

    async fn socks_echo(proxy: SocketAddr, target: SocketAddr) -> Vec<u8> {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut answer = [0u8; 2];
        client.read_exact(&mut answer).await.unwrap();
        let SocketAddr::V4(target) = target else { unreachable!() };
        let mut req = vec![5, 1, 0, 1];
        req.extend_from_slice(&target.ip().octets());
        req.extend_from_slice(&target.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], REPLY_SUCCEEDED);
        client.write_all(b"ping!").await.unwrap();
        let mut buf = vec![0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        buf
    }

    #[tokio::test]
    async fn socks_routes_tunnel_and_direct() {
        let (a, b) = linked_stacks();

        let mut remote = b
            .net
            .tcp_bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 80))
            .await
            .unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = remote.accept().await.unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
            stream.flush().await.unwrap();
        });

        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = local.accept().await.unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
        });

        let routes = TunnelRoutes {
            full: false,
            subnets: vec!["10.0.0.0/24".parse().unwrap()],
        };
        let listener = SocksServer::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let proxy = listener.local_addr().unwrap();
        tokio::spawn(SocksServer::new(a, routes, Vec::new()).run(listener));

        assert_eq!(socks_echo(proxy, "10.0.0.2:80".parse().unwrap()).await, b"ping!");
        assert_eq!(socks_echo(proxy, local_addr).await, b"ping!");
    }
}
