use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tracing::trace;

use crate::{
    model::params::TunnelParams,
    platform::{NetworkInterface, Platform, PlatformAccess, UdpSocketExt},
    tunnel::userspace::{TunnelUdpSocket, UserspaceStack},
};

const SCV_INTERVAL: Duration = Duration::from_secs(20);
const SCV_DEADLINE: Duration = Duration::from_mins(10);
const LOOP_INTERVAL: Duration = Duration::from_secs(1);

const SCV_COMPLIANCE_DATA: &[u8] = &[
    0x44, 0x56, 0x10, 0x0, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0, 0x7, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x45,
    0x4b, 0x77, 0x60, 0x61, 0x59, 0x01, 0x09, 0x33, 0x47, 0x77, 0xd0, 0x45, 0x77, 0x03, 0x05, 0x00, 0x00, 0x00, 0x51,
    0x94, 0xe8, 0x98, 0x03, 0xb5, 0xff, 00,
];

pub struct ScvRunner {
    dst: Ipv4Addr,
    tunnel_device: String,
    ready: Arc<AtomicBool>,
    stack: Option<Arc<UserspaceStack>>,
}

impl ScvRunner {
    pub fn new(dst: Ipv4Addr, tunnel_device: String, ready: Arc<AtomicBool>) -> Self {
        Self {
            dst,
            tunnel_device,
            ready,
            stack: None,
        }
    }

    pub fn set_userspace_stack(&mut self, stack: Arc<UserspaceStack>) {
        self.stack = Some(stack);
    }

    pub async fn run(&self) -> anyhow::Result<()> {
        let udp = if let Some(stack) = &self.stack {
            TunnelUdpSocket::Userspace(stack.udp_bind().await?)
        } else {
            let udp = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
            // Force egress via the tunnel adapter — see KeepaliveRunner for why.
            udp.bind_to_tunnel(&self.tunnel_device)?;
            TunnelUdpSocket::Os(udp)
        };

        let now = std::time::Instant::now();

        while now.elapsed() < SCV_DEADLINE {
            if Platform::get().new_network_interface().is_online() && self.ready.load(Ordering::SeqCst) {
                trace!("Sending SCV data to {}", self.dst);
                let _ = udp
                    .send_to(SCV_COMPLIANCE_DATA, (self.dst, TunnelParams::IPSEC_SCV_PORT).into())
                    .await;
                tokio::time::sleep(SCV_INTERVAL).await;
            } else {
                tokio::time::sleep(LOOP_INTERVAL).await;
            }
        }
        futures::future::pending().await
    }
}
