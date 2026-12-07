//! 把虚拟网卡接到 [`WirePeer`] 上：TUN 的包加密发出去，收到的解密写回 TUN。
//!
//! M1 只做「已知对端 + 显式端点」这一种：调用方把虚拟地址 → 对端公钥 → 候选地址
//! 的映射给进来，来包时才发起握手。信令接入（M2）之后，这份映射由服务端下发；
//! 懒打洞（M3）之后，这里的「来包触发」就是正式路径，不再是权宜。

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use rustc_hash::FxHashMap;

use super::peer::{Incoming, WirePeer};
use super::MAX_PACKET;

/// 同一个对端的两次握手尝试之间至少隔这么久，避免每个包都发一轮 init。
const CONNECT_GAP: Duration = Duration::from_secs(1);

/// 虚拟地址 → 对端公钥 → 候选地址。
pub struct PumpRoutes {
    pub virt_to_remote: FxHashMap<Ipv4Addr, [u8; 32]>,
    pub endpoints: FxHashMap<[u8; 32], Vec<SocketAddr>>,
}

impl PumpRoutes {
    pub fn new() -> Self {
        Self {
            virt_to_remote: FxHashMap::default(),
            endpoints: FxHashMap::default(),
        }
    }

    pub fn add(&mut self, virtual_ip: Ipv4Addr, remote: [u8; 32], endpoints: Vec<SocketAddr>) {
        self.virt_to_remote.insert(virtual_ip, remote);
        self.endpoints.insert(remote, endpoints);
    }

    pub fn remote_for(&self, dst: Ipv4Addr) -> Option<[u8; 32]> {
        self.virt_to_remote.get(&dst).copied()
    }

    pub fn endpoints_for(&self, remote: &[u8; 32]) -> Option<&Vec<SocketAddr>> {
        self.endpoints.get(remote)
    }
}

impl Default for PumpRoutes {
    fn default() -> Self {
        Self::new()
    }
}

/// 从内层 IPv4 包里取目的地址。
///
/// 只认 v4：v6 走另一套（M5）。返回 `None` 表示不是可路由的 v4 包（v6、截断、坏 IHL）。
pub fn ipv4_dst(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    Some(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ))
}

/// 跑起来，直到 TUN 关闭或对端收包循环出错。
pub async fn run(
    peer: Arc<WirePeer>,
    mut link: crate::route::TunLink,
    routes: PumpRoutes,
    idle: Duration,
) -> Result<()> {
    let to_tun = link.to_tun.clone();
    let recv_peer = peer.clone();

    // 收：UDP → 解密 → 写 TUN
    let recv_task = tokio::spawn(async move {
        let mut pkt = vec![0u8; MAX_PACKET];
        let mut out = vec![0u8; MAX_PACKET];
        loop {
            match recv_peer.recv(&mut pkt, &mut out).await {
                Ok(Incoming::Data { len, .. }) => {
                    if to_tun
                        .send(Bytes::copy_from_slice(&out[..len]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(Incoming::Handshake { remote, endpoint }) => {
                    tracing::info!(
                        "[wire] 握手完成：{} @ {endpoint}",
                        hex::encode(&remote[..8])
                    );
                }
                Ok(Incoming::Ignored(reason)) => {
                    tracing::trace!("[wire] 丢弃：{reason}");
                }
                Err(e) => {
                    tracing::warn!("[wire] 收包失败：{e:#}");
                    break;
                }
            }
        }
    });

    // 发：TUN → 查表 → 加密发出去；没会话就先发握手并缓存
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            packet = link.from_tun.recv() => {
                let Some(packet) = packet else { break };
                let Some(dst) = ipv4_dst(&packet) else { continue };
                let Some(remote) = routes.remote_for(dst) else {
                    tracing::debug!("[wire] 目标 {dst} 不在映射里，丢弃");
                    continue;
                };
                if !peer.send_or_hold(&remote, &packet).await? {
                    if let Some(endpoints) = routes.endpoints_for(&remote) {
                        peer.ensure_connected(remote, endpoints, CONNECT_GAP).await?;
                    } else {
                        tracing::debug!("[wire] 对端 {} 没有候选地址，无法握手", hex::encode(&remote[..8]));
                    }
                }
            }
            _ = ticker.tick() => {
                peer.tick(idle).await?;
            }
        }
    }

    recv_task.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45; // v4, IHL=5
        p[3] = 40; // 总长度低字节（这里只给解析用，不校验）
        p[16..20].copy_from_slice(&dst);
        p
    }

    #[test]
    fn reads_destination() {
        let p = ipv4_packet([10, 78, 0, 2]);
        assert_eq!(ipv4_dst(&p), Some(Ipv4Addr::new(10, 78, 0, 2)));
    }

    #[test]
    fn rejects_v6_and_truncated() {
        let mut p = ipv4_packet([10, 78, 0, 2]);
        p[0] = 0x60; // v6
        assert_eq!(ipv4_dst(&p), None);
        assert_eq!(ipv4_dst(&[0x45; 10]), None);
        // IHL 声明 10 个 4 字节（40），但包只有 30
        let mut q = ipv4_packet([1, 2, 3, 4]);
        q[0] = 0x4a;
        q.truncate(30);
        assert_eq!(ipv4_dst(&q), None);
    }
}
