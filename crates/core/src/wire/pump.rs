//! 把虚拟网卡接到 [`WirePeer`] 上：TUN 的包加密发出去，收到的解密写回 TUN。
//!
//! M1 只做「已知对端 + 显式端点」这一种：调用方把虚拟地址 → 对端公钥 → 候选地址
//! 的映射给进来，来包时才发起握手。信令接入（M2）之后，这份映射由服务端下发；
//! 懒打洞（M3）之后，这里的「来包触发」就是正式路径，不再是权宜。

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use rustc_hash::FxHashMap;

use super::peer::{Incoming, WirePeer};
use super::MAX_PACKET;

/// 同一个对端的两次握手尝试之间至少隔这么久，避免每个包都发一轮 init。
const CONNECT_GAP: Duration = Duration::from_secs(1);

/// 运行时可更新的映射表。
///
/// 信令每次推来对端列表（`peer_online` / `punch_info` / 重注册）都要能就地换掉
/// 这份映射，所以不能像 M1 那样按值传进 `run`：那样子进程里改不到。
pub type SharedRoutes = Arc<RwLock<PumpRoutes>>;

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

    /// 候选按「v6 优先」排一下。
    ///
    /// 两个都在同一运营商 v6 网络里的节点，v6 直连能完全绕开 NAT；
    /// 即使不绕，v6 路由通常也更短。握手是并行发给所有候选的，
    /// 这里的顺序只决定「谁的探针先出去」——先后几十毫秒，但先到的那个
    /// 决定了建成的是哪条路径。
    pub fn prefer_v6(addr: &mut Vec<SocketAddr>) {
        addr.sort_by_key(|a| !a.is_ipv6());
    }

    /// 清空整张表（信令给了新快照时重建）。
    pub fn clear(&mut self) {
        self.virt_to_remote.clear();
        self.endpoints.clear();
    }

    /// 换掉某个对端的候选地址（`punch_info` 之后映射变了）。
    pub fn set_endpoints(&mut self, remote: [u8; 32], endpoints: Vec<SocketAddr>) {
        self.endpoints.insert(remote, endpoints);
    }

    /// 忘掉一个对端（它退出了这个网络）。
    pub fn remove(&mut self, virtual_ip: Ipv4Addr) {
        if let Some(remote) = self.virt_to_remote.remove(&virtual_ip) {
            self.endpoints.remove(&remote);
        }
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

/// 给发不出去的内层包回一个 ICMP「主机不可达」。
///
/// 懒打洞下"这个对端此刻没连着"是最常见的状态，静默丢弃会让应用等到 TCP
/// 重传超时。回一句不可达，应用几百毫秒内就知道，能立刻切下一个地址。
fn unreachable_reply(packet: &[u8], dst: Ipv4Addr) -> Option<Bytes> {
    let src = crate::route::ip::parse(packet)?.src;
    // 源地址写成"被丢弃的那个目标"，这样应用看到的是它要连的地址不可达
    Some(Bytes::from(crate::route::ip::build_unreachable(
        dst, src, packet,
    )))
}

/// 一个待发内层包的去向。
enum Routed {
    /// 已加密发出（或有会话时进了发送队列）
    Sent,
    /// 目标虚拟地址不在这个网络的映射里
    NoRoute(Ipv4Addr),
    /// 对端在映射里，但还没有候选地址（握手无从发起）
    NoEndpoints(Ipv4Addr),
    /// 没有会话：带着候选地址去握手，包先留在持有队列里
    Handshake([u8; 32], Vec<SocketAddr>),
}

/// 把一个内层包路由出去。
async fn route_packet(
    peer: &Arc<WirePeer>,
    routes: &SharedRoutes,
    packet: &[u8],
) -> Result<Routed> {
    let Some(dst) = ipv4_dst(packet) else {
        // 不是可路由的 v4 包（v6 / 截断 / 坏 IHL）：静默丢弃，
        // 这些不是"对端不可达"，回 ICMP 反而误导应用
        return Ok(Routed::Sent);
    };
    // 只在锁里取需要的两样，别把 await 带进临界区
    let (remote, endpoints) = {
        let table = match routes.read() {
            Ok(t) => t,
            Err(e) => e.into_inner(),
        };
        match table.remote_for(dst) {
            Some(remote) => (
                Some(remote),
                table.endpoints_for(&remote).cloned().unwrap_or_default(),
            ),
            None => (None, Vec::new()),
        }
    };

    let Some(remote) = remote else {
        tracing::debug!("[wire] 目标 {dst} 不在映射里");
        return Ok(Routed::NoRoute(dst));
    };
    if peer.send_or_hold(&remote, packet).await? {
        return Ok(Routed::Sent);
    }
    // 没有会话：包已经进了持有队列（几十个包 / 64 KB），握手成功就冲刷
    if endpoints.is_empty() {
        tracing::debug!("[wire] 对端 {} 还没有候选地址", hex::encode(&remote[..8]));
        return Ok(Routed::NoEndpoints(dst));
    }
    Ok(Routed::Handshake(remote, endpoints))
}

/// 跑起来，直到 TUN 关闭或对端收包循环出错。
pub async fn run(
    peer: Arc<WirePeer>,
    mut link: crate::route::TunLink,
    routes: SharedRoutes,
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
                    // 空内层包是对端的保活（单向流量时补的），不写进 TUN
                    if len == 0 {
                        continue;
                    }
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

    // 发：TUN → 查表 → 加密发出去；没会话就先发握手并缓存。
    //
    // select 的两个分支都不 await 别的东西：TUN 包的后续动作（回 ICMP、
    // 发握手）放到 select 之后做，免得在持有 `link.from_tun` 的借用时又去借
    // 整个 `link`。
    enum Step {
        Idle,
        Unreachable(Bytes),
        Connect([u8; 32], Vec<SocketAddr>),
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    loop {
        let step = tokio::select! {
            packet = link.from_tun.recv() => {
                let Some(packet) = packet else { break };
                match route_packet(&peer, &routes, &packet).await? {
                    Routed::Sent => Step::Idle,
                    Routed::NoRoute(dst) | Routed::NoEndpoints(dst) => {
                        match unreachable_reply(&packet, dst) {
                            Some(reply) => Step::Unreachable(reply),
                            None => Step::Idle,
                        }
                    }
                    Routed::Handshake(remote, endpoints) => Step::Connect(remote, endpoints),
                }
            }
            _ = ticker.tick() => {
                peer.tick(idle).await?;
                Step::Idle
            }
        };
        match step {
            Step::Idle => {}
            Step::Unreachable(reply) => {
                if link.to_tun.send(reply).await.is_err() {
                    break;
                }
            }
            Step::Connect(remote, endpoints) => {
                peer.ensure_connected(remote, &endpoints, CONNECT_GAP)
                    .await?;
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
