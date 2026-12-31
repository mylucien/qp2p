//! 把虚拟网卡接到 [`WirePeer`] 上：TUN 的包加密发出去，收到的解密写回 TUN。
//!
//! M1 只做「已知对端 + 显式端点」这一种：调用方把虚拟地址 → 对端公钥 → 候选地址
//! 的映射给进来，来包时才发起握手。信令接入（M2）之后，这份映射由服务端下发；
//! 懒打洞（M3）之后，这里的「来包触发」就是正式路径，不再是权宜。

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Bytes;
use rustc_hash::FxHashMap;

use super::peer::{Incoming, WirePeer};
use super::MAX_PACKET;

/// 同一个对端的两次握手尝试之间至少隔这么久，避免每个包都发一轮 init。
/// 重发由 WirePeer 负责（约 2.5 秒一轮），这里只管开新一轮
const CONNECT_GAP: Duration = Duration::from_secs(3);
/// 发起握手后等这么久还没有会话，就给触发它的那个包回 ICMP 不可达。
///
/// 设计稿 §3.4 的「握手预算」：应用不该为了一个连不上的对端干等 TCP 重传。
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(3);
/// 握手完成时回调：`(对端公钥, 端点)`。外壳用它打印「✓ 直连已建立」。
pub type LinkNotice = Arc<dyn Fn([u8; 32], SocketAddr) + Send + Sync>;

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

    /// 候选按「v4 优先」排：IPv4 排在前面，IPv6 留给 IPv4 不通时再试。
    ///
    /// 跨运营商时 IPv6 直连未必通（实测 CMCC ↔ 电信 v6 路径单向丢包/黑洞，
    /// 握手能过、数据全掉），如果 IPv6 探针和 IPv4 一起发、谁先回包就用谁，
    /// 经常选中这条坏 v6 路径，3 秒判定黑洞后才回退到 v4，表现为每几秒卡死。
    /// 所以 `connect` 会先只向 v4 候选发探针，把 v6 延后到约 250ms 仍无应答时
    /// 再补发（见 `spawn_retransmit`），两端都在同一运营商 v6 网络时仍能切到
    /// v6 直连，只是慢 250ms。
    pub fn prefer_v4(addr: &mut [SocketAddr]) {
        addr.sort_by_key(|a| !a.is_ipv4());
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

/// 跑起来，直到 TUN 关闭或对端收包循环出错。
///
/// `link` 为 `None` 表示没有虚拟网卡（`--punch-only` 或 TUN 建失败）：这时仍然
/// 要跑——收包循环就在这个函数里，没有它连 STUN 响应和握手都收不到。
///
/// 这条循环是数据面里**唯一**不能因为一次发送失败就退出的地方：漫游瞬间的
/// `ENETUNREACH` / `EMSGSIZE` 只该丢这一个包，不该让整条隧道静默死掉。
pub async fn run(
    peer: Arc<WirePeer>,
    link: Option<crate::route::TunLink>,
    routes: SharedRoutes,
    idle: Duration,
    notice: Option<LinkNotice>,
) -> Result<()> {
    let to_tun = link.as_ref().map(|l| l.to_tun.clone());
    let mut from_tun = link.map(|l| l.from_tun);

    // 收：UDP → 解密 → 写回 TUN（没有 TUN 时只维护会话与保活）。
    // 克隆一份给收包任务：主循环自己还要用 `to_tun` 回 ICMP。
    let recv_tun = to_tun.clone();
    let recv_peer = peer.clone();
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
                    if let Some(tx) = &recv_tun {
                        if tx.send(Bytes::copy_from_slice(&out[..len])).await.is_err() {
                            break;
                        }
                    }
                }
                Ok(Incoming::Handshake {
                    remote,
                    endpoint,
                    first,
                }) => {
                    if first {
                        tracing::info!(
                            "[wire] 握手完成：{} @ {endpoint}",
                            hex::encode(&remote[..8])
                        );
                        if let Some(cb) = &notice {
                            cb(remote, endpoint);
                        }
                    } else {
                        tracing::debug!(
                            "[wire] 重协商完成：{} @ {endpoint}",
                            hex::encode(&remote[..8])
                        );
                    }
                }
                Ok(Incoming::Ignored(reason)) => {
                    tracing::trace!("[wire] 丢弃：{reason}");
                }
                Err(e) => {
                    // 换网、ICMP 错误等都是暂时的，退出就永久失聪了
                    tracing::warn!("[wire] 收包失败：{e:#}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });

    // dst → (触发握手的那个包, 对端公钥, 发起时刻)
    let mut waiting: FxHashMap<Ipv4Addr, (Vec<u8>, [u8; 32], Instant)> = FxHashMap::default();

    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    loop {
        let step = match from_tun.as_mut() {
            Some(from_tun) => {
                tokio::select! {
                    packet = from_tun.recv() => {
                        let Some(packet) = packet else { break };
                        let mut batch = vec![packet];
                        while batch.len() < 128 {
                            match from_tun.try_recv() {
                                Ok(p) => batch.push(p),
                                Err(_) => break,
                            }
                        }
                        send_batched(&peer, &routes, batch, &mut waiting, &to_tun).await
                    }
                    _ = ticker.tick() => {
                        if let Err(e) = peer.tick(idle).await {
                            tracing::warn!("[wire] 维护失败：{e:#}");
                        }
                        expire_waiting(&peer, &to_tun, &mut waiting).await;
                        Step::Idle
                    }
                }
            }
            None => {
                ticker.tick().await;
                if let Err(e) = peer.tick(idle).await {
                    tracing::warn!("[wire] 维护失败：{e:#}");
                }
                expire_waiting(&peer, &to_tun, &mut waiting).await;
                Step::Idle
            }
        };

        match step {
            Step::Idle => {}
            Step::Unreachable(reply) => {
                if let Some(tx) = &to_tun {
                    if tx.send(reply).await.is_err() {
                        break;
                    }
                }
            }
            Step::Handshake(remote, endpoints) => {
                if let Err(e) = peer.ensure_connected(remote, &endpoints, CONNECT_GAP).await {
                    tracing::debug!("[wire] 发起握手失败：{e:#}");
                }
            }
        }
    }

    recv_task.abort();
    Ok(())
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

/// 处理完一个内层包之后要做的动作。
enum Step {
    Idle,
    Unreachable(Bytes),
    Handshake([u8; 32], Vec<SocketAddr>),
}

/// 处理一个内层包，返回接下来要做的动作。
/// 把同一目的地的连续包合成一批发；发不出去的走逐包的握手/持有路径。
async fn send_batched(
    peer: &Arc<WirePeer>,
    routes: &SharedRoutes,
    batch: Vec<Bytes>,
    waiting: &mut FxHashMap<Ipv4Addr, (Vec<u8>, [u8; 32], Instant)>,
    to_tun: &Option<tokio::sync::mpsc::Sender<Bytes>>,
) -> Step {
    let mut i = 0;
    while i < batch.len() {
        let dst = ipv4_dst(&batch[i]);
        let mut j = i + 1;
        while j < batch.len() && ipv4_dst(&batch[j]) == dst {
            j += 1;
        }
        let remote = dst.and_then(|d| {
            routes
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .remote_for(d)
        });
        let sent = match remote {
            Some(r) => peer.send_batch(&r, &batch[i..j]).await.unwrap_or_else(|e| {
                tracing::debug!("[wire] 发送失败：{e:#}");
                true
            }),
            None => false,
        };
        if !sent {
            for packet in &batch[i..j] {
                match await_step(peer, routes, packet, waiting).await {
                    Step::Idle => {}
                    Step::Unreachable(reply) => {
                        if let Some(tx) = to_tun {
                            let _ = tx.send(reply).await;
                        }
                    }
                    Step::Handshake(remote, endpoints) => {
                        if let Err(e) = peer.ensure_connected(remote, &endpoints, CONNECT_GAP).await
                        {
                            tracing::debug!("[wire] 发起握手失败：{e:#}");
                        }
                    }
                }
            }
        }
        i = j;
    }
    Step::Idle
}

async fn await_step(
    peer: &Arc<WirePeer>,
    routes: &SharedRoutes,
    packet: &[u8],
    waiting: &mut FxHashMap<Ipv4Addr, (Vec<u8>, [u8; 32], Instant)>,
) -> Step {
    let Some(dst) = ipv4_dst(packet) else {
        // 不是可路由的 v4 包（v6 / 截断 / 坏 IHL）：静默丢弃，
        // 这些不是「对端不可达」，回 ICMP 反而误导应用
        return Step::Idle;
    };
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
        return match unreachable_reply(packet, dst) {
            Some(reply) => Step::Unreachable(reply),
            None => Step::Idle,
        };
    };

    // 单个包发送失败只丢这个包：漫游瞬间的 ENETUNREACH 不该让隧道退出
    match peer.send_or_hold(&remote, packet).await {
        Ok(true) => return Step::Idle,
        Ok(false) => {}
        Err(e) => {
            tracing::debug!("[wire] 发送失败：{e:#}");
            return Step::Idle;
        }
    }

    if endpoints.is_empty() {
        tracing::debug!("[wire] 对端 {} 还没有候选地址", hex::encode(&remote[..8]));
        return match unreachable_reply(packet, dst) {
            Some(reply) => Step::Unreachable(reply),
            None => Step::Idle,
        };
    }

    // 包已经进了持有队列；记下第一条，握手预算到期还没成，就回 ICMP
    waiting
        .entry(dst)
        .or_insert_with(|| (packet.to_vec(), remote, Instant::now()));
    Step::Handshake(remote, endpoints)
}

/// 握手预算到点、仍然没有会话的：回 ICMP「主机不可达」并清掉。
///
/// 握手成功了就只清记录——应用已经在收数据，不该再收到一条不可达。
async fn expire_waiting(
    peer: &WirePeer,
    to_tun: &Option<tokio::sync::mpsc::Sender<Bytes>>,
    waiting: &mut FxHashMap<Ipv4Addr, (Vec<u8>, [u8; 32], Instant)>,
) {
    if waiting.is_empty() {
        return;
    }
    let due: Vec<Ipv4Addr> = waiting
        .iter()
        .filter(|(_, (_, _, at))| at.elapsed() >= HANDSHAKE_BUDGET)
        .map(|(dst, _)| *dst)
        .collect();
    for dst in due {
        let Some((packet, remote, _)) = waiting.get(&dst).cloned() else {
            continue;
        };
        if peer.has_session(&remote).await {
            waiting.remove(&dst);
            continue;
        }
        waiting.remove(&dst);
        if let Some(reply) = unreachable_reply(&packet, dst) {
            if let Some(tx) = to_tun {
                let _ = tx.send(reply).await;
            }
        }
    }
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
