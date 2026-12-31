//! M1 的端点：一个 UDP socket + 会话表 + 握手状态机。
//!
//! 这个模块只负责「把内层包加密发出去 / 收回来解密」，不关心信令、不关心 TUN。
//! 调用方自己驱动收包循环，把解密后的包写进 TUN（或反过来）。
//!
//! M1 用 `tokio::net::UdpSocket`；M1.5 换成 `quinn-udp` 的批量收发（GSO/GRO/`recvmmsg`）
//! 时只改 [`WirePeer::recv`] / [`WirePeer::send_to`] 两处，会话与握手逻辑不动。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use super::handshake::{self, Handshake, MAC1_LEN};
use super::header::{self, DataHeader, DATA_HEADER_LEN, TYPE_LEN};
use super::keys::StaticKeys;
use super::session::Session;
use super::session::SessionTable;

/// 索引字段长度（u32 LE）。
const INDEX_LEN: usize = 4;
/// init 头：type + sender。
const INIT_HEADER: usize = TYPE_LEN + INDEX_LEN;
/// resp 头：type + sender + receiver。
const RESP_HEADER: usize = TYPE_LEN + 2 * INDEX_LEN;

/// 等握手时最多缓存多少内层包 / 多少字节。超过就丢最旧的：TCP 会自己重传。
pub const HOLD_PACKETS: usize = 40;
pub const HOLD_BYTES: usize = 64 * 1024;
/// init 限速：每个源 IP 每秒补 10 个令牌，最多攒 20 个。
/// 空载荷时 Noise 消息的固定长度，其后到 mac1 之间是随机填充
const INIT_NOISE: usize = 96;
const RESP_NOISE: usize = 48;
const MAX_PAD: usize = 192;

/// 组一个握手包：头 + Noise 消息 + 随机长度填充 + mac1 占位（由 `remac` 填）。
/// 头部写完后重算 mac1（它覆盖整个包体）。
fn remac(pkt: &mut [u8], remote: &[u8; 32]) {
    let body = pkt.len() - MAC1_LEN;
    let tag = handshake::mac1_tag(&handshake::mac1_key(remote), &pkt[..body]);
    pkt[body..].copy_from_slice(&tag);
}

fn seal_handshake(head: usize, noise: &[u8]) -> Vec<u8> {
    use rand::{Rng, RngCore};
    let pad = rand::thread_rng().gen_range(0..=MAX_PAD);
    let body = head + noise.len() + pad;
    let mut pkt = vec![0u8; body + MAC1_LEN];
    pkt[head..head + noise.len()].copy_from_slice(noise);
    rand::thread_rng().fill_bytes(&mut pkt[head + noise.len()..body]);
    pkt
}

const INIT_RATE: f32 = 10.0;
const INIT_BURST: f32 = 20.0;
/// 持有队列最长存活：超过就丢。重传交给 TCP，别把过期包灌出去。
const HOLD_TTL: Duration = Duration::from_secs(10);

/// 同一对端在这个窗口内重复发 init，视为重传，不再换密钥。
const DUPLICATE_INIT_WINDOW: Duration = Duration::from_secs(10);

/// 握手多久没结果就放弃（M1 固定值；M3 起由「来包预算」驱动）。
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

/// 建一对 v4/v6 socket，共用同一个端口。
///
/// 只在 `bind` 是「0.0.0.0」时才尝试 v6：用户显式绑了某个 v4 地址，说明他就想
/// 只在这个地址上收，多开一个 v6 反而会让候选里出现他并不期望的地址。
///
/// v6 socket 显式设 `IPV6_V6ONLY`：Linux 上 `[::]` 默认双栈，不设的话 v4 的包会
/// 从两个 socket 各来一次，同一份数据被处理两遍。
fn bind_pair(bind: SocketAddr, ipv6: bool) -> Result<(UdpSocket, Option<UdpSocket>)> {
    let sock = std::net::UdpSocket::bind(bind).with_context(|| format!("绑定 UDP {bind} 失败"))?;
    // Windows 默认会在收到 ICMP 端口不可达后把下一次 recv 变成 WSAECONNRESET
    // （10054，日志里「远程主机强迫关闭了一个现有的连接」）。打洞本来就会往
    // 多个候选/旧地址发包，必然收到 ICMP，必须关掉这个行为。
    #[cfg(windows)]
    disable_udp_connreset(&sock);
    sock.set_nonblocking(true).context("设置非阻塞失败")?;
    let local = sock.local_addr().context("读取本地 UDP 地址失败")?;
    let sock = UdpSocket::from_std(sock).context("注册到 tokio 失败")?;

    if !ipv6 || !(bind.ip().is_unspecified() && bind.is_ipv4()) {
        return Ok((sock, None));
    }

    use socket2::{Domain, Protocol, Socket, Type};
    let v6: Result<UdpSocket> = (|| {
        let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
            .context("创建 IPv6 socket 失败")?;
        s.set_only_v6(true).context("设置 IPV6_V6ONLY 失败")?;
        s.set_nonblocking(true).context("设置非阻塞失败")?;
        let addr = SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            local.port(),
        );
        s.bind(&addr.into())
            .with_context(|| format!("绑定 IPv6 {addr} 失败"))?;
        let std_sock: std::net::UdpSocket = s.into();
        UdpSocket::from_std(std_sock).context("把 IPv6 socket 注册到 tokio 失败")
    })();
    match v6 {
        Ok(s) => Ok((sock, Some(s))),
        Err(e) => {
            // 没有 v6 的机器很常见（关掉 v6、容器里没地址）：不是错误，只是少一族
            tracing::info!("[wire] IPv6 socket 没建起来（{e:#}），只用 IPv4");
            Ok((sock, None))
        }
    }
}

/// 关闭 Windows UDP socket 的「ICMP 端口不可达 → 下次 recv 返回 WSAECONNRESET」。
#[cfg(windows)]
fn disable_udp_connreset(sock: &std::net::UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    // SIO_UDP_CONNRESET = _WSAIOW(IOC_VENDOR, 12)
    const SIO_UDP_CONNRESET: u32 = 0x9800_000c;
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            code: u32,
            in_buf: *const u8,
            in_len: u32,
            out_buf: *mut u8,
            out_len: u32,
            returned: *mut u32,
            overlapped: *mut core::ffi::c_void,
            completion: *mut core::ffi::c_void,
        ) -> i32;
    }
    let disable: u32 = 0;
    let mut returned: u32 = 0;
    // SAFETY: 所有指针指向本栈帧内的有效内存，调用同步返回
    unsafe {
        WSAIoctl(
            sock.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            &disable as *const u32 as *const u8,
            4,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
    }
}

pub struct WireConfig {
    pub keys: StaticKeys,
    pub network_id: String,
    /// 用户口令派生出的 psk。`None` 时按对端公钥派生一个公开 psk（见 `default_psk`）。
    pub psk: Option<[u8; 32]>,
    /// 是否启用 IPv6（建 v6 socket、接受/发起 v6 握手、上报 v6 候选）。
    /// 关闭时只走 IPv4：不建 v6 socket，对端报来的 v6 候选也不尝试。
    pub ipv6: bool,
}

/// 收到一个包之后给调用方的结论。
pub enum Incoming {
    /// 一个解密后的内层包，长度在 `out[..len]`。
    Data {
        remote: [u8; 32],
        endpoint: SocketAddr,
        len: usize,
    },
    /// 握手完成（对端可能刚建立 / 刚漫游）。
    Handshake {
        remote: [u8; 32],
        endpoint: SocketAddr,
        /// 此前没有可用会话（首次建连 / 断线后恢复）。重协商与并发握手的
        /// 第二把为 `false`，上层不应重复提示「直连已建立」。
        first: bool,
    },
    /// 不需要处理的包（原因仅用于日志，不回包）。
    Ignored(&'static str),
}

/// 「公钥 → 虚拟地址」的解析器，由外壳注入（指向对端目录）。
pub type IpResolver = Arc<dyn Fn([u8; 32]) -> Option<std::net::Ipv4Addr> + Send + Sync>;

/// 极简令牌桶：容量 20、每秒补 10。
struct Bucket {
    tokens: f32,
    at: Instant,
}

/// 上次回给某个对端的 resp，用来应对 init 重传。
struct RecentResp {
    /// 对端在这条 init 里用的 sender_index：不同说明它重开了握手，不是重传
    sender: u32,
    pkt: Vec<u8>,
    at: Instant,
}

/// 一次 GRO 收到的一串数据报，逐个交给上层（只有 Linux 的 GRO 读路径用）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct RxBatch {
    buf: Vec<u8>,
    len: usize,
    off: usize,
    seg: usize,
    src: SocketAddr,
}

/// 这么久以内的再次 connect 并进同一轮握手
const HANDSHAKE_ROUND: Duration = Duration::from_secs(3);

struct Pending {
    remote: [u8; 32],
    handshake: Handshake,
    local_index: u32,
    started: Instant,
    /// 本轮的 init 原文与目标地址：同一轮里只用这一个握手
    pkt: Vec<u8>,
    endpoints: Vec<SocketAddr>,
    /// 第一轮不发、等 IPv4 没应答再补发的候选（目前是 IPv6 地址）。
    /// 见 `PumpRoutes::prefer_v4` 的说明。
    deferred: Vec<SocketAddr>,
    /// IPv6 候选是否已经放行（没 IPv4 时一开始就为 true，否则要等够
    /// `V6_DEFER` 才放行）。放行后新学到的 IPv6 候选才会立刻发探针。
    v6_active: bool,
    /// 冷却中的 v6：别的路迟迟没应答才用
    last_resort: Vec<SocketAddr>,
}

/// IPv6 候选延后多久才补发。
///
/// 不要按 RFC 8305 的 250ms：v4 的 resp 只要丢一次，250ms 一到对端就会把同一
/// 个 init 从 v6 再发一遍；应答方按缓存把 resp 从 v6 源地址重发回去，发起方
/// 就会把会话端点选成 v6。跨运营商 v6 即使能通也常带 20~30% 丢包（实测
/// 2026-12-31 17:06：Windows ↔ 106/192.168.1.1 整条会话被切到 v6 后持续丢包），
/// 而且这种「半死」路径不会触发 3 秒摘除，会话就一直卡在 v6 上。
/// 1 秒内 v4 有多次重传机会（250/450/700ms 左右），足够把丢一次的 resp 补回来。
const V6_DEFER: Duration = Duration::from_millis(1000);

/// 正在握手时缓存的内层包。
struct Hold {
    packets: VecDeque<Vec<u8>>,
    bytes: usize,
    /// 什么时候开始攒的：握不上手超过 `HOLD_TTL` 就整队丢掉
    started: Instant,
}

impl Default for Hold {
    fn default() -> Self {
        Self {
            packets: VecDeque::new(),
            bytes: 0,
            started: Instant::now(),
        }
    }
}

pub struct WirePeer {
    sock: Arc<UdpSocket>,
    /// 同一个端口的 IPv6 socket（`--bind` 是 0.0.0.0 时才有）。
    ///
    /// 双栈的意义不在"我也能连 v6"，而在**候选里能报一条 v6 地址**：
    /// 两个都在同一运营商 v6 网络里的节点，走 v6 能省掉 NAT 打洞这一环。
    sock6: Option<Arc<UdpSocket>>,
    keys: StaticKeys,
    network_id: String,
    mask: [u8; TYPE_LEN],
    prologue: Vec<u8>,
    user_psk: Option<[u8; 32]>,
    table: Mutex<SessionTable>,
    pending: Mutex<HashMap<u32, Pending>>,
    /// `pending` 里还有几条：收包热路径用它做无锁快判，绝大多数包不该因此多锁一次。
    pending_len: AtomicUsize,
    hold: Mutex<HashMap<[u8; 32], Hold>>,
    /// 最近一次握手回出去的 resp，按对端公钥缓存。
    ///
    /// 对端重传 init 时原样重发这一条——resp 丢一次不该让握手卡 10 秒。
    /// 只在 (对端, sender_index) 都相同、且还在窗口内时才当重传。
    resps: Mutex<HashMap<[u8; 32], RecentResp>>,
    /// 公钥 → 虚拟地址的解析器（由外壳注入，指向对端目录）。
    ///
    /// 用它而不是让会话表存一份：目录会随信令变，两边存两份迟早不一致。
    ip_resolver: std::sync::OnceLock<IpResolver>,
    /// 每个源 IP 的 init 令牌桶：mac1 的密钥由公开的接收方公钥派生，
    /// 网络里任何成员都能灌 init 烧 responder 的两次 X25519。
    init_buckets: Mutex<HashMap<IpAddr, Bucket>>,
    /// 等 STUN 响应的槽位，按 txid 索引。
    ///
    /// STUN 必须在**隧道这个 socket** 上做：另起一个端口学到的映射属于那个端口，
    /// 拿去注册等于报错候选。所以收包循环要认出 STUN 响应并回填到这里。
    stun_waiters: Mutex<HashMap<[u8; 12], tokio::sync::oneshot::Sender<SocketAddr>>>,
    sent_packets: AtomicU64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    rx: Mutex<RxBatch>,
    bad_paths: Mutex<super::bad_path::BadPaths>,
    cloak: header::Cloak,
    /// 虚拟网段。发往这里的握手会套进隧道自己，一律不用
    tunnel_net: std::sync::OnceLock<crate::route::Cidr>,
    me: std::sync::Weak<Self>,
    /// 要发起新握手时通知控制面走信令撮合（让对端也往回打）
    waker: std::sync::OnceLock<tokio::sync::mpsc::Sender<[u8; 32]>>,
    pub local_addr: SocketAddr,
    /// v6 socket 的本地地址（有双栈时）。
    pub local_addr6: Option<SocketAddr>,
}

impl WirePeer {
    pub async fn bind(cfg: WireConfig, bind: SocketAddr) -> Result<Arc<Self>> {
        let (sock, sock6) = bind_pair(bind, cfg.ipv6)?;
        let local_addr = sock.local_addr().context("读取本地 UDP 地址失败")?;
        let local_addr6 = match &sock6 {
            Some(s) => Some(s.local_addr().context("读取本地 IPv6 地址失败")?),
            None => None,
        };
        #[cfg(target_os = "linux")]
        for s in std::iter::once(&sock).chain(sock6.as_ref()) {
            super::udp::tune(s);
        }
        let cloak = header::Cloak::new(&cfg.network_id, cfg.psk.as_ref());
        Ok(Arc::new_cyclic(|me| Self {
            me: me.clone(),
            sock: Arc::new(sock),
            sock6: sock6.map(Arc::new),
            mask: header::type_mask(&cfg.network_id),
            prologue: handshake::prologue(&cfg.network_id),
            network_id: cfg.network_id,
            keys: cfg.keys,
            user_psk: cfg.psk,
            table: Mutex::new(SessionTable::default()),
            pending: Mutex::new(HashMap::new()),
            pending_len: AtomicUsize::new(0),
            hold: Mutex::new(HashMap::new()),
            resps: Mutex::new(HashMap::new()),
            ip_resolver: std::sync::OnceLock::new(),
            init_buckets: Mutex::new(HashMap::new()),
            stun_waiters: Mutex::new(HashMap::new()),
            sent_packets: AtomicU64::new(0),
            waker: Default::default(),
            bad_paths: Default::default(),
            cloak,
            tunnel_net: Default::default(),
            rx: Mutex::new(RxBatch {
                buf: vec![0; 65536],
                len: 0,
                off: 0,
                seg: 1,
                src: local_addr,
            }),
            local_addr,
            local_addr6,
        }))
    }

    pub fn public_key(&self) -> [u8; 32] {
        *self.keys.public()
    }

    /// 作为 responder 该用的 psk：用户口令优先，否则按「我方是 responder」派生。
    fn psk_for_responder(&self) -> [u8; 32] {
        self.user_psk
            .unwrap_or_else(|| handshake::default_psk(&self.network_id, self.keys.public()))
    }

    /// 主动连接时的 psk：对端是 responder，所以按对端公钥派生。
    fn psk_for_remote(&self, remote: &[u8; 32]) -> [u8; 32] {
        self.user_psk
            .unwrap_or_else(|| handshake::default_psk(&self.network_id, remote))
    }

    /// 向所有候选发 init。同一份 init 发给每个候选（候选之间是竞速关系）。
    async fn send_probe(&self, pkt: &[u8], order: &[SocketAddr]) {
        for ep in order {
            // 单个候选发失败不该中止整轮（比如本机没有 v6 时会 ENETUNREACH），
            // 否则剩下能用的 v4 候选一个都发不出去
            if let Err(e) = self.send_to(pkt, *ep).await {
                tracing::debug!("[wire] 探针发不到 {ep}：{e:#}");
            }
        }
    }

    /// 打洞窗口内快速重发同一个 init：丢一个包不该等上层 1 秒后再试。
    /// 握手完成、超时清掉、或同一对端有了更新的 init 就停。
    /// 握手前撒几个随机长度的垃圾包：一条流的头几个包不再是固定模样。
    async fn send_junk(&self, order: &[SocketAddr]) {
        use rand::{Rng, RngCore};
        let count = rand::thread_rng().gen_range(1..=3);
        for _ in 0..count {
            let mut junk = vec![0u8; rand::thread_rng().gen_range(40..=240)];
            rand::thread_rng().fill_bytes(&mut junk);
            self.send_probe(&junk, order).await;
        }
    }

    fn spawn_retransmit(&self, index: u32) {
        let me = self.me.clone();
        tokio::spawn(async move {
            // 第一拍对齐 V6_DEFER
            for gap in [250u64, 200, 200, 250, 300, 300, 500, 500] {
                let jitter = rand::Rng::gen_range(&mut rand::thread_rng(), 0..=60);
                tokio::time::sleep(Duration::from_millis(gap - 30 + jitter)).await;
                let Some(peer) = me.upgrade() else { return };
                // 握手完成或超时清掉后表里就没有了。
                // 到 V6_DEFER 后把延后的 IPv6 候选并进本轮目标，之后全地址重传。
                let Some((pkt, endpoints)) = ({
                    let mut pending = peer.pending.lock().await;
                    pending.get_mut(&index).map(|p| {
                        if !p.v6_active
                            && !p.deferred.is_empty()
                            && p.started.elapsed() + Duration::from_millis(40) >= V6_DEFER
                        {
                            p.v6_active = true;
                            let deferred = std::mem::take(&mut p.deferred);
                            for addr in deferred {
                                if !p.endpoints.contains(&addr) {
                                    p.endpoints.push(addr);
                                }
                            }
                        }
                        if p.started.elapsed() >= super::bad_path::LAST_RESORT {
                            let rest = std::mem::take(&mut p.last_resort);
                            p.endpoints.extend(rest);
                        }
                        (p.pkt.clone(), p.endpoints.clone())
                    })
                }) else {
                    return;
                };
                peer.send_probe(&pkt, &endpoints).await;
            }
        });
    }

    /// 告诉数据面虚拟网段是哪个。
    pub fn set_tunnel_net(&self, net: crate::route::Cidr) {
        let _ = self.tunnel_net.set(net);
    }

    pub(crate) fn in_tunnel(&self, addr: &SocketAddr) -> bool {
        match (self.tunnel_net.get(), addr.ip()) {
            (Some(net), IpAddr::V4(ip)) => net.contains(ip),
            _ => false,
        }
    }

    pub async fn connect(&self, remote: [u8; 32], endpoints: &[SocketAddr]) -> Result<()> {
        if endpoints.is_empty() {
            anyhow::bail!("没有候选地址");
        }
        let mut order: Vec<SocketAddr> = endpoints
            .iter()
            .copied()
            .filter(|a| !self.in_tunnel(a))
            .collect();
        if order.is_empty() {
            anyhow::bail!("候选地址全在虚拟网段里");
        }
        // 没开 IPv6（或机器没建出 v6 socket）时，对端即使报了 v6 地址也不试
        if self.sock6.is_none() {
            order.retain(SocketAddr::is_ipv4);
            if order.is_empty() {
                anyhow::bail!("对端只报了 IPv6 地址，但本机未启用 IPv6");
            }
        }
        let mut last_resort =
            self.bad_paths
                .lock()
                .await
                .filter(remote, &mut order, Instant::now());
        // 给的地址全在冷却：没别的可选，直接用
        if order.is_empty() {
            order = std::mem::take(&mut last_resort);
        }
        // v4 先发、v6 延后：跨运营商 v6 路径可能是黑洞，不能让它抢先用上
        super::pump::PumpRoutes::prefer_v4(&mut order);
        // 几个触发源（发包、撮合应答、静默恢复）可能挤在一起：并进同一轮，
        // 否则握手次数超过会话槽，对端还在用的旧会话会被挤掉
        let joined = {
            let mut pending = self.pending.lock().await;
            pending
                .values_mut()
                .find(|p| p.remote == remote && p.started.elapsed() < HANDSHAKE_ROUND)
                .map(|p| {
                    // 合并新学到的候选时也要守 v4 优先：IPv6 候选在放行前
                    // 只进 deferred，不能因为紧接着来了一个撮合应答就把它提前发出去
                    let mut send_now = Vec::new();
                    for addr in &order {
                        if p.endpoints.contains(addr) || p.deferred.contains(addr) {
                            continue;
                        }
                        if addr.is_ipv6() && !p.v6_active {
                            p.deferred.push(*addr);
                        } else {
                            p.endpoints.push(*addr);
                            send_now.push(*addr);
                        }
                    }
                    // 这一轮过滤出的冷却 v6 也并进已有 pending 的兜底列表，
                    // 不然合并握手时新学到的坏路径就丢了
                    for addr in last_resort.drain(..) {
                        if !p.endpoints.contains(&addr) && !p.last_resort.contains(&addr) {
                            p.last_resort.push(addr);
                        }
                    }
                    (p.pkt.clone(), send_now)
                })
        };
        if let Some((pkt, new)) = joined {
            if !new.is_empty() {
                self.send_probe(&pkt, &new).await;
            }
            return Ok(());
        }
        let local_index = self.table.lock().await.fresh_index();
        let psk = self.psk_for_remote(&remote);
        let mut hs = Handshake::initiator(&self.keys, &remote, &psk, &self.prologue)?;

        let mut noise = vec![0u8; super::MAX_PACKET];
        let n = hs.write_message(&[], &mut noise)?;

        debug_assert_eq!(n, INIT_NOISE);
        let mut pkt = seal_handshake(INIT_HEADER, &noise[..n]);
        header::put_type(&mut pkt, header::TYPE_INIT, self.mask);
        pkt[TYPE_LEN..TYPE_LEN + INDEX_LEN].copy_from_slice(&local_index.to_le_bytes());
        remac(&mut pkt, &remote);
        self.cloak.apply(&mut pkt);

        // 先只发 IPv4（有的话），IPv6 候选留到 V6_DEFER 后仍没应答再补发：
        // 跨运营商 v6 可能是单向黑洞，抢先生效会把 3 秒浪费在坏路径上
        let has_v4 = order.iter().any(SocketAddr::is_ipv4);
        let (first, deferred): (Vec<SocketAddr>, Vec<SocketAddr>) = if has_v4 {
            order.iter().copied().partition(SocketAddr::is_ipv4)
        } else {
            (order.clone(), Vec::new())
        };
        let v6_active = !has_v4;

        tracing::debug!(
            "[wire] 发起握手 remote={} pending={local_index:#x} 立刻={first:?} 延后={deferred:?}",
            hex::encode(&remote[..4]),
        );
        let replaced = self.pending.lock().await.insert(
            local_index,
            Pending {
                remote,
                handshake: hs,
                local_index,
                started: Instant::now(),
                pkt: pkt.clone(),
                endpoints: first.clone(),
                deferred: deferred.clone(),
                v6_active,
                last_resort,
            },
        );
        if replaced.is_none() {
            self.pending_len.fetch_add(1, Ordering::Relaxed);
        }
        self.send_junk(&first).await;
        self.send_probe(&pkt, &first).await;
        self.spawn_retransmit(local_index);
        Ok(())
    }

    /// 确保正在跟这个对端握手；已经在握（`gap` 内试过）或已有会话时什么都不做。
    ///
    /// 返回是否真的发起了新一轮。TUN 来包时每包都会调它，所以必须有这个节流：
    /// 没有的话一个握不上的对端会被每个包各触发一轮 96 字节的 init。
    pub async fn ensure_connected(
        &self,
        remote: [u8; 32],
        endpoints: &[SocketAddr],
        gap: Duration,
    ) -> Result<bool> {
        // 有会话还不够：过了宽限期的会话只能收、不能发（REKEY_GRACE）。
        // 只看「有没有会话」的话，一条持续有流量的会话活到 180 秒后就再也不会
        // 重握手——出方向静默停死，而且永远自愈不了（ping 能稳定复现）。
        match self.table.lock().await.usable(&remote) {
            Some(true) => return Ok(false),
            Some(false) => {
                tracing::debug!("[wire] 会话过了重协商宽限期，重新握手");
            }
            None => {}
        }
        {
            let pending = self.pending.lock().await;
            if pending
                .values()
                .any(|p| p.remote == remote && p.started.elapsed() < gap)
            {
                return Ok(false);
            }
        }
        if let Some(waker) = self.waker.get() {
            // 满了就丢：1 秒后下一个包会再叫一次
            let _ = waker.try_send(remote);
        }
        self.connect(remote, endpoints).await?;
        Ok(true)
    }

    /// 对端已经用建好的会话发来数据：我方这轮尚未完成的主动握手没有意义了，
    /// 立刻作废（顺带停掉重传与尚未放行的 IPv6 候选）。
    ///
    /// 只在「收到数据」时作废、不能在收到 init 时作废：同时握手时双方 init
    /// 都在路上，若收到对方 init 就把自己的 pending 丢掉，对方回过来的 resp
    /// 会被丢，两边各只剩一把应答会话、互相发对方没有的接收索引（回归测试
    /// `simultaneous_handshake_must_converge` 踩过）。
    /// 只作废比这条会话更早发起的握手：对端在新会话上说话了，那一轮就多余了。
    /// 旧会话上的数据不能取消正在进行的重协商，否则忙链路永远换不了密钥。
    async fn cancel_pending(&self, remote: &[u8; 32], established: Instant) {
        let mut pending = self.pending.lock().await;
        let before = pending.len();
        pending.retain(|_, p| &p.remote != remote || p.started > established);
        let removed = before - pending.len();
        if removed > 0 {
            self.pending_len.fetch_sub(removed, Ordering::Relaxed);
            tracing::debug!(
                "[wire] 收到对端握手/数据，作废我方未完成的握手 remote={}",
                hex::encode(&remote[..4])
            );
        }
    }

    /// 这把公钥是不是当前的网络成员。没装解析器（静态对端、测试）时不限制。
    fn is_member(&self, remote: &[u8; 32]) -> bool {
        self.ip_resolver.get().is_none_or(|f| f(*remote).is_some())
    }

    /// 对这个对端现在有没有还能发包的会话。
    pub async fn has_usable_session(&self, remote: &[u8; 32]) -> bool {
        self.table.lock().await.usable(remote) == Some(true)
    }

    /// 已有可用会话时只发一个保活包开孔，不新开握手（避免并发握手把会话槽挤乱）。
    pub async fn poke(&self, remote: &[u8; 32]) -> Result<()> {
        self.send_keepalive(remote).await
    }

    /// 发一个内层包。没有会话就返回 `false`。
    pub async fn send(&self, remote: &[u8; 32], payload: &[u8]) -> Result<bool> {
        let mut pkt = vec![0u8; DATA_HEADER_LEN + payload.len() + super::TAG_LEN];
        let (len, endpoint) = {
            let mut table = self.table.lock().await;
            let Some(session) = table.by_remote(remote) else {
                return Ok(false);
            };
            if session.expired_for_send() {
                return Ok(false);
            }
            DataHeader {
                receiver: session.remote_index,
                counter: session.next_counter(),
            }
            .write(&mut pkt, self.mask);
            let n = session.seal(payload, &mut pkt[DATA_HEADER_LEN..])?;
            (DATA_HEADER_LEN + n, session.endpoint)
        };
        self.cloak.apply(&mut pkt[..len]);
        self.send_to(&pkt[..len], endpoint).await?;
        Ok(true)
    }

    /// 发一个内层包；没有会话就先缓存下来，返回 `Ok(false)`。
    pub async fn send_or_hold(&self, remote: &[u8; 32], payload: &[u8]) -> Result<bool> {
        if self.send(remote, payload).await? {
            return Ok(true);
        }
        self.hold_packet(remote, payload).await;
        Ok(false)
    }

    async fn hold_packet(&self, remote: &[u8; 32], payload: &[u8]) {
        let mut hold = self.hold.lock().await;
        let slot = hold.entry(*remote).or_insert_with(|| Hold {
            started: Instant::now(),
            ..Hold::default()
        });
        while slot.packets.len() >= HOLD_PACKETS
            || (slot.bytes + payload.len() > HOLD_BYTES && !slot.packets.is_empty())
        {
            if let Some(old) = slot.packets.pop_front() {
                slot.bytes -= old.len();
            }
        }
        slot.bytes += payload.len();
        slot.packets.push_back(payload.to_vec());
    }

    /// 给某个会话发一个空包（只收到、自己没发时用）。
    ///
    /// 空内层包在收端会被识别成保活（长度 0），不会写进 TUN。
    async fn send_keepalive(&self, remote: &[u8; 32]) -> Result<()> {
        // 不定长的保活：首字节版本号为 0，接收端当空包处理
        let mut pad = [0u8; 64];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut pad);
        pad[0] = 0;
        let len = rand::Rng::gen_range(&mut rand::thread_rng(), 8..=64);
        self.send(remote, &pad[..len]).await?;
        Ok(())
    }

    /// 注入「公钥 → 虚拟地址」的解析器（启动时调用一次）。
    pub fn set_ip_resolver(&self, f: IpResolver) {
        let _ = self.ip_resolver.set(f);
    }

    /// 这个源 IP 现在允许处理一条 init 吗。
    async fn allow_init(&self, ip: IpAddr) -> bool {
        let mut buckets = self.init_buckets.lock().await;
        if buckets.len() >= 4096 && !buckets.contains_key(&ip) {
            return false;
        }
        let b = buckets.entry(ip).or_insert(Bucket {
            tokens: INIT_BURST,
            at: Instant::now(),
        });
        let now = Instant::now();
        let elapsed = now.duration_since(b.at).as_secs_f32();
        b.tokens = (b.tokens + elapsed * INIT_RATE).min(INIT_BURST);
        b.at = now;
        if b.tokens < 1.0 {
            return false;
        }
        b.tokens -= 1.0;
        true
    }

    /// 已经和这个对端（按 X25519 公钥认）有可用会话了吗。
    ///
    /// 只给会话循环选定时器节拍用：没有会话 = 有对端还没连上，转得快一点。
    pub async fn has_session(&self, remote: &[u8; 32]) -> bool {
        self.table.lock().await.contains_remote(remote)
    }

    /// 在自己的 socket 上向几台 STUN 服务器各问一次，返回
    /// `(服务器 IP, 观测到的公网映射)`，交给 [`crate::stun::classify`]。
    ///
    /// 只问一次、不等重传：启动时问一次够用，周期探测由上层按需再调。
    ///
    /// **调用前必须有别的任务在驱动 [`Self::recv`]**（pump 的收包任务就是）：
    /// 响应由收包循环按 txid 回填，没人收包的话这里只会超时返回空。
    /// 这也是「STUN 和隧道共用一个 socket」的代价——socket 只有一条读路径。
    /// 只能设一次；没有控制面（静态对端、测试）时不设。
    pub fn set_waker(&self, waker: tokio::sync::mpsc::Sender<[u8; 32]>) {
        let _ = self.waker.set(waker);
    }

    /// 配置里的 STUN 条目几乎都是 `host:port`（默认三个全是域名），
    /// 必须先解析成地址；解析失败/超时的那条直接跳过。
    async fn resolve_servers(servers: &[String]) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for raw in servers.iter().take(4) {
            if let Ok(addr) = raw.parse::<SocketAddr>() {
                out.push(addr);
                continue;
            }
            let Ok(Ok(addrs)) =
                tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host(raw)).await
            else {
                continue;
            };
            // 优先 IPv4：v4 单栈机器和启动阶段只用 v4 socket 的场景都靠它
            let mut v6 = None;
            let mut picked = None;
            for a in addrs {
                if a.is_ipv4() {
                    picked = Some(a);
                    break;
                }
                v6.get_or_insert(a);
            }
            if let Some(a) = picked.or(v6) {
                out.push(a);
            }
        }
        out
    }

    pub async fn stun_probe(
        &self,
        servers: &[String],
        timeout: Duration,
    ) -> Vec<(IpAddr, SocketAddr)> {
        use futures_util::stream::{FuturesUnordered, StreamExt};
        // 同时问所有服务器：一个不通的不该拖慢其它几个
        let mut waiting = FuturesUnordered::new();
        let mut sent = Vec::new();
        for server in Self::resolve_servers(servers).await {
            let txid: [u8; 12] = {
                use rand::RngCore;
                let mut t = [0u8; 12];
                rand::rngs::OsRng.fill_bytes(&mut t);
                t
            };
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.stun_waiters.lock().await.insert(txid, tx);
            let req = crate::stun::build_binding_request(txid);
            if self.send_to(&req, server).await.is_err() {
                self.stun_waiters.lock().await.remove(&txid);
                continue;
            }
            sent.push(txid);
            waiting.push(async move { rx.await.ok().map(|mapped| (server.ip(), mapped)) });
        }
        let mut out = Vec::new();
        let mut deadline = tokio::time::Instant::now() + timeout;
        while let Ok(Some(reply)) = tokio::time::timeout_at(deadline, waiting.next()).await {
            if let Some(reply) = reply {
                out.push(reply);
                // 有一个回应就够打洞用了；再多等一小会儿给 NAT 类型判断
                deadline = deadline.min(tokio::time::Instant::now() + Duration::from_millis(100));
            }
        }
        let mut waiters = self.stun_waiters.lock().await;
        for txid in sent {
            waiters.remove(&txid);
        }
        out
    }

    /// 启动阶段专用的 STUN：自己读 socket，不需要别人驱动 `recv`。
    ///
    /// 只允许在**没有收包循环时**调用（`qp2p up` 里就是「绑好 socket、还没起 pump」
    /// 那一段）。一旦 pump 起来，它们会抢同一个 socket 的读，必须改用 [`Self::stun_probe`]。
    pub async fn stun_probe_blocking(
        &self,
        servers: &[String],
        timeout: Duration,
    ) -> Vec<(IpAddr, SocketAddr)> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 1500];
        for server in Self::resolve_servers(servers).await {
            let txid: [u8; 12] = {
                use rand::RngCore;
                let mut t = [0u8; 12];
                rand::rngs::OsRng.fill_bytes(&mut t);
                t
            };
            if self
                .send_to(&crate::stun::build_binding_request(txid), server)
                .await
                .is_err()
            {
                continue;
            }
            let deadline = Instant::now() + timeout;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                let Ok(recv) = tokio::time::timeout(left, self.sock.recv_from(&mut buf)).await
                else {
                    break;
                };
                let Ok((n, from)) = recv else { break };
                if crate::stun::txid_of(&buf[..n]) == Some(txid) {
                    if let Ok(mapped) = crate::stun::parse_binding_response(&buf[..n]) {
                        out.push((from.ip(), mapped));
                    }
                    break;
                }
                // 不是这次要的包：丢掉继续等（启动阶段不该有别的流量）
            }
        }
        out
    }

    pub async fn recv(&self, pkt: &mut [u8], out: &mut [u8]) -> Result<Incoming> {
        let (n, src) = self.next_datagram(pkt).await?;
        if !crate::stun::is_stun(&pkt[..n]) {
            self.cloak.apply(&mut pkt[..n]);
        }
        let buf: &[u8] = &pkt[..n];
        // 从隧道里绕回来的包：接受它会把会话端点漂到虚拟地址上，形成黑洞
        if self.in_tunnel(&src) {
            return Ok(Incoming::Ignored("来源在虚拟网段"));
        }

        // STUN 响应先摘出来：它不在我们自己的帧格式里，掩码校验会直接判成噪声
        if crate::stun::is_stun(buf) {
            if let Some(txid) = crate::stun::txid_of(buf) {
                let waiter = self.stun_waiters.lock().await.remove(&txid);
                if let Some(tx) = waiter {
                    if let Ok(mapped) = crate::stun::parse_binding_response(buf) {
                        let _ = tx.send(mapped);
                    }
                }
            }
            return Ok(Incoming::Ignored("STUN 响应"));
        }

        let Some(kind) = header::get_type(buf, self.mask) else {
            return Ok(Incoming::Ignored("类型不对（不是本网络，或只是噪声）"));
        };
        match kind {
            header::TYPE_DATA => self.on_data(buf, src, out).await,
            header::TYPE_INIT => self.on_init(buf, src).await,
            header::TYPE_RESP => self.on_resp(buf, src).await,
            _ => Ok(Incoming::Ignored("未知类型")),
        }
    }

    #[cfg(not(target_os = "linux"))]
    async fn next_datagram(&self, pkt: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let from_v6 = match &self.sock6 {
            Some(s6) => tokio::select! {
                _ = self.sock.readable() => false,
                _ = s6.readable() => true,
            },
            None => false,
        };
        match (&self.sock6, from_v6) {
            (Some(s6), true) => s6.recv_from(pkt).await,
            _ => self.sock.recv_from(pkt).await,
        }
        .context("UDP 收包失败")
    }

    #[cfg(target_os = "linux")]
    async fn next_datagram(&self, pkt: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        while rx.off >= rx.len {
            let sock: &UdpSocket = match &self.sock6 {
                Some(s6) => tokio::select! {
                    r = self.sock.readable() => { r?; &self.sock }
                    r = s6.readable() => { r?; s6 }
                },
                None => {
                    self.sock.readable().await?;
                    &self.sock
                }
            };
            match super::udp::try_recv_gro(sock, &mut rx.buf) {
                Ok((len, seg, src)) => {
                    (rx.len, rx.off, rx.seg, rx.src) = (len, 0, seg, src);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e).context("UDP 收包失败"),
            }
        }
        let end = (rx.off + rx.seg).min(rx.len);
        let n = (end - rx.off).min(pkt.len());
        pkt[..n].copy_from_slice(&rx.buf[rx.off..rx.off + n]);
        rx.off = end;
        Ok((n, rx.src))
    }

    /// 一批内层包一次加密、一次 sendmsg。没有可用会话时返回 `false`（什么都没发）。
    pub async fn send_batch<P: AsRef<[u8]>>(
        &self,
        remote: &[u8; 32],
        payloads: &[P],
    ) -> Result<bool> {
        const OVERHEAD: usize = DATA_HEADER_LEN + super::TAG_LEN;
        let total: usize = payloads.iter().map(|p| p.as_ref().len() + OVERHEAD).sum();
        let mut wire = vec![0u8; total];
        // (起点, 终点, 段长)：GSO 要求同一批里等长，只有最后一个可以短
        let mut runs: Vec<(usize, usize, usize)> = Vec::new();
        let (endpoint, stale, keep) = {
            let mut table = self.table.lock().await;
            let Some(session) = table.by_remote(remote) else {
                return Ok(false);
            };
            if session.expired_for_send() {
                return Ok(false);
            }
            let (mut at, mut closed) = (0, true);
            for p in payloads {
                let len = p.as_ref().len() + OVERHEAD;
                DataHeader {
                    receiver: session.remote_index,
                    counter: session.next_counter(),
                }
                .write(&mut wire[at..], self.mask);
                session.seal(p.as_ref(), &mut wire[at + DATA_HEADER_LEN..at + len])?;
                self.cloak.apply(&mut wire[at..at + len]);
                match runs.last_mut() {
                    Some(r)
                        if !closed
                            && len <= r.2
                            && r.1 - r.0 + len <= 65_000
                            && (r.1 - r.0) / r.2 < 64 =>
                    {
                        r.1 += len;
                        closed = len < r.2;
                    }
                    _ => {
                        runs.push((at, at + len, len));
                        closed = false;
                    }
                }
                at += len;
            }
            let stale = session.take_stale();
            (session.endpoint, stale, stale || session.repunching())
        };
        if keep {
            // 旧映射可能已经死了：留一份，新会话建好后补发（重复包内层协议能容忍）
            for p in payloads {
                self.hold_packet(remote, p.as_ref()).await;
            }
        }
        if stale {
            self.repunch(*remote, endpoint).await;
        }
        for (start, end, seg) in runs {
            self.send_run(&wire[start..end], seg, endpoint).await?;
        }
        Ok(true)
    }

    /// 旧会话照常用，同时让控制面撮合、自己也发一个新 init。
    async fn repunch(&self, remote: [u8; 32], endpoint: SocketAddr) {
        if let Some(waker) = self.waker.get() {
            let _ = waker.try_send(remote);
        }
        if let Err(e) = self.connect(remote, &[endpoint]).await {
            tracing::debug!("[wire] 重新打洞失败：{e:#}");
        }
    }

    /// 换了网络，之前记下的坏路径作废。检测到切网就调，不等长连接连上
    /// （信令不通时也要放出来；连上后再清会抹掉新网络上刚记下的失败）。
    pub async fn forget_bad_paths(&self) {
        self.bad_paths.lock().await.clear();
    }

    /// 本机换了网络：让每个在用的对端从新地址重新打洞。
    pub async fn repunch_all(&self) {
        let live = self.table.lock().await.endpoints();
        for (remote, endpoint) in live {
            self.repunch(remote, endpoint).await;
        }
    }

    async fn send_run(&self, buf: &[u8], seg: usize, dst: SocketAddr) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let sock = match (&self.sock6, dst.is_ipv6()) {
                (Some(s6), true) => s6,
                _ => &self.sock,
            };
            if super::udp::send_gso(sock, buf, seg, dst).await.is_ok() {
                self.sent_packets
                    .fetch_add(buf.len().div_ceil(seg) as u64, Ordering::Relaxed);
                return Ok(());
            }
        }
        // 网卡或内核不支持 GSO：逐个发
        for chunk in buf.chunks(seg) {
            self.send_to(chunk, dst).await?;
        }
        Ok(())
    }

    async fn on_data(&self, buf: &[u8], src: SocketAddr, out: &mut [u8]) -> Result<Incoming> {
        let Some(h) = DataHeader::read(buf) else {
            return Ok(Incoming::Ignored("数据头太短"));
        };
        if buf.len() < DATA_HEADER_LEN + super::TAG_LEN {
            return Ok(Incoming::Ignored("数据包太短"));
        }
        let mut table = self.table.lock().await;
        let Some(session) = table.by_index(h.receiver) else {
            return Ok(Incoming::Ignored("没有对应会话（握手包可能丢了）"));
        };
        let len = match session.open(h.counter, &buf[DATA_HEADER_LEN..], out) {
            Ok(len) => len,
            Err(e) => {
                tracing::debug!("[wire] 解密失败：{e:#}");
                return Ok(Incoming::Ignored("解密失败"));
            }
        };
        let remote = session.remote_public;
        // 会话建立之后被移出网络的成员：丢包并拆掉会话
        if !self.is_member(&remote) {
            table.remove_remote(&remote);
            return Ok(Incoming::Ignored("对端已不是成员"));
        }
        // 保活包（首字节版本号 0 的随机填充）不是 IP 包：不能拉去解析内层源地址，
        // 也不能提前 return —— 否则它不会被记成「收到包」，单向流量的会话会被误判黑洞。
        let data = super::session::is_data(&out[..len]);
        if data {
            let expected = self.ip_resolver.get().and_then(|f| f(remote));
            // 内层源地址必须是这个对端的虚拟地址：同一个网络里谁都能构造内层包，
            // 不校验就等于允许成员之间互相冒用 IP
            if let Some(want) = expected {
                match crate::route::ip::parse(&out[..len]) {
                    Some(pkt) if pkt.src == want => {}
                    _ => {
                        tracing::debug!(
                            "[wire] 内层源地址与 {} 的虚拟地址 {want} 不符，丢弃",
                            hex::encode(&remote[..8])
                        );
                        return Ok(Incoming::Ignored("内层源地址不符"));
                    }
                }
            }
        }
        let index = h.receiver;
        let established = session.established_at();
        // 成功解密 = 身份已被 AEAD 确认，源地址变了就是漫游
        if session.roam_to(src) {
            tracing::info!("[wire] 对端漫游 → {src}");
        }
        tracing::debug!(
            "[wire] 收到数据：remote={} recv_idx={index:#x} counter={} data={data} src={src}",
            hex::encode(&remote[..4]),
            h.counter,
        );
        if self.pending_len.load(Ordering::Relaxed) > 0 {
            self.cancel_pending(&remote, established).await;
        }
        table.heard(&remote, index, data);
        let len = if data { len } else { 0 };
        Ok(Incoming::Data {
            remote,
            endpoint: src,
            len,
        })
    }

    async fn on_init(&self, buf: &[u8], src: SocketAddr) -> Result<Incoming> {
        let min = INIT_HEADER + INIT_NOISE + MAC1_LEN;
        if buf.len() < min {
            return Ok(Incoming::Ignored("init 太短"));
        }
        // mac1 用「我方公钥」派生：不知道我们公钥的人算不出来，于是这里就能丢掉。
        let mac1_at = buf.len() - MAC1_LEN;
        let key = handshake::mac1_key(self.keys.public());
        let expect = handshake::mac1_tag(&key, &buf[..mac1_at]);
        if !handshake::mac1_eq(&expect, &buf[mac1_at..]) {
            // 零回应：不回包，不给反射放大器任何机会
            return Ok(Incoming::Ignored("mac1 不合法"));
        }
        // mac1 通过才建限速桶：陌生人不能靠伪造源地址撑大这张表
        if !self.allow_init(src.ip()).await {
            return Ok(Incoming::Ignored("init 限速"));
        }

        let sender = u32::from_le_bytes(
            buf[TYPE_LEN..TYPE_LEN + INDEX_LEN]
                .try_into()
                .expect("长度已校验"),
        );
        let psk = self.psk_for_responder();
        let mut hs = Handshake::responder(&self.keys, &psk, &self.prologue)?;
        let mut payload = vec![0u8; buf.len()];
        if let Err(e) = hs.read_message(&buf[INIT_HEADER..INIT_HEADER + INIT_NOISE], &mut payload) {
            tracing::debug!("[wire] init 解密失败：{e:#}");
            return Ok(Incoming::Ignored("init 解密失败（口令不符？）"));
        }
        let Some(remote) = hs.remote_static() else {
            return Ok(Incoming::Ignored("init 没有带静态公钥"));
        };
        // 知道我方公钥不等于有权连进来（比如已被移出网络的成员）
        if !self.is_member(&remote) {
            tracing::debug!(
                "[wire] 拒绝非成员的 init remote={}",
                hex::encode(&remote[..4])
            );
            return Ok(Incoming::Ignored("init 来自非成员"));
        }

        if self
            .bad_paths
            .lock()
            .await
            .hold_off(remote, sender, src, Instant::now())
        {
            return Ok(Incoming::Ignored("init 来自冷却中的 v6 路径"));
        }
        // 重传的 init：把上次那条 resp 原样重发，而不是「有会话就装死」。
        //
        // 只按对端公钥一刀切会有两个后果：①resp 丢一次，对端重传的 init 全被吞，
        // 一次丢包 = 10 秒不可用；②对端掉了状态再发 init，我们静默不理，两边
        // 会话状态长期不对称。按 (对端, 它这次用的 sender_index) 认，才是重传。
        {
            let cached = self.resps.lock().await;
            if let Some(entry) = cached.get(&remote) {
                if entry.sender == sender && entry.at.elapsed() < DUPLICATE_INIT_WINDOW {
                    let pkt = entry.pkt.clone();
                    drop(cached);
                    if let Err(e) = self.send_to(&pkt, src).await {
                        tracing::debug!("[wire] 重发 resp 失败：{e:#}");
                    }
                    return Ok(Incoming::Ignored("重复 init（重发缓存的 resp）"));
                }
            }
        }

        // 用同一个 responder 状态写 resp（新建一个还没吃 init，写不出合法消息）
        let mut noise = vec![0u8; super::MAX_PACKET];
        let n = hs.write_message(&[], &mut noise)?;
        let transport = hs.into_transport()?;

        let local_index = self.table.lock().await.fresh_index();
        debug_assert_eq!(n, RESP_NOISE);
        let mut pkt = seal_handshake(RESP_HEADER, &noise[..n]);
        header::put_type(&mut pkt, header::TYPE_RESP, self.mask);
        pkt[TYPE_LEN..TYPE_LEN + INDEX_LEN].copy_from_slice(&local_index.to_le_bytes());
        pkt[TYPE_LEN + INDEX_LEN..RESP_HEADER].copy_from_slice(&sender.to_le_bytes());
        remac(&mut pkt, &remote);
        self.cloak.apply(&mut pkt);

        tracing::debug!(
            "[wire] 收到 init：remote={} local_idx={local_index:#x} remote_idx={sender:#x} src={src}",
            hex::encode(&remote[..4]),
        );
        let first = {
            let mut table = self.table.lock().await;
            let first = table.usable(&remote) != Some(true);
            table.insert_responder(Session::new(local_index, sender, remote, src, transport));
            first
        };
        self.resps.lock().await.insert(
            remote,
            RecentResp {
                sender,
                pkt: pkt.clone(),
                at: Instant::now(),
            },
        );
        self.reply_and_flush(Some((&pkt, src)), &remote).await;

        Ok(Incoming::Handshake {
            remote,
            endpoint: src,
            first,
        })
    }

    async fn on_resp(&self, buf: &[u8], src: SocketAddr) -> Result<Incoming> {
        let min = RESP_HEADER + RESP_NOISE + MAC1_LEN;
        if buf.len() < min {
            return Ok(Incoming::Ignored("resp 太短"));
        }
        let sender = u32::from_le_bytes(
            buf[TYPE_LEN..TYPE_LEN + INDEX_LEN]
                .try_into()
                .expect("长度已校验"),
        );
        let receiver = u32::from_le_bytes(
            buf[TYPE_LEN + INDEX_LEN..RESP_HEADER]
                .try_into()
                .expect("长度已校验"),
        );

        let mac1_at = buf.len() - MAC1_LEN;
        // 顺序很重要：先查 pending 存在且没超时，再验 mac1（mac1 永远按
        // 「这条消息的接收方」公钥派生，resp 的接收方是本机），最后才摘表。
        // 先摘再验的话，一个伪造的坏 resp 就能把正在进行的握手打断。
        {
            let pending = self.pending.lock().await;
            let Some(entry) = pending.get(&receiver) else {
                return Ok(Incoming::Ignored("没有对应的 pending 握手"));
            };
            if entry.started.elapsed() > HANDSHAKE_TIMEOUT {
                return Ok(Incoming::Ignored("握手已超时"));
            }
        }
        if !handshake::mac1_eq(
            &handshake::mac1_tag(&handshake::mac1_key(self.keys.public()), &buf[..mac1_at]),
            &buf[mac1_at..],
        ) {
            return Ok(Incoming::Ignored("resp 的 mac1 不合法"));
        }

        let Some(entry) = self.pending.lock().await.remove(&receiver) else {
            return Ok(Incoming::Ignored("没有对应的 pending 握手"));
        };
        self.pending_len.fetch_sub(1, Ordering::Relaxed);
        let mut hs = entry.handshake;
        let mut payload = vec![0u8; buf.len()];
        if let Err(e) = hs.read_message(&buf[RESP_HEADER..RESP_HEADER + RESP_NOISE], &mut payload) {
            tracing::debug!("[wire] resp 解密失败：{e:#}");
            return Ok(Incoming::Ignored("resp 解密失败"));
        }
        let transport = hs.into_transport()?;
        let remote = entry.remote;
        let local_index = entry.local_index;

        tracing::debug!(
            "[wire] 收到 resp：remote={} local_idx={local_index:#x} remote_idx={sender:#x} src={src}",
            hex::encode(&remote[..4]),
        );
        let first = {
            let mut table = self.table.lock().await;
            let first = table.usable(&remote) != Some(true);
            table.insert(Session::new(local_index, sender, remote, src, transport));
            first
        };
        // 手上没有待发数据也要发一个空包：responder 靠它确认这把新会话
        if !self.hold.lock().await.contains_key(&remote) {
            if let Err(e) = self.send_keepalive(&remote).await {
                tracing::debug!("[wire] 确认包发送失败：{e:#}");
            }
        }
        self.reply_and_flush(None, &remote).await;

        Ok(Incoming::Handshake {
            remote,
            endpoint: src,
            first,
        })
    }

    /// 把某个对端缓存的内层包按序发出去。
    /// 发送失败只记日志：从 recv() 抛出去会让收包任务退出。
    async fn reply_and_flush(&self, resp: Option<(&[u8], SocketAddr)>, remote: &[u8; 32]) {
        if let Some((pkt, dst)) = resp {
            if let Err(e) = self.send_to(pkt, dst).await {
                tracing::debug!("[wire] 回 resp 失败：{e:#}");
            }
        }
        if let Err(e) = self.flush_hold(remote).await {
            tracing::debug!("[wire] 冲刷持有队列失败：{e:#}");
        }
    }

    async fn flush_hold(&self, remote: &[u8; 32]) -> Result<()> {
        let packets = {
            let mut hold = self.hold.lock().await;
            hold.remove(remote).map(|h| h.packets)
        };
        if let Some(packets) = packets {
            for p in packets {
                if !self.send(remote, &p).await? {
                    break;
                }
            }
        }
        Ok(())
    }

    /// 清掉超时的握手与空闲会话。调用方按需调用。
    pub async fn tick(&self, idle: Duration) -> Result<()> {
        let has_psk = self.user_psk.is_some();
        {
            let mut pending = self.pending.lock().await;
            let before = pending.len();
            pending.retain(|_, p| {
                let live = p.started.elapsed() <= HANDSHAKE_TIMEOUT;
                if !live && has_psk {
                    tracing::warn!("[wire] 握手超时无应答；对端若在线，请检查两端口令是否一致");
                }
                live
            });
            let removed = before - pending.len();
            if removed > 0 {
                self.pending_len.fetch_sub(removed, Ordering::Relaxed);
            }
        }
        // 2 秒没动静的桶已经回满，删掉等价
        self.init_buckets
            .lock()
            .await
            .retain(|_, b| b.at.elapsed() < Duration::from_secs(2));
        let due = self.table.lock().await.due_rekey();
        for (remote, endpoint) in due {
            let busy = self
                .pending
                .lock()
                .await
                .values()
                .any(|p| p.remote == remote);
            if !busy {
                if let Err(e) = self.connect(remote, &[endpoint]).await {
                    tracing::debug!("[wire] 提前重协商失败：{e:#}");
                }
            }
        }

        // 单向流量补空包 / 黑洞会话摘除。两条都靠「会话自己的收发时间」判断，
        // 不需要 QUIC 那种连接级 ack。
        let (keepalives, suspect) = self.table.lock().await.maintain(Instant::now());
        for (_endpoint, remote) in keepalives {
            if let Err(e) = self.send_keepalive(&remote).await {
                tracing::debug!("[wire] 保活发送失败：{e:#}");
            }
        }
        if !suspect.is_empty() {
            tracing::info!("[wire] {} 条会话发了没回应，摘掉等重新握手", suspect.len());
            let mut bad = self.bad_paths.lock().await;
            for (remote, endpoint) in &suspect {
                bad.fail(*remote, *endpoint, Instant::now());
            }
        }

        let dropped = self.table.lock().await.drop_idle(idle);
        self.resps
            .lock()
            .await
            .retain(|_, r| r.at.elapsed() < DUPLICATE_INIT_WINDOW * 6);
        // 持有队列也要有过期：握不上手的对端会一直占着最多 64KB，
        // 而且握手几分钟后才成功时，会把早已过期的 TCP 包按序灌出去
        self.hold.lock().await.retain(|_, h| {
            if h.packets.is_empty() {
                return false;
            }
            h.started.elapsed() < HOLD_TTL
        });

        if dropped > 0 {
            tracing::debug!("[wire] 丢弃 {dropped} 条空闲会话");
        }
        Ok(())
    }

    pub async fn session_count(&self) -> usize {
        self.table.lock().await.len()
    }

    pub fn packets_sent(&self) -> u64 {
        self.sent_packets.load(Ordering::Relaxed)
    }

    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<()> {
        let sock = if dst.is_ipv6() {
            match &self.sock6 {
                Some(s) => s,
                None => anyhow::bail!("没有 IPv6 socket，发不到 {dst}"),
            }
        } else {
            &self.sock
        };
        sock.send_to(buf, dst)
            .await
            .with_context(|| format!("UDP 发送到 {dst} 失败"))?;
        self.sent_packets.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}
#[cfg(test)]
mod bucket_tests {
    use super::*;
    #[tokio::test]
    async fn init_buckets_must_be_reclaimed() {
        let cfg = WireConfig {
            keys: StaticKeys::generate(),
            network_id: "home".into(),
            psk: None,
            ipv6: false,
        };
        let p = WirePeer::bind(cfg, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        for i in 0..5000u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            p.allow_init(ip).await;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        p.tick(Duration::from_secs(1)).await.unwrap();
        assert_eq!(p.init_buckets.lock().await.len(), 0, "桶从不回收");
    }
}
