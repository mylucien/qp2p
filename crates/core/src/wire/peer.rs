//! M1 的端点：一个 UDP socket + 会话表 + 握手状态机。
//!
//! 这个模块只负责「把内层包加密发出去 / 收回来解密」，不关心信令、不关心 TUN。
//! 调用方自己驱动收包循环，把解密后的包写进 TUN（或反过来）。
//!
//! M1 用 `tokio::net::UdpSocket`；M1.5 换成 `quinn-udp` 的批量收发（GSO/GRO/`recvmmsg`）
//! 时只改 [`WirePeer::recv`] / [`WirePeer::send_to`] 两处，会话与握手逻辑不动。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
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
fn bind_pair(bind: SocketAddr) -> Result<(UdpSocket, Option<UdpSocket>)> {
    let sock = std::net::UdpSocket::bind(bind).with_context(|| format!("绑定 UDP {bind} 失败"))?;
    sock.set_nonblocking(true).context("设置非阻塞失败")?;
    let local = sock.local_addr().context("读取本地 UDP 地址失败")?;
    let sock = UdpSocket::from_std(sock).context("注册到 tokio 失败")?;

    if !(bind.ip().is_unspecified() && bind.is_ipv4()) {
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

pub struct WireConfig {
    pub keys: StaticKeys,
    pub network_id: String,
    /// 用户口令派生出的 psk。`None` 时按对端公钥派生一个公开 psk（见 `default_psk`）。
    pub psk: Option<[u8; 32]>,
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

struct Pending {
    remote: [u8; 32],
    handshake: Handshake,
    local_index: u32,
    started: Instant,
}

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
    hold: Mutex<HashMap<[u8; 32], Hold>>,
    /// 最近一次握手回出去的 resp，按对端公钥缓存。
    ///
    /// 对端重传 init 时原样重发这一条——resp 丢一次不该让握手卡 10 秒。
    /// 只在 (对端, sender_index) 都相同、且还在窗口内时才当重传。
    resps: Mutex<HashMap<[u8; 32], RecentResp>>,
    /// 公钥 → 虚拟地址的解析器（由外壳注入，指向对端目录）。
    ///
    /// 用它而不是让会话表存一份：目录会随信令变，两边存两份迟早不一致。
    ip_resolver:
        std::sync::OnceLock<Arc<dyn Fn([u8; 32]) -> Option<std::net::Ipv4Addr> + Send + Sync>>,
    /// 每个源 IP 的 init 令牌桶：mac1 的密钥由公开的接收方公钥派生，
    /// 网络里任何成员都能灌 init 烧 responder 的两次 X25519。
    init_buckets: Mutex<HashMap<IpAddr, Bucket>>,
    /// 等 STUN 响应的槽位，按 txid 索引。
    ///
    /// STUN 必须在**隧道这个 socket** 上做：另起一个端口学到的映射属于那个端口，
    /// 拿去注册等于报错候选。所以收包循环要认出 STUN 响应并回填到这里。
    stun_waiters: Mutex<HashMap<[u8; 12], tokio::sync::oneshot::Sender<SocketAddr>>>,
    sent_packets: AtomicU64,
    pub local_addr: SocketAddr,
    /// v6 socket 的本地地址（有双栈时）。
    pub local_addr6: Option<SocketAddr>,
}

impl WirePeer {
    pub async fn bind(cfg: WireConfig, bind: SocketAddr) -> Result<Arc<Self>> {
        let (sock, sock6) = bind_pair(bind)?;
        let local_addr = sock.local_addr().context("读取本地 UDP 地址失败")?;
        let local_addr6 = match &sock6 {
            Some(s) => Some(s.local_addr().context("读取本地 IPv6 地址失败")?),
            None => None,
        };
        Ok(Arc::new(Self {
            sock: Arc::new(sock),
            sock6: sock6.map(Arc::new),
            mask: header::type_mask(&cfg.network_id),
            prologue: handshake::prologue(&cfg.network_id),
            network_id: cfg.network_id,
            keys: cfg.keys,
            user_psk: cfg.psk,
            table: Mutex::new(SessionTable::default()),
            pending: Mutex::new(HashMap::new()),
            hold: Mutex::new(HashMap::new()),
            resps: Mutex::new(HashMap::new()),
            ip_resolver: std::sync::OnceLock::new(),
            init_buckets: Mutex::new(HashMap::new()),
            stun_waiters: Mutex::new(HashMap::new()),
            sent_packets: AtomicU64::new(0),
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
    pub async fn connect(&self, remote: [u8; 32], endpoints: &[SocketAddr]) -> Result<()> {
        if endpoints.is_empty() {
            anyhow::bail!("没有候选地址");
        }
        let local_index = self.table.lock().await.fresh_index();
        let psk = self.psk_for_remote(&remote);
        let mut hs = Handshake::initiator(&self.keys, &remote, &psk, &self.prologue)?;

        let mut noise = vec![0u8; super::MAX_PACKET];
        let n = hs.write_message(&[], &mut noise)?;

        let mut pkt = vec![0u8; INIT_HEADER + n + MAC1_LEN];
        header::put_type(&mut pkt, header::TYPE_INIT, self.mask);
        pkt[TYPE_LEN..TYPE_LEN + INDEX_LEN].copy_from_slice(&local_index.to_le_bytes());
        pkt[INIT_HEADER..INIT_HEADER + n].copy_from_slice(&noise[..n]);
        let tag = handshake::mac1_tag(&handshake::mac1_key(&remote), &pkt[..INIT_HEADER + n]);
        pkt[INIT_HEADER + n..].copy_from_slice(&tag);

        self.pending.lock().await.insert(
            local_index,
            Pending {
                remote,
                handshake: hs,
                local_index,
                started: Instant::now(),
            },
        );
        // v6 先发：同一运营商 v6 网络里的两个节点能完全绕开 NAT，
        // 探针先后只差几十毫秒，但先到的那条决定最终建成哪条路径。
        let mut order: Vec<SocketAddr> = endpoints.to_vec();
        super::pump::PumpRoutes::prefer_v6(&mut order);
        for ep in order {
            // 单个候选发失败不该中止整轮（比如本机没有 v6 时会 ENETUNREACH），
            // 否则剩下能用的 v4 候选一个都发不出去
            if let Err(e) = self.send_to(&pkt, ep).await {
                tracing::debug!("[wire] 探针发不到 {ep}：{e:#}");
            }
        }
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
        self.connect(remote, endpoints).await?;
        Ok(true)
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
        self.send_to(&pkt[..len], endpoint).await?;
        Ok(true)
    }

    /// 发一个内层包；没有会话就先缓存下来，返回 `Ok(false)`。
    pub async fn send_or_hold(&self, remote: &[u8; 32], payload: &[u8]) -> Result<bool> {
        if self.send(remote, payload).await? {
            return Ok(true);
        }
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
        Ok(false)
    }

    /// 给某个会话发一个空包（只收到、自己没发时用）。
    ///
    /// 空内层包在收端会被识别成保活（长度 0），不会写进 TUN。
    async fn send_keepalive(&self, remote: &[u8; 32]) -> Result<()> {
        self.send(remote, &[]).await?;
        Ok(())
    }

    /// 注入「公钥 → 虚拟地址」的解析器（启动时调用一次）。
    pub fn set_ip_resolver(&self, f: IpResolver) {
        let _ = self.ip_resolver.set(f);
    }

    /// 这个源 IP 现在允许处理一条 init 吗。
    async fn allow_init(&self, ip: IpAddr) -> bool {
        let mut buckets = self.init_buckets.lock().await;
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
    pub async fn stun_probe(
        &self,
        servers: &[String],
        timeout: Duration,
    ) -> Vec<(IpAddr, SocketAddr)> {
        let mut out = Vec::new();
        for raw in servers.iter().take(4) {
            let Ok(server) = raw.parse::<SocketAddr>() else {
                continue;
            };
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
            match tokio::time::timeout(timeout, rx).await {
                Ok(Ok(mapped)) => out.push((server.ip(), mapped)),
                _ => {
                    self.stun_waiters.lock().await.remove(&txid);
                }
            }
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
        for raw in servers.iter().take(4) {
            let Ok(server) = raw.parse::<SocketAddr>() else {
                continue;
            };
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
        // 两个 socket 共用一条读路径：先用 readable() 判断哪个有包，再去读。
        // 不能直接 select!(recv_from(pkt), s6.recv_from(pkt))——那是两份 &mut pkt。
        let from_v6 = match &self.sock6 {
            Some(s6) => tokio::select! {
                _ = self.sock.readable() => false,
                _ = s6.readable() => true,
            },
            None => false,
        };
        let (n, src) = match (&self.sock6, from_v6) {
            (Some(s6), true) => s6.recv_from(pkt).await,
            _ => self.sock.recv_from(pkt).await,
        }
        .context("UDP 收包失败")?;
        let buf = pkt[..n].to_vec();

        // STUN 响应先摘出来：它不在我们自己的帧格式里，掩码校验会直接判成噪声
        if crate::stun::is_stun(&buf) {
            if let Some(txid) = crate::stun::txid_of(&buf) {
                let waiter = self.stun_waiters.lock().await.remove(&txid);
                if let Some(tx) = waiter {
                    if let Ok(mapped) = crate::stun::parse_binding_response(&buf) {
                        let _ = tx.send(mapped);
                    }
                }
            }
            return Ok(Incoming::Ignored("STUN 响应"));
        }

        let Some(kind) = header::get_type(&buf, self.mask) else {
            return Ok(Incoming::Ignored("类型不对（不是本网络，或只是噪声）"));
        };
        match kind {
            header::TYPE_DATA => self.on_data(&buf, src, out).await,
            header::TYPE_INIT => self.on_init(&buf, src).await,
            header::TYPE_RESP => self.on_resp(&buf, src).await,
            _ => Ok(Incoming::Ignored("未知类型")),
        }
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
        // 成功解密 = 身份已被 AEAD 确认，源地址变了就是漫游
        if session.roam_to(src) {
            tracing::info!("[wire] 对端漫游 → {src}");
        }
        Ok(Incoming::Data {
            remote,
            endpoint: src,
            len,
        })
    }

    async fn on_init(&self, buf: &[u8], src: SocketAddr) -> Result<Incoming> {
        // 最便宜的检查放最前面：限速不通过连 mac1 都不算
        if !self.allow_init(src.ip()).await {
            return Ok(Incoming::Ignored("init 限速"));
        }
        let min = INIT_HEADER + MAC1_LEN + 32;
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

        let sender = u32::from_le_bytes(
            buf[TYPE_LEN..TYPE_LEN + INDEX_LEN]
                .try_into()
                .expect("长度已校验"),
        );
        let psk = self.psk_for_responder();
        let mut hs = Handshake::responder(&self.keys, &psk, &self.prologue)?;
        let mut payload = vec![0u8; buf.len()];
        if let Err(e) = hs.read_message(&buf[INIT_HEADER..mac1_at], &mut payload) {
            tracing::debug!("[wire] init 解密失败：{e:#}");
            return Ok(Incoming::Ignored("init 解密失败（口令不符？）"));
        }
        let Some(remote) = hs.remote_static() else {
            return Ok(Incoming::Ignored("init 没有带静态公钥"));
        };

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
                    self.send_to(&pkt, src).await?;
                    return Ok(Incoming::Ignored("重复 init（重发缓存的 resp）"));
                }
            }
        }

        // 用同一个 responder 状态写 resp（新建一个还没吃 init，写不出合法消息）
        let mut noise = vec![0u8; super::MAX_PACKET];
        let n = hs.write_message(&[], &mut noise)?;
        let transport = hs.into_transport()?;

        let local_index = self.table.lock().await.fresh_index();
        let mut pkt = vec![0u8; RESP_HEADER + n + MAC1_LEN];
        header::put_type(&mut pkt, header::TYPE_RESP, self.mask);
        pkt[TYPE_LEN..TYPE_LEN + INDEX_LEN].copy_from_slice(&local_index.to_le_bytes());
        pkt[TYPE_LEN + INDEX_LEN..RESP_HEADER].copy_from_slice(&sender.to_le_bytes());
        pkt[RESP_HEADER..RESP_HEADER + n].copy_from_slice(&noise[..n]);
        let tag = handshake::mac1_tag(&handshake::mac1_key(&remote), &pkt[..RESP_HEADER + n]);
        pkt[RESP_HEADER + n..].copy_from_slice(&tag);

        self.table
            .lock()
            .await
            .insert(Session::new(local_index, sender, remote, src, transport));
        self.resps.lock().await.insert(
            remote,
            RecentResp {
                sender,
                pkt: pkt.clone(),
                at: Instant::now(),
            },
        );
        self.send_to(&pkt, src).await?;
        self.flush_hold(&remote).await?;

        Ok(Incoming::Handshake {
            remote,
            endpoint: src,
        })
    }

    async fn on_resp(&self, buf: &[u8], src: SocketAddr) -> Result<Incoming> {
        let min = RESP_HEADER + MAC1_LEN + 16;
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
        let mut hs = entry.handshake;
        let mut payload = vec![0u8; buf.len()];
        if let Err(e) = hs.read_message(&buf[RESP_HEADER..mac1_at], &mut payload) {
            tracing::debug!("[wire] resp 解密失败：{e:#}");
            return Ok(Incoming::Ignored("resp 解密失败"));
        }
        let transport = hs.into_transport()?;
        let remote = entry.remote;
        let local_index = entry.local_index;

        self.table
            .lock()
            .await
            .insert(Session::new(local_index, sender, remote, src, transport));
        self.flush_hold(&remote).await?;

        Ok(Incoming::Handshake {
            remote,
            endpoint: src,
        })
    }

    /// 把某个对端缓存的内层包按序发出去。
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
        self.pending
            .lock()
            .await
            .retain(|_, p| p.started.elapsed() <= HANDSHAKE_TIMEOUT);

        // 单向流量补空包 / 黑洞会话摘除。两条都靠「会话自己的收发时间」判断，
        // 不需要 QUIC 那种连接级 ack。
        let (keepalives, suspect) = self.table.lock().await.maintain(Instant::now());
        for (_endpoint, remote) in keepalives {
            if let Err(e) = self.send_keepalive(&remote).await {
                tracing::debug!("[wire] 保活发送失败：{e:#}");
            }
        }
        if suspect > 0 {
            tracing::info!("[wire] {suspect} 条会话发了没回应，摘掉等重新握手");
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
