//! 绑定 UDP socket、STUN 探测、UPnP 预映射，然后把同一个 socket 交给 quinn。
//!
//! 顺序不能变：先绑 → 在**这个** socket 上 STUN → 再创建端点。
//! 旧版用另一个随机端口的 socket 探测再替换端口，NAT 映射按五元组算，
//! 两者毫无关系。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rand::RngCore;
use tokio::sync::mpsc;

use crate::candidate::{normalize, Candidate, CandidateKind};
use crate::stun;
use crate::upnp;

/// 一次绑定得到的全部结果。
pub struct Bound {
    pub endpoint: quinn::Endpoint,
    /// 实际绑定的地址，`renew` 用它重绑同一个端口
    pub bind_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub srflx: Option<SocketAddr>,
    pub upnp: Option<SocketAddr>,
    /// UPnP 映射句柄：Engine 负责续租，退出时删除
    pub mapping: Option<upnp::Mapping>,
    pub candidates: Vec<Candidate>,
    /// 与 quinn 共享同一个 UDP socket 的额外句柄，只用于发保活包
    pub keepalive: Arc<std::net::UdpSocket>,
    /// 启动时的 NAT 映射行为判定
    pub nat: stun::NatKind,
    /// 周期性 STUN 保活的目标：优先用启动时有回应的，全都没回应就用解析到的全部
    pub stun_targets: Vec<SocketAddr>,
    /// quinn 接管 socket 后，旁路收到的 STUN 响应从这里出来（只能被取走一次）
    pub stun_rx: Option<mpsc::UnboundedReceiver<StunReply>>,
}

/// 旁路观察到的一条 STUN 响应。
#[derive(Debug, Clone, Copy)]
pub struct StunReply {
    pub from: SocketAddr,
    pub txid: [u8; 12],
    pub mapped: SocketAddr,
}

/// 启动探测时某台服务器给出的观测。
#[derive(Debug, Clone, Copy)]
pub struct StunObservation {
    pub server: SocketAddr,
    pub mapped: SocketAddr,
}

/// 绑定并初始化端点。
///
/// `tls` 决定服务端出示哪张证书：同一份 `TlsIdentity` 重启后指纹不变，
/// 对端才能钉扎。
///
/// `host_ips` 是外壳预先枚举好的本机地址（Android 走这条路，见下）。
pub async fn bind(
    bind_addr: SocketAddr,
    stun_servers: &[String],
    tls: &crate::tls::TlsIdentity,
    host_ips: &[Ipv4Addr],
    enable_upnp: bool,
) -> Result<Bound> {
    let socket = bind_socket(bind_addr)?;
    socket
        .set_nonblocking(false)
        .context("切换 socket 为阻塞模式失败")?;

    let local_addr = socket.local_addr().context("读取本地地址失败")?;
    let keepalive = Arc::new(socket.try_clone().context("复制 socket 句柄失败")?);

    // 1) STUN：必须在交给 quinn 之前，且用同一个 socket
    let probe = probe_stun(&socket, stun_servers, Duration::from_secs(3)).await;
    let srflx = probe.observations.first().map(|o| o.mapped);
    let pairs: Vec<(IpAddr, SocketAddr)> = probe
        .observations
        .iter()
        .map(|o| (o.server.ip(), o.mapped))
        .collect();
    let nat = stun::classify(&pairs);
    let stun_targets: Vec<SocketAddr> = if probe.observations.is_empty() {
        probe.resolved.iter().copied().take(4).collect()
    } else {
        probe
            .observations
            .iter()
            .map(|o| o.server)
            .take(2)
            .collect()
    };
    tracing::info!(
        "[socket] NAT 映射判定: {}（{} 台服务器有回应）",
        nat.as_str(),
        probe.observations.len()
    );

    // 2) UPnP：失败只是少一个候选；回环地址上没有路由器可问，直接跳过
    let mapping = if !enable_upnp || local_addr.ip().is_loopback() {
        None
    } else {
        try_upnp(local_addr, Duration::from_secs(2)).await
    };
    let upnp_mapping = mapping.as_ref().map(upnp::Mapping::external);

    socket
        .set_nonblocking(true)
        .context("切换 socket 为非阻塞模式失败")?;

    let mut candidates = host_candidates(local_addr, bind_addr, host_ips);
    if let Some(addr) = srflx {
        candidates.push(Candidate::new(CandidateKind::Srflx, addr));
    }
    if let Some(addr) = upnp_mapping {
        candidates.push(Candidate::new(CandidateKind::Upnp, addr));
    }
    let candidates = normalize(candidates);

    let server_config = tls.server_config()?;
    let client_config = crate::tls::client_config(None)?;

    // 用旁观 socket 包一层：quinn 照常收发，STUN 响应顺手抄一份出来
    let (stun_tx, stun_rx) = mpsc::unbounded_channel();
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let inner = runtime
        .wrap_udp_socket(socket)
        .context("包装 UDP socket 失败")?;
    let observing: Arc<dyn quinn::AsyncUdpSocket> =
        Arc::new(ObservingSocket { inner, tx: stun_tx });
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_config),
        observing,
        runtime,
    )
    .context("创建 QUIC 端点失败")?;
    endpoint.set_default_client_config(client_config);

    Ok(Bound {
        endpoint,
        bind_addr: local_addr,
        local_addr,
        srflx,
        upnp: upnp_mapping,
        mapping,
        candidates,
        keepalive,
        nat,
        stun_targets,
        stun_rx: Some(stun_rx),
    })
}

/// 包着 quinn 自带 socket 的旁观者：行为完全委托，只额外检查收到的包是不是 STUN 响应。
///
/// 只"看"不"拿"：STUN 包原样留在批次里，quinn 会把它当作无效 QUIC 包丢掉——
/// 和现有保活探针的处理方式一致，不改变任何收包语义。
#[derive(Debug)]
struct ObservingSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    tx: mpsc::UnboundedSender<StunReply>,
}

impl quinn::AsyncUdpSocket for ObservingSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let polled = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(n)) = &polled {
            for i in 0..*n {
                let len = meta[i].len.min(bufs[i].len());
                let data = &bufs[i][..len];
                if !stun::is_stun(data) {
                    continue;
                }
                if let (Some(txid), Ok(mapped)) =
                    (stun::txid_of(data), stun::parse_binding_response(data))
                {
                    // 接收端没了（Engine 已销毁）时发送失败，忽略即可
                    let _ = self.tx.send(StunReply {
                        from: meta[i].addr,
                        txid,
                        mapped,
                    });
                }
            }
        }
        polled
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// 期望的 UDP 缓冲。默认 208 KB 在 20 Mbps 下只够缓冲 83 ms，
/// CPU 稍有抖动内核就静默丢包，QUIC 只能靠重传补救。
const WANT_BUFFER: usize = 2 * 1024 * 1024;

fn bind_socket(addr: SocketAddr) -> Result<std::net::UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .context("创建 UDP socket 失败")?;
    socket
        .bind(&addr.into())
        .with_context(|| format!("绑定 {addr} 失败"))?;
    tune_buffers(&socket);
    tune_busy_poll(&socket);
    Ok(socket.into())
}

/// 按配置打开 `SO_BUSY_POLL`。
///
/// 只对 Linux 有意义，且需要进程有 `CAP_NET_ADMIN`（root 或带该 capability）；
/// 内核还要编进 `CONFIG_NET_RX_BUSY_POLL`。任何一步不满足就安静跳过——
/// 这是个低延迟优化，不是功能依赖。
#[cfg(target_os = "linux")]
fn tune_busy_poll(socket: &socket2::Socket) {
    use std::os::fd::AsRawFd;

    let micros = crate::tls::current_tuning().busy_poll_us;
    if micros == 0 {
        return;
    }
    let value = micros as libc::c_int;
    // SAFETY: fd 有效；value 是栈上的 c_int，长度与内核期望的类型一致
    let ok = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BUSY_POLL,
            &value as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    };
    if ok {
        tracing::info!("[socket] SO_BUSY_POLL = {micros} us（忙轮询会增加 CPU 占用）");
    } else {
        tracing::info!("[socket] SO_BUSY_POLL 设置失败（需要 CAP_NET_ADMIN 与内核支持），已忽略");
    }
}

#[cfg(not(target_os = "linux"))]
fn tune_busy_poll(_socket: &socket2::Socket) {}

/// 把收发缓冲放大到 [`WANT_BUFFER`]。
///
/// Linux 上优先用 `SO_*BUFFORCE`：它能越过 `net.core.rmem_max`，但要求
/// `CAP_NET_ADMIN`（root 或带该 capability 的进程）。设不上就退回普通
/// `SO_*BUF`，内核会按 `rmem_max` 截断——有总比 208 KB 强。
///
/// 注意 Linux 的 `SO_RCVBUF` 语义：内核返回的实际值约是设置值的两倍，
/// 所以日志里看到 4 MB 是正常的。
fn tune_buffers(socket: &socket2::Socket) {
    #[cfg(target_os = "linux")]
    {
        if force_buffer(socket, libc::SO_RCVBUFFORCE) && force_buffer(socket, libc::SO_SNDBUFFORCE)
        {
            log_buffers(socket, "force");
            return;
        }
    }

    let _ = socket.set_recv_buffer_size(WANT_BUFFER);
    let _ = socket.set_send_buffer_size(WANT_BUFFER);
    log_buffers(socket, "normal");
}

#[cfg(target_os = "linux")]
fn force_buffer(socket: &socket2::Socket, opt: libc::c_int) -> bool {
    use std::os::fd::AsRawFd;
    let value = WANT_BUFFER as libc::c_int;
    // SAFETY: fd 有效；value 是栈上的 c_int，长度与内核期望的类型一致
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            opt,
            &value as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    }
}

fn log_buffers(socket: &socket2::Socket, mode: &str) {
    let recv = socket.recv_buffer_size().unwrap_or(0);
    let send = socket.send_buffer_size().unwrap_or(0);
    tracing::info!(
        "[socket] UDP 缓冲（{mode}）：收 {} KB / 发 {} KB",
        recv / 1024,
        send / 1024
    );
}

/// 启动探测的结果。
pub struct StunProbe {
    /// 按到达顺序排列；第一条用作 srflx
    pub observations: Vec<StunObservation>,
    /// 解析到的全部服务器地址（IPv4），探测全部失败时留给周期保活继续尝试
    pub resolved: Vec<SocketAddr>,
}

/// 拿到第一个响应之后，再多等多久看有没有第二台服务器回应（用于分类）。
const SECOND_ANSWER_WAIT: Duration = Duration::from_millis(400);

/// 同时向所有 STUN 服务器发请求。
///
/// - 第一个响应到手后只再多等 `SECOND_ANSWER_WAIT`，凑够两台**不同 IP**的服务器就立刻返回，
///   这样既不拖慢启动，又能判定 NAT 映射行为。
/// - 国内外服务器混着配：不可达的那几台只是没有回应，不会拖累结果。
async fn probe_stun(
    socket: &std::net::UdpSocket,
    servers: &[String],
    timeout: Duration,
) -> StunProbe {
    let empty = || StunProbe {
        observations: Vec::new(),
        resolved: Vec::new(),
    };
    let Ok(socket) = socket.try_clone() else {
        return empty();
    };
    let servers: Vec<String> = servers.to_vec();

    tokio::task::spawn_blocking(move || probe_stun_blocking(&socket, &servers, timeout))
        .await
        .unwrap_or_else(|_| empty())
}

fn probe_stun_blocking(
    socket: &std::net::UdpSocket,
    servers: &[String],
    timeout: Duration,
) -> StunProbe {
    // txid -> (服务器名, 期望来源)，用来把响应和请求对上
    let mut pending: HashMap<[u8; 12], (String, SocketAddr)> = HashMap::new();
    let mut resolved: Vec<SocketAddr> = Vec::new();

    for server in servers {
        let Some(addrs) = resolve(server) else {
            tracing::warn!("[socket] STUN 地址无法解析: {server}");
            continue;
        };
        // socket 是 IPv4 的；每个域名最多取 2 个地址，避免一次发出一大片
        for addr in addrs.into_iter().filter(SocketAddr::is_ipv4).take(2) {
            resolved.push(addr);
            let mut txid = [0u8; 12];
            rand::thread_rng().fill_bytes(&mut txid);
            match socket.send_to(&stun::build_binding_request(txid), addr) {
                Ok(_) => {
                    pending.insert(txid, (server.clone(), addr));
                }
                Err(e) => tracing::info!("[socket] STUN {server} ({addr}) 发送失败: {e}"),
            }
        }
    }

    let mut observations: Vec<StunObservation> = Vec::new();
    if pending.is_empty() {
        return StunProbe {
            observations,
            resolved,
        };
    }

    let deadline = Instant::now() + timeout;
    let mut first_at: Option<Instant> = None;
    let mut buf = [0u8; 512];

    while !pending.is_empty() {
        // 有了第一条之后，截止时间收紧到 first_at + SECOND_ANSWER_WAIT
        let limit = match first_at {
            Some(t) => deadline.min(t + SECOND_ANSWER_WAIT),
            None => deadline,
        };
        let left = limit.saturating_duration_since(Instant::now());
        if left.is_zero() || socket.set_read_timeout(Some(left)).is_err() {
            break;
        }

        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(pair) => pair,
            Err(_) => break, // 超时
        };
        let response = &buf[..n];
        if !stun::is_stun(response) {
            continue;
        }
        let Some(txid) = stun::txid_of(response) else {
            continue;
        };
        let Some((server, expected)) = pending.get(&txid) else {
            // 不是我们这次发的请求（可能是上一次探测的迟到包）
            continue;
        };
        if from != *expected {
            tracing::info!("[socket] STUN {server} 响应来源不符: {from}");
            continue;
        }
        let (server, expected) = (server.clone(), *expected);
        pending.remove(&txid);

        match stun::parse_binding_response(response) {
            Ok(mapped) => {
                tracing::info!("[socket] STUN {server} 观测到公网映射 {mapped}");
                observations.push(StunObservation {
                    server: expected,
                    mapped,
                });
                first_at.get_or_insert_with(Instant::now);
                // 两台不同 IP 的服务器都回应了：够分类，不用再等
                let mut ips: Vec<IpAddr> = observations.iter().map(|o| o.server.ip()).collect();
                ips.sort();
                ips.dedup();
                if ips.len() >= 2 {
                    break;
                }
            }
            Err(e) => tracing::info!("[socket] STUN {server} 响应解析失败: {e}"),
        }
    }

    StunProbe {
        observations,
        resolved,
    }
}

/// `host:port` 解析，支持域名。
fn resolve(server: &str) -> Option<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;
    match server.to_socket_addrs() {
        Ok(addrs) => {
            let list: Vec<SocketAddr> = addrs.collect();
            (!list.is_empty()).then_some(list)
        }
        Err(_) => None,
    }
}

async fn try_upnp(local_addr: SocketAddr, timeout: Duration) -> Option<upnp::Mapping> {
    // 绑 0.0.0.0 时不能把 0.0.0.0 当内网地址发给路由器
    let local_ip = match local_addr.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() => v4,
        _ => match primary_ipv4() {
            Some(ip) => ip,
            None => {
                tracing::info!("[socket] 拿不到本机出口地址，跳过 UPnP");
                return None;
            }
        },
    };

    match upnp::map_udp_port(local_ip, local_addr.port(), timeout).await {
        Ok(mapping) => {
            tracing::info!(
                "[socket] UPnP 映射成功 {}（租约 {} 秒）",
                mapping.external(),
                mapping.lease()
            );
            Some(mapping)
        }
        Err(e) => {
            tracing::info!("[socket] UPnP 不可用（继续打洞）: {e}");
            None
        }
    }
}

/// 枚举本机网卡地址作为内网候选。
///
/// 过滤掉链路本地地址和虚拟网卡（docker / Hyper-V / VMware 等）：
/// 这些地址通告出去只会让别人打到错误的设备。
///
/// 地址有两个来源，按优先级取：
/// 1. `injected`：外壳自己枚举好传进来的。Android 走这条——它在 Android 上
///    落到 `getifaddrs`，而那是 API 24（Android 7.0）才有的 libc 符号。
///    链接期发现不了（NDK 的 stub libc 里有），运行期在 Android 6.0 上
///    `dlopen` 直接失败，整个 so 都加载不起来（UnsatisfiedLinkError）。
///    所以 Android 侧改由 Kotlin 用 `NetworkInterface` 枚举后经 JNI 传进来。
/// 2. 系统枚举（`if_addrs`），桌面与服务器用。Android 上这段整个不编译，
///    依赖也按 target 关掉，从链接期就断根。
fn host_candidates(
    local_addr: SocketAddr,
    requested: SocketAddr,
    injected: &[Ipv4Addr],
) -> Vec<Candidate> {
    let mut out = Vec::new();
    if !requested.ip().is_unspecified() {
        out.push(Candidate::new(CandidateKind::Host, local_addr));
    }

    let port = local_addr.port();
    if !injected.is_empty() {
        for v4 in injected {
            if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() {
                continue;
            }
            out.push(Candidate::new(
                CandidateKind::Host,
                SocketAddr::new(IpAddr::V4(*v4), port),
            ));
        }
        return out;
    }

    #[cfg(not(target_os = "android"))]
    {
        if let Ok(interfaces) = if_addrs::get_if_addrs() {
            for iface in interfaces {
                if iface.is_loopback() || is_virtual_interface(&iface.name) {
                    continue;
                }
                if let IpAddr::V4(v4) = iface.ip() {
                    if v4.is_link_local() || v4.is_unspecified() {
                        continue;
                    }
                    out.push(Candidate::new(
                        CandidateKind::Host,
                        SocketAddr::new(IpAddr::V4(v4), port),
                    ));
                }
            }
        }
    }

    #[cfg(target_os = "android")]
    {
        tracing::debug!("[socket] 没拿到注入的本机地址，内网候选退化为出口地址");
    }

    out
}

/// 默认路由选出的 IPv6 出口地址（不发包，只让内核按路由做源地址选择）。
///
/// 多网卡/多前缀的机器上（路由器常见：`pppoe-wan` 上一个全局地址，已经 DOWN 的
/// `br-lan` 上还挂着下发的 /60 和 ULA），只有出口地址从外面能打进来、内核回包时
/// 也用它做源地址。连一个全球单播目标再读 `local_addr` 就能拿到它，不需要真的
/// 发包。没有 IPv6 默认路由时返回 `None`。
pub fn primary_ipv6() -> Option<Ipv6Addr> {
    const TARGETS: [&str; 2] = ["[2606:4700:4700::1111]:53", "[2400:3200::1]:53"];
    for target in TARGETS {
        let Ok(dst) = target.parse::<SocketAddr>() else {
            continue;
        };
        let Ok(sock) = std::net::UdpSocket::bind("[::]:0") else {
            continue;
        };
        if sock.connect(dst).is_err() {
            continue;
        }
        if let Ok(local) = sock.local_addr() {
            if let IpAddr::V6(ip) = local.ip() {
                if is_dialable_v6(ip) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// 从枚举到的本机 IPv6 地址里只留默认路由出口那一个。
///
/// 别的地址（DOWN 接口上的下发前缀/ULA、tentative 地址、临时地址等）对端打过来
/// 不一定可达，或者回包源地址对不上；只报内核实际会用来出站的地址。
/// 没有出口地址时一个都不报。
fn pick_usable_v6(
    found: impl Iterator<Item = Ipv6Addr>,
    egress: Option<Ipv6Addr>,
) -> Vec<Ipv6Addr> {
    let Some(egress) = egress else {
        return Vec::new();
    };
    found.filter(|ip| *ip == egress).collect()
}

/// 本机可用的 IPv6 候选（数据面 v2 用）：只取默认路由的出口地址。
///
/// 以前会把所有非回环/非链路本地的 v6 都报上去（`br-lan` 上 DOWN 掉的下发
/// /60、ULA 全算），对端在 250ms 延后时把探针撒到这些地址上，回包源地址
/// 可能不匹配、或者干脆没人应答。现在只报 [`primary_ipv6`] 选出的那一个。
pub fn local_v6_candidates(port: u16) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    #[cfg(not(target_os = "android"))]
    {
        let egress = primary_ipv6();
        if egress.is_none() {
            return out;
        }
        if let Ok(interfaces) = if_addrs::get_if_addrs() {
            let found = interfaces.into_iter().filter_map(|iface| {
                if iface.is_loopback() {
                    return None;
                }
                match iface.ip() {
                    IpAddr::V6(v6) => Some(v6),
                    IpAddr::V4(_) => None,
                }
            });
            for v6 in pick_usable_v6(found, egress) {
                out.push(SocketAddr::new(IpAddr::V6(v6), port));
            }
        }
    }
    #[cfg(target_os = "android")]
    {
        let _ = port;
    }
    out
}

/// 数据面 v2 用的本机 IPv4 候选（只要地址，不带 `Candidate` 结构）。
///
/// 过滤规则与 [`host_candidates`] 一致：跳过回环、链路本地、虚拟网卡
/// （docker / veth / vmware / hyper-v …），否则会把对端引到错误的设备上。
pub fn local_v4_candidates(port: u16) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    #[cfg(not(target_os = "android"))]
    {
        if let Ok(interfaces) = if_addrs::get_if_addrs() {
            for iface in interfaces {
                if iface.is_loopback() || is_virtual_interface(&iface.name) {
                    continue;
                }
                if let IpAddr::V4(v4) = iface.ip() {
                    if v4.is_link_local() || v4.is_unspecified() {
                        continue;
                    }
                    out.push(SocketAddr::new(IpAddr::V4(v4), port));
                }
            }
        }
    }
    #[cfg(target_os = "android")]
    {
        // 安卓的本机地址由 Kotlin 侧注入，这里给不出来
        let _ = port;
    }
    out
}
#[cfg(not(target_os = "android"))]
fn is_virtual_interface(name: &str) -> bool {
    const VIRTUAL: [&str; 11] = [
        "docker",
        "veth",
        "br-",
        "vmnet",
        "vboxnet",
        "vethernet",
        "hyper-v",
        "tailscale",
        "utun",
        "tun",
        // 自己的虚拟网卡：上报出去等于让对端把包灌回隧道（正常情况下也会被
        // `in_tunnel` 按网段过滤掉，这里按名字再兜一层，涵盖自定义网段）
        "qp2p",
    ];
    let lower = name.to_ascii_lowercase();
    VIRTUAL.iter().any(|prefix| lower.contains(prefix))
}

/// 取本机出口 IPv4（不发包，只让内核选路）。
pub fn primary_ipv4() -> Option<Ipv4Addr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:53").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

/// 是否属于服务端放行的私网 / 共享地址段（与 Worker `isPrivateV4` 对齐）：
/// 10/8、172.16/12、192.168/16、100.64/10（运营商级 NAT）。
pub fn is_private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    matches!(
        (o[0], o[1]),
        (10, _) | (100, 64..=127) | (172, 16..=31) | (192, 168)
    )
}

/// 与 Worker `isDialable(ip, clientIp)` 里「不看来源」的规则对齐：
/// 0.0.0.0/8、回环、链路本地（169.254/16）、组播与保留段（≥224）不能当候选。
pub fn is_dialable_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0 || o[0] == 127 || (o[0] == 169 && o[1] == 254) || o[0] >= 224)
}

/// 与 Worker `isDialableV6` 对齐：只留全球单播 2000::/3 与 ULA fc00::/7，
/// 去掉 `::`、`::1`、链路本地 fe80::/10 和组播 ff00::/8。
pub fn is_dialable_v6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() {
        return false;
    }
    let first = ip.segments()[0];
    if (first & 0xffc0) == 0xfe80 || (first & 0xff00) == 0xff00 {
        return false;
    }
    (first & 0xe000) == 0x2000 || (first & 0xfe00) == 0xfc00
}

/// 这个地址能不能报给服务端。
///
/// Worker 的候选规则是「私网/共享段直接放行，公网必须等于请求的来源 IP」。
/// 客户端这边提前按同样的规则过滤，避免报上去被服务端丢掉还刷告警：
///
/// - 私网 / CGNAT 地址永远保留；
/// - 公网 IPv4 只有等于 STUN 观测到的出口映射时才保留（光猫 PPPoE 口的
///   `172.46.x.x`、Clash/虚拟网卡的 `198.18.x.x`、运营商内网分配的公网段等
///   都既不是私网又不是出口，报上去只会被服务端丢弃）；
/// - 拿不到 STUN 映射（`public == None`）或者 STUN 只给了 IPv6 时无法比较来源，
///   沿用服务端在同样情况下的宽松规则——否则一台直接持有公网 IP、STUN 又不通
///   的主机会把自己的地址过滤光，永远注册不上。
pub fn dialable_candidate(addr: SocketAddr, public: Option<SocketAddr>) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => {
            if !is_dialable_v4(ip) {
                return false;
            }
            if is_private_v4(ip) {
                return true;
            }
            match public {
                // 只比 IP（和服务端一致）：同一出口的另一个端口可能是手动端口映射或 UPnP，
                // 对称 NAT 下那往往是唯一能连进来的地址
                Some(exit) if exit.is_ipv4() => addr.ip() == exit.ip(),
                _ => true,
            }
        }
        IpAddr::V6(ip) => is_dialable_v6(ip),
    }
}

/// 数据面 v2 要上报的候选：公网映射 + 本机网卡地址（外加外壳注入的地址）。
///
/// 公网映射必须是「隧道这个 socket」问出来的——另起端口学到的属于那个端口。
/// 所有候选统一过 [`dialable_candidate`] 与隧道路由过滤，免得服务端丢弃后
/// 每次注册都回一条 `dropped_candidates` 告警。
pub fn v2_candidates(
    wire: &crate::wire::WirePeer,
    public: Option<SocketAddr>,
    extra: &[IpAddr],
) -> Vec<String> {
    let port = wire.local_addr.port();
    let mut raw: Vec<SocketAddr> = Vec::new();
    if let Some(addr) = public {
        raw.push(addr);
    }
    let local = wire.local_addr;
    if !local.ip().is_unspecified() && !local.ip().is_loopback() {
        raw.push(local);
    }
    raw.extend(local_v4_candidates(port));
    for ip in extra {
        raw.push(SocketAddr::new(*ip, port));
    }
    // v6 只在本机真有 v6 socket 时报：报了一条自己发不出去的地址，
    // 对端会一直往那儿打，表现为「有候选但永远连不上」
    if wire.local_addr6.is_some() {
        raw.extend(local_v6_candidates(port));
    }
    // TUN 起来后本机地址里会多出虚拟地址，报出去会让对端把握手发进隧道
    let mut out: Vec<String> = raw
        .into_iter()
        .filter(|addr| dialable_candidate(*addr, public) && !wire.in_tunnel(addr))
        .map(|addr| addr.to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host_of(ip: &str) -> Candidate {
        // 只关心地址，不看优先级
        Candidate::new(CandidateKind::Host, format!("{ip}:5000").parse().unwrap())
    }

    #[test]
    fn injected_hosts_take_precedence_and_filter_loopback() {
        let local: SocketAddr = "0.0.0.0:5000".parse().unwrap();
        let injected: Vec<Ipv4Addr> = ["192.168.1.7", "127.0.0.1", "169.254.3.4", "10.0.0.2"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let got = host_candidates(local, local, &injected);
        assert_eq!(got, vec![host_of("192.168.1.7"), host_of("10.0.0.2")]);
    }

    #[test]
    fn explicit_bind_addr_is_also_a_host_candidate() {
        let local: SocketAddr = "192.168.1.9:5000".parse().unwrap();
        let got = host_candidates(local, local, &[]);
        assert_eq!(got.first(), Some(&host_of("192.168.1.9")));
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn dialable_candidate_filters_non_private_non_exit_public_ipv4() {
        let exit = Some(addr("120.231.175.168:55914"));
        // 常见运营商/光猫场景：172.46.x 既不是 RFC1918 也不是出口，必须丢
        assert!(!dialable_candidate(addr("172.46.9.183:51820"), exit));
        // Clash / 虚拟网卡 benchmark 段
        assert!(!dialable_candidate(addr("198.18.0.1:51820"), exit));
        // 另一个公网地址不等于出口
        assert!(!dialable_candidate(addr("1.2.3.4:51820"), exit));
        // 等于 STUN 出口映射的地址要留（直挂公网 IP 的主机）
        assert!(dialable_candidate(addr("120.231.175.168:55914"), exit));
        // 同出口 IP 不同端口也保留：手动端口映射 / UPnP 的地址会在这一端口上
        assert!(dialable_candidate(addr("120.231.175.168:51820"), exit));
        // 私网、CGNAT（含 172.16~31、100.64~127）一律保留
        for kept in [
            "10.0.0.5:51820",
            "10.159.207.26:51820",
            "172.16.0.1:51820",
            "172.31.255.254:51820",
            "192.168.33.1:51820",
            "100.68.218.165:51820",
            "100.127.0.1:51820",
        ] {
            assert!(dialable_candidate(addr(kept), exit), "{kept} 应保留");
        }
        // 回环 / 0 / 链路本地 / 组播保留段怎么都不行
        for bad in [
            "0.0.0.0:51820",
            "127.0.0.1:51820",
            "169.254.3.4:51820",
            "224.0.0.1:51820",
            "255.255.255.255:51820",
        ] {
            assert!(!dialable_candidate(addr(bad), exit), "{bad} 应丢弃");
        }
    }

    #[test]
    fn dialable_candidate_falls_back_when_stun_unavailable_or_v6_mapping() {
        // STUN 失败：分不清出口，公网地址先保留（VPS 直挂公网 IP 时靠它）
        assert!(dialable_candidate(addr("1.2.3.4:51820"), None));
        assert!(dialable_candidate(addr("172.46.9.183:51820"), None));
        // STUN 只给了 IPv6 时没法比 IPv4 来源，服务端同样放行
        let v6_exit = Some(addr("[2409:8a56::1]:3478"));
        assert!(dialable_candidate(addr("172.46.9.183:51820"), v6_exit));
        // 无论有没有公网映射，保留段与链路本地都不报
        assert!(!dialable_candidate(addr("169.254.1.1:51820"), None));
    }

    #[test]
    fn only_egress_ipv6_is_published() {
        let egress: Ipv6Addr = "2409:8a56:2208:777:d8fe:b4:5056:c604".parse().unwrap();
        let found = [
            egress,
            // br-lan（DOWN）上挂着的下发 /60 与 ULA，都不该上报
            "2409:8a56:2280:2c0::1".parse().unwrap(),
            "fd40:d774:e8a2::1".parse().unwrap(),
        ];
        assert_eq!(
            pick_usable_v6(found.into_iter(), Some(egress)),
            vec![egress]
        );
        // 没有 IPv6 默认路由：一个都不报
        assert!(pick_usable_v6(found.into_iter(), None).is_empty());
        // 出口地址不在枚举结果里（地址刚过期等）：也不能把别的地址报出去
        let other: Ipv6Addr = "240e::1".parse().unwrap();
        assert!(pick_usable_v6(found.into_iter(), Some(other)).is_empty());
    }

    #[test]
    fn dialable_candidate_handles_ipv6_ranges() {
        let exit = Some(addr("120.231.175.168:55914"));
        for kept in [
            "[2409:8a56:2280:2c0::1]:51820",
            "[240e:3bd:328f:4bf0::1]:51820",
            "[fd40:d774:e8a2::1]:51820",
        ] {
            assert!(dialable_candidate(addr(kept), exit), "{kept} 应保留");
        }
        for bad in [
            "[::]:51820",
            "[::1]:51820",
            "[fe80::1]:51820",
            "[ff02::1]:51820",
            "[::ffff:192.168.1.1]:51820",
        ] {
            assert!(!dialable_candidate(addr(bad), exit), "{bad} 应丢弃");
        }
    }
}
