//! Android 外壳：JNI 入口。
//!
//! 分成两步是 Android 的硬约束：`VpnService.Builder.establish()` 需要**先知道**
//! 本机的虚拟地址和网段才能建接口，而这两个值是注册时服务端给的。所以：
//!
//! 1. `prepare(config)`：建端点、注册、拿到 `{node_id, virtual_ip, cidr}`，先不算流量。
//! 2. Kotlin 用这些值建 VpnService，拿到 tun 的 fd，调 `start(fd)` 开始收发。
//! 3. 用户点断开 → `stop()` 置停止位，`start` 那一侧在 3 秒内退出。
//!
//! 打洞、退避、事件轮询全部复用 `qp2p_core::session`，和桌面端同一套逻辑。

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::runtime::Runtime;
use tokio::sync::RwLock;

use qp2p_core::identity::{Identity, NodeId};
use qp2p_core::link::lan::LanMap;
use qp2p_core::link::tun::MeshLinks;
use qp2p_core::route::Cidr;
use qp2p_core::signal::client::{PeerInfo, SignalClient};
use qp2p_core::{link, Engine};

fn default_mtu() -> u16 {
    1280
}

/// 空闲多久断开直连（秒）。10 分钟是移动端的默认值：够用来等一条长 TCP 的间隙，
/// 又不至于让射频一直醒着。
fn default_idle_secs() -> u64 {
    600
}

/// 默认 STUN 列表：三个都在国内可达。改成这个组合之前用的是
/// `stun.l.google.com`，在国内基本连不通，每次都要白等一轮超时。
fn default_stun() -> Vec<String> {
    vec![
        "stun.cloudflare.com:3478".to_string(),
        "stun.miwifi.com:3478".to_string(),
        "stun.chat.bilibili.com:3478".to_string(),
    ]
}

/// 把「局域网共享」条目解成映射表。非法条目跳过并记日志，不能因为一条写错就整页失效。
///
/// 虚拟端口小于 1024 的条目会被拒：Android 普通应用没有绑定特权端口的权限，
/// 与其在 `bind` 时抛一个看不懂的权限错误，不如在解析阶段就说清楚。
fn resolve_lan_share(entries: &[ShareEntry]) -> Vec<LanMap> {
    let mut out: Vec<LanMap> = Vec::new();
    for entry in entries {
        let (want, target_text) = match entry {
            ShareEntry::Mapped { listen, target } => (Some(*listen), target.as_str()),
            ShareEntry::Target(target) => (None, target.as_str()),
        };
        let text = target_text.trim();
        if text.is_empty() {
            continue;
        }
        let target = match text.parse::<SocketAddr>() {
            Ok(addr) if addr.is_ipv4() => addr,
            _ => {
                log(&format!("局域网共享：忽略无法解析的目标 {text}"));
                continue;
            }
        };
        let listen = match want {
            Some(port) if port >= 1024 => port,
            Some(port) => {
                log(&format!(
                    "局域网共享：端口 {port} 小于 1024，安卓普通应用绑不了，已跳过 {text}"
                ));
                continue;
            }
            None => auto_listen_port(target.port(), &out),
        };
        // 同一个目标只要有了一条映射就够了，再写一遍只会白占一个端口
        if out.iter().any(|m| m.target == target) {
            log(&format!("局域网共享：{text} 已经在列表里，已忽略"));
            continue;
        }
        if out.iter().any(|m| m.listen == listen) {
            log(&format!(
                "局域网共享：端口 {listen} 已被占用，跳过 {text}（换一个虚拟端口）"
            ));
            continue;
        }
        out.push(LanMap { listen, target });
    }
    out
}

/// 目标端口 ≥1024 就沿用（用户不用记新号），否则加 10000；撞号时顺延。
fn auto_listen_port(target_port: u16, used: &[LanMap]) -> u16 {
    let mut port = if target_port >= 1024 {
        target_port
    } else {
        target_port.saturating_add(10_000)
    };
    while port > 0 && used.iter().any(|m| m.listen == port) {
        port = port.saturating_add(1);
    }
    port
}

fn ws_mode_of(raw: Option<&str>) -> qp2p_core::session::WsMode {
    match raw.unwrap_or("auto").trim().to_lowercase().as_str() {
        "ws" | "websocket" => qp2p_core::session::WsMode::Always,
        "poll" | "http" => qp2p_core::session::WsMode::Never,
        _ => qp2p_core::session::WsMode::Auto,
    }
}

/// 按界面选择算休眠档位：保持在线 = 永不断链；否则 0 当作默认 10 分钟。
fn idle_timeout(keep_online: bool, idle_secs: u64) -> Option<Duration> {
    if keep_online {
        return None;
    }
    let secs = if idle_secs == 0 {
        default_idle_secs()
    } else {
        idle_secs
    };
    // 兜底封住上限：超过 24 小时等于"忘记断链"，不如直接当成保持在线
    if secs >= 86_400 {
        None
    } else {
        Some(Duration::from_secs(secs))
    }
}

/// Kotlin 传进来的启动参数。
#[derive(Debug, Clone, Deserialize)]
pub struct StartConfig {
    pub worker: String,
    pub token: String,
    #[serde(default)]
    pub name: String,
    /// 身份文件目录，一般就是 `context.filesDir`
    #[serde(default)]
    pub data_dir: Option<String>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub stun: Vec<String>,
    /// UDP 绑定地址，默认让系统挑端口
    #[serde(default)]
    pub bind: Option<String>,
    /// 用户手填的虚拟地址；留空/非法则由服务端分配
    #[serde(default)]
    pub virtual_ip: Option<String>,
    /// 保持在线：不因空闲断开直连，也不因休眠断开长连接。
    ///
    /// 关掉时才会按 `idle_secs` 休眠——两者是互斥的，勾上就以"一直在线"为准。
    #[serde(default)]
    pub keep_online: bool,
    /// 空闲多少秒断开直连（`keep_online` 为 false 时生效）。
    #[serde(default = "default_idle_secs")]
    pub idle_secs: u64,
    /// Kotlin 侧用 `NetworkInterface` 枚举出来的本机 IPv4 地址，用作打洞的内网候选。
    ///
    /// 为什么不让 Rust 自己枚举：Android 的 `if_addrs` 底层是 `getifaddrs`，
    /// 那是 API 24 才有的符号，Android 6.0 上会让整个 so 加载失败。
    #[serde(default)]
    pub local_ips: Vec<String>,
    /// UPnP 端口映射。默认开（手机在家庭 WiFi 下最常用）；关掉时只少一个候选。
    #[serde(default)]
    pub upnp: Option<bool>,
    /// 信令传输：`auto`（默认）/ `ws` / `poll`。
    #[serde(default)]
    pub signal_transport: Option<String>,
    /// 单流接收窗口（字节）。不填 = auto：按物理内存分级（< 1 GB 用 1 MB）。
    #[serde(default)]
    pub window: Option<u32>,
    /// 局域网共享：远端经本机虚拟地址访问内网目标。
    ///
    /// 每条可以是 `{"listen": 10080, "target": "192.168.1.1:80"}`（指定虚拟端口），
    /// 也可以是 `"192.168.1.1:80"`（端口按目标端口自动选）。空 = 不开放。
    #[serde(default)]
    pub lan_share: Vec<ShareEntry>,
}

/// 一条局域网共享条目。两种写法都收，旧配置（只有目标）不会失效。
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ShareEntry {
    /// 指定虚拟端口：远端的 `10.x.x.x:listen` 映射到 `target`
    Mapped { listen: u16, target: String },
    /// 只给目标：端口自动选（目标端口 ≥1024 就沿用，否则 +10000）
    Target(String),
}

/// `prepare` 返回给 Kotlin 的信息，用来构建 VpnService。
#[derive(Debug, Clone, Serialize)]
pub struct PreparedInfo {
    pub node_id: String,
    pub virtual_ip: String,
    pub cidr: String,
    pub prefix: u8,
    pub mtu: u16,
    pub name: String,
}

struct Prepared {
    rt: Runtime,
    engine: Arc<RwLock<Engine>>,
    client: SignalClient,
    identity: Identity,
    node_id: NodeId,
    name: String,
    net: Option<Cidr>,
    virtual_ip: Ipv4Addr,
    peers: Vec<PeerInfo>,
    mtu: u16,
    /// 直连空闲多久断开；`None` = 保持在线，从不断链
    idle: Option<Duration>,
    /// 局域网共享映射表；空 = 不开放
    lan_share: Vec<LanMap>,
    /// 信令传输方式
    ws_mode: qp2p_core::session::WsMode,
}

static PREPARED: OnceLock<Mutex<Option<Prepared>>> = OnceLock::new();
static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();

fn prepared_slot() -> &'static Mutex<Option<Prepared>> {
    PREPARED.get_or_init(|| Mutex::new(None))
}

fn stop_flag() -> Arc<AtomicBool> {
    STOP.get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone()
}

/// 第一次进 JNI 时装一个 panic 钩子（只在 Android 侧用得上）。
#[cfg(target_os = "android")]
///
/// Rust 的 panic 跨过 FFI 边界会直接 abort 进程——在 Android 上就是闪退，
/// 而且 Kotlin 接不住。这里先把消息写进 logcat，再由 catch_unwind 兜住。
fn install_panic_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            log(&format!("内核 panic: {info}"));
            default(info);
        }));
    });
}

/// 写 Android 日志（logcat 标签 `qp2p`）。桌面编译时退化成 stderr。
fn log(message: &str) {
    #[cfg(target_os = "android")]
    {
        // 用 c_char 而不是 i8：Android 的 NDK 在 aarch64 上也是 i8，但这样写不依赖假设
        extern "C" {
            fn __android_log_write(
                prio: i32,
                tag: *const std::ffi::c_char,
                text: *const std::ffi::c_char,
            ) -> i32;
        }
        if let Ok(text) = std::ffi::CString::new(message.replace('\0', " ")) {
            // priority 4 = INFO
            unsafe {
                __android_log_write(4, c"qp2p".as_ptr(), text.as_ptr());
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        eprintln!("[qp2p] {message}");
    }
}

/// 把 core 里的 `tracing` 日志接到 logcat（标签同样是 `qp2p`）。
///
/// 之前安卓侧没装 subscriber，`tracing::info!` 全部被丢弃：`link::lan` 的
/// 「监听成功」和「绑定失败」都属于这一类，出问题时手机上一点线索都没有。
/// 只处理 INFO 及以上，DEBUG 会把 logcat 刷满。
#[cfg(target_os = "android")]
mod logcat {
    use std::io::Write;
    use std::sync::{Arc, Mutex, Once};

    /// 同一个事件会被拆成多次 `write`（级别、目标、正文），所以按行攒够再发。
    struct Sink {
        buf: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for Sink {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            let mut buf = self.buf.lock().unwrap_or_else(|e| e.into_inner());
            buf.extend_from_slice(data);
            while let Some(pos) = buf.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                let text = String::from_utf8_lossy(&line);
                let text = text.trim_end();
                if !text.is_empty() {
                    super::log(text);
                }
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct MakeSink(Arc<Mutex<Vec<u8>>>);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for MakeSink {
        type Writer = Sink;

        fn make_writer(&'a self) -> Sink {
            Sink {
                buf: self.0.clone(),
            }
        }
    }

    static INIT: Once = Once::new();

    pub fn init() {
        INIT.call_once(|| {
            let sink = MakeSink(Arc::new(Mutex::new(Vec::new())));
            let _ = tracing_subscriber::fmt()
                .with_writer(sink)
                .with_ansi(false)
                .without_time()
                .with_max_level(tracing::Level::INFO)
                .try_init();
        });
    }
}

/// 桌面编译时不装任何全局订阅者（CLI 自己会装）。
fn init_log() {
    #[cfg(target_os = "android")]
    logcat::init();
}

impl PreparedInfo {
    fn from_prepared(p: &Prepared, cidr: &Cidr) -> Self {
        Self {
            node_id: p.node_id.to_string(),
            virtual_ip: p.virtual_ip.to_string(),
            cidr: cidr.to_string(),
            prefix: cidr.prefix,
            mtu: p.mtu,
            name: p.name.clone(),
        }
    }
}

/// 第一步：注册并拿到本机地址。不产生任何流量。
pub fn prepare(config: StartConfig) -> Result<PreparedInfo> {
    init_log();
    let data_dir = config.data_dir.as_deref().map(std::path::Path::new);
    let bind: SocketAddr = config
        .bind
        .as_deref()
        .unwrap_or("0.0.0.0:0")
        .parse()
        .context("bind 地址不合法")?;
    let stun = if config.stun.is_empty() {
        default_stun()
    } else {
        config.stun.clone()
    };
    // 太小的值兜到 1280（移动网络友好），太大的夹到隧道上限 1424。
    // 这个值同时喂给 VpnService.Builder.setMtu() 和数据面，所以必须在这里夹：
    // 交给内核一个 1500 的 MTU，它就会按 1500 组包，而数据面拿到的也是 1500，
    // 判不出"超长"，每个满包都被 QUIC 切成两段。
    let mtu = if config.mtu < 576 {
        1280
    } else {
        qp2p_core::route::clamp_mtu(config.mtu)
    };
    // 传输参数是进程级配置：窗口按内存分级（弱机 1 MB、其余 2 MB），
    // 显式值夹进硬边界。`configure` 是覆盖语义，本进程每次 prepare 都会重设，
    // 所以用户改完配置断开重连就能生效（不用杀进程）；只影响之后新建的连接。
    qp2p_core::tls::configure(qp2p_core::tls::LinkTuning {
        stream_window: config
            .window
            .map_or_else(qp2p_core::tls::auto_stream_window, |bytes| {
                bytes.clamp(qp2p_core::tls::WINDOW_MIN, qp2p_core::tls::WINDOW_MAX)
            }),
        ..Default::default()
    });
    // 保持在线时不设超时：会话里 `idle_timeout = None` 既不会断开直连，
    // 也不会进入休眠，长连接自然一直挂着。关掉时才按选定的档位休眠。
    let idle = idle_timeout(config.keep_online, config.idle_secs);
    let enable_upnp = config.upnp.unwrap_or(true);
    let ws_mode = ws_mode_of(config.signal_transport.as_deref());
    let lan_share = resolve_lan_share(&config.lan_share);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("创建 tokio 运行时失败")?;

    let client = SignalClient::new(&config.worker, &config.token)?;
    let name = config.name.clone();
    // 手填地址在这里只做"能解析就传"的处理：合不合法由服务端权威判断，
    // 免得两边各写一套校验规则后互相打架
    let wanted_ip: Option<Ipv4Addr> = config
        .virtual_ip
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .and_then(|text| text.parse().ok());

    // Kotlin 给的网卡地址：解析不了的单条忽略（比如 IPv6 或带前缀的写法），
    // 全空也不致命——候选里至少还有出口地址。
    let local_ips: Vec<Ipv4Addr> = config
        .local_ips
        .iter()
        .filter_map(|text| text.trim().parse::<Ipv4Addr>().ok())
        .collect();
    if !local_ips.is_empty() {
        let shown: Vec<String> = local_ips.iter().map(ToString::to_string).collect();
        log(&format!("本机网卡候选：{}", shown.join(", ")));
    }

    let (engine, reply) = rt.block_on(async {
        let engine = Engine::bind_in_with(bind, &stun, data_dir, local_ips, enable_upnp)
            .await
            .context("绑定 UDP 失败")?;
        let identity = engine.identity().clone();
        let node_id = engine.node_id().to_string();
        let display = if name.trim().is_empty() {
            node_id[..8].to_string()
        } else {
            name.trim().to_string()
        };
        let candidates = qp2p_core::session::candidate_strings(&engine);
        let nat = qp2p_core::session::nat_type(&engine);
        let reply = client
            .register(
                &identity,
                &display,
                &engine.tls_fp(),
                &candidates,
                nat,
                wanted_ip,
                // 安卓的换网重报走 session 主循环，这里只是首次注册
                false,
                // v2 数据面还没接到安卓（M7 前做），暂不带 X25519 绑定
                None,
            )
            .await
            .context("向信令服务器注册失败（令牌过期或网络已删除？）")?;
        Ok::<_, anyhow::Error>((engine, reply))
    })?;

    let virtual_ip: Ipv4Addr = reply
        .node
        .virtual_ip
        .parse()
        .with_context(|| format!("服务端给的虚拟地址不合法：{}", reply.node.virtual_ip))?;
    let cidr: Cidr = reply
        .network
        .cidr
        .parse()
        .with_context(|| format!("服务端给的网段不合法：{}", reply.network.cidr))?;

    let node_id = engine.node_id();
    let identity = engine.identity().clone();
    let display = reply.node.name.clone();

    let prepared = Prepared {
        rt,
        engine: Arc::new(RwLock::new(engine)),
        client,
        identity,
        node_id,
        name: display,
        net: Some(cidr),
        virtual_ip,
        peers: reply.peers.clone(),
        mtu,
        idle,
        lan_share,
        ws_mode,
    };
    let info = PreparedInfo::from_prepared(&prepared, &cidr);

    log(&format!(
        "已注册：{} {} / {}",
        info.name, info.virtual_ip, info.cidr
    ));
    *prepared_slot().lock().expect("prepared 锁中毒") = Some(prepared);
    Ok(info)
}

/// 第二步：接管 VpnService 的 tun fd，开始收发。阻塞到 `stop()`。
pub fn start(fd: i32) -> Result<()> {
    init_log();
    let prepared = prepared_slot()
        .lock()
        .expect("prepared 锁中毒")
        .take()
        .context("还没有 prepare，先调用 prepare()")?; // 只有一次机会，取走即用

    let Prepared {
        rt,
        engine,
        client,
        identity,
        node_id,
        name,
        net,
        virtual_ip,
        peers,
        mtu,
        idle,
        lan_share,
        ws_mode,
    } = prepared;

    log(&format!(
        "省电策略：{}",
        match idle {
            None => "保持在线（不断链）".to_string(),
            Some(d) => format!("空闲 {} 秒断链", d.as_secs()),
        }
    ));

    if lan_share.is_empty() {
        log("局域网共享：未开启");
    } else {
        for map in &lan_share {
            log(&format!(
                "局域网共享：远端访问 {virtual_ip}:{} → {}",
                map.listen, map.target
            ));
        }
    }

    let stop = stop_flag();
    stop.store(false, Ordering::SeqCst);

    rt.block_on(async {
        // Android 上没有 root，网卡由 VpnService 建好，这里只接管描述符
        let device = tun_device(fd)?;
        let tun_link = qp2p_core::route::spawn_io(device, mtu);
        // 局域网出口走本机监听（`link::lan`）：远端直接把包发到虚拟地址，
        // 不需要任何端口映射配置。`KIND_TCP` 那条路留在桌面/CLI 用，
        // 这里白名单为空 = 对端发来的端口映射流一律拒绝。
        let mesh = MeshLinks::new(tun_link.to_tun.clone(), Vec::new());
        if !lan_share.is_empty() {
            qp2p_core::link::lan::spawn(virtual_ip, lan_share, stop.clone());
        }

        {
            let runner = mesh.clone();
            tokio::spawn(async move {
                if let Err(e) =
                    link::tun::run_mesh(runner, tun_link.from_tun, virtual_ip, mtu).await
                {
                    log(&format!("数据面退出：{e:#}"));
                }
            });
        }

        let session = qp2p_core::session::Session::new_with_stop(
            qp2p_core::session::SessionConfig {
                client: client.clone(),
                identity: identity.clone(),
                node_id: node_id.clone(),
                name,
                net,
                wanted_ip: Some(virtual_ip),
                // 手机按流量计费：空闲断链的档位由界面决定，保持在线时是 None
                idle_timeout: idle,
                peers,
                // 手机按流量计费：长连接能省 80% 的信令请求，休眠满 60 秒会自动断开。
                // 界面可选 auto / ws / poll，默认 auto：连不上（旧服务端）会自己退回轮询。
                ws_mode,
            },
            engine.clone(),
            Some(mesh.clone()),
            qp2p_core::session::Notify::new(|msg: &str| log(msg)),
            stop.clone(),
        );
        session.run().await;

        log("会话结束，正在退出");
        if let Err(e) = client.leave(&identity).await {
            log(&format!("下线通知没发出去：{e}"));
        }
        let mut guard = engine.write().await;
        guard.shutdown().await;
        Ok::<(), anyhow::Error>(())
    })
}

/// 把 tun 描述符包成设备。非 Android 平台编译时保留一个明确的错误。
fn tun_device(fd: i32) -> Result<Box<dyn qp2p_core::route::TunDevice>> {
    #[cfg(target_os = "android")]
    {
        qp2p_core::route::from_fd(fd)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = fd;
        anyhow::bail!("tun fd 只在 Android 上有意义")
    }
}

/// 停止会话。可以重复调用。
pub fn stop() {
    stop_flag().store(true, Ordering::SeqCst);
}

/// 建网请求：字段与 Worker 的 `/v1/admin/networks` 对齐，`key`/`cidr` 留空则由服务端生成。
#[derive(Debug, Deserialize)]
pub struct CreateNetworkRequest {
    pub worker: String,
    pub admin: String,
    pub name: String,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub cidr: Option<String>,
}

/// 建网成功的结果，`token` 就是给别人入网用的那串。
#[derive(Debug, Serialize)]
pub struct NetworkCreated {
    pub id: String,
    pub name: String,
    pub cidr: String,
    pub token: String,
    #[serde(default)]
    pub warning: String,
}

/// 建网。放到 Rust 侧做是为了只有一份地址归一化和错误文案——
/// Kotlin 那边再写一个 HTTP 客户端，迟早和服务端的行为对不上。
pub fn create_network(request: CreateNetworkRequest) -> Result<NetworkCreated> {
    let name = request.name.trim().to_string();
    if name.is_empty() {
        anyhow::bail!("网络名不能为空");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        anyhow::bail!("网络名只能用小写字母、数字和连字符：{name}");
    }
    if request.admin.trim().is_empty() {
        anyhow::bail!("管理密钥不能为空");
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("创建 tokio 运行时失败")?;

    rt.block_on(async {
        let client = SignalClient::admin(&request.worker)?;
        let issued = client
            .create_network(
                request.admin.trim(),
                &name,
                request.key.as_deref(),
                request.cidr.as_deref(),
            )
            .await?;
        Ok(NetworkCreated {
            id: issued.network.id,
            name: issued.network.name,
            cidr: issued.network.cidr,
            token: issued.token,
            warning: issued.warning,
        })
    })
}

/// 是否已经有 prepare 过的会话在等 tun fd。
pub fn is_prepared() -> bool {
    prepared_slot().lock().map(|s| s.is_some()).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// JNI 门面：Kotlin 侧的 com.qp2p.Native 对应这里
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
mod jni_bridge {
    use super::*;
    use jni::objects::{JClass, JString};
    use jni::sys::{jint, jstring};
    use jni::JNIEnv;

    fn reply(env: &mut JNIEnv, text: &str) -> jstring {
        match env.new_string(text) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    fn err_json(message: &str) -> String {
        serde_json::json!({ "error": message }).to_string()
    }

    /// `Native.prepare(configJson)` → 成功返回里面的 JSON，失败返回 `{"error": "..."}`。
    #[no_mangle]
    pub extern "system" fn Java_com_qp2p_Native_prepare<'local>(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        config: JString<'local>,
    ) -> jstring {
        let text: String = match env.get_string(&config) {
            Ok(s) => s.into(),
            Err(e) => return reply(&mut env, &err_json(&format!("读不到配置：{e}"))),
        };
        let parsed: StartConfig = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => return reply(&mut env, &err_json(&format!("配置格式不对：{e}"))),
        };
        install_panic_hook();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prepare(parsed)));
        match outcome {
            Err(_) => reply(
                &mut env,
                &err_json("内核崩溃（panic），详情见 logcat 里 qp2p 标记的日志"),
            ),
            Ok(Ok(info)) => {
                let json = serde_json::to_string(&info)
                    .unwrap_or_else(|e| err_json(&format!("序列化失败：{e}")));
                reply(&mut env, &json)
            }
            Ok(Err(e)) => reply(&mut env, &err_json(&format!("{e:#}"))),
        }
    }

    /// `Native.start(fd)`：阻塞到断开。成功返回 null，失败返回错误信息。
    #[no_mangle]
    pub extern "system" fn Java_com_qp2p_Native_start<'local>(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        fd: jint,
    ) -> jstring {
        install_panic_hook();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| start(fd)));
        match outcome {
            Ok(Ok(())) => std::ptr::null_mut(),
            Ok(Err(e)) => reply(&mut env, &format!("{e:#}")),
            Err(_) => reply(
                &mut env,
                "内核崩溃（panic），详情见 logcat 里 qp2p 标记的日志",
            ),
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_qp2p_Native_stop<'local>(
        _env: JNIEnv<'local>,
        _class: JClass<'local>,
    ) {
        stop();
    }

    #[no_mangle]
    pub extern "system" fn Java_com_qp2p_Native_isPrepared<'local>(
        _env: JNIEnv<'local>,
        _class: JClass<'local>,
    ) -> jni::sys::jboolean {
        is_prepared() as jni::sys::jboolean
    }

    /// `Native.createNetwork(json)` → 成功 `{"id","name","cidr","token"}`，失败 `{"error": "..."}`。
    ///
    /// 会阻塞到 HTTP 请求结束，调用方必须放到后台线程。
    #[no_mangle]
    pub extern "system" fn Java_com_qp2p_Native_createNetwork<'local>(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        request: JString<'local>,
    ) -> jstring {
        let text: String = match env.get_string(&request) {
            Ok(s) => s.into(),
            Err(e) => return reply(&mut env, &err_json(&format!("读不到请求：{e}"))),
        };
        let parsed: CreateNetworkRequest = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => return reply(&mut env, &err_json(&format!("请求格式不对：{e}"))),
        };
        install_panic_hook();
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| create_network(parsed)));
        match outcome {
            Err(_) => reply(
                &mut env,
                &err_json("内核崩溃（panic），详情见 logcat 里 qp2p 标记的日志"),
            ),
            Ok(Ok(info)) => {
                let json = serde_json::to_string(&info)
                    .unwrap_or_else(|e| err_json(&format!("序列化失败：{e}")));
                reply(&mut env, &json)
            }
            Ok(Err(e)) => reply(&mut env, &err_json(&format!("{e:#}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_accepts_minimal_json() {
        let cfg: StartConfig =
            serde_json::from_str(r#"{"worker":"https://w.dev","token":"qp2p1_a_b"}"#).unwrap();
        assert_eq!(cfg.mtu, 1280, "Android 默认用 1280，兼容移动网络");
        assert!(cfg.name.is_empty());
        assert!(cfg.stun.is_empty());
    }

    #[test]
    fn config_keeps_explicit_values() {
        let cfg: StartConfig = serde_json::from_str(
            r#"{"worker":"https://w.dev","token":"t","name":"phone","mtu":1400,"stun":["s:3478"]}"#,
        )
        .unwrap();
        assert_eq!(cfg.mtu, 1400);
        assert_eq!(cfg.name, "phone");
        assert_eq!(cfg.stun, vec!["s:3478".to_string()]);
    }

    #[test]
    fn power_saving_defaults_to_ten_minutes() {
        let cfg: StartConfig =
            serde_json::from_str(r#"{"worker":"https://w.dev","token":"t"}"#).unwrap();
        assert!(!cfg.keep_online, "默认不保持在线");
        assert_eq!(cfg.idle_secs, 600);
        assert_eq!(
            idle_timeout(cfg.keep_online, cfg.idle_secs),
            Some(Duration::from_secs(600))
        );
    }

    #[test]
    fn keep_online_never_sleeps() {
        assert_eq!(idle_timeout(true, 600), None);
        // 24 小时以上当成保持在线，避免"设了超时却永远不断"的误解
        assert_eq!(idle_timeout(false, 86_400), None);
        // 0 是界面没选过的值，回落到默认 10 分钟
        assert_eq!(idle_timeout(false, 0), Some(Duration::from_secs(600)));
        assert_eq!(idle_timeout(false, 1800), Some(Duration::from_secs(1800)));
    }

    fn share(raw: &str) -> ShareEntry {
        serde_json::from_str(raw).expect("条目应当能反序列化")
    }

    #[test]
    fn lan_share_skips_junk_and_dedupes() {
        let got = resolve_lan_share(&[
            share(r#""192.168.1.1:80""#),
            share(r#"" 192.168.1.1:80 ""#),
            share(r#""192.168.1.1""#),
            share(r#""""#),
            share(r#""192.168.1.1:22""#),
        ]);
        // 80 和 22 都在特权端口段，自动加 10000；重复的那条只保留第一次
        let want = vec![
            LanMap {
                listen: 10080,
                target: "192.168.1.1:80".parse().unwrap(),
            },
            LanMap {
                listen: 10022,
                target: "192.168.1.1:22".parse().unwrap(),
            },
        ];
        assert_eq!(got, want, "非法条目要丢掉，重复要去重");
    }

    #[test]
    fn lan_share_keeps_explicit_port() {
        let got = resolve_lan_share(&[share(r#"{"listen":15000,"target":"192.168.1.1:80"}"#)]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].listen, 15000);
        assert_eq!(got[0].target, "192.168.1.1:80".parse().unwrap());
    }

    #[test]
    fn lan_share_rejects_privileged_port() {
        // Android 非 root 绑不了 1024 以下，与其在 bind 时报错，不如解析阶段就丢掉
        let got = resolve_lan_share(&[share(r#"{"listen":80,"target":"192.168.1.1:80"}"#)]);
        assert!(got.is_empty());
    }

    #[test]
    fn lan_share_shifts_conflicting_auto_port() {
        // 两台设备都开 5000：第二台不能也绑 5000，得顺延
        let got = resolve_lan_share(&[
            share(r#""192.168.1.1:5000""#),
            share(r#""192.168.1.2:5000""#),
        ]);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].listen, 5000);
        assert_eq!(got[1].listen, 5001);
    }

    #[test]
    fn lan_share_rejects_empty_string() {
        assert!(resolve_lan_share(&[]).is_empty());
        assert!(resolve_lan_share(&[share(r#""   ""#)]).is_empty());
    }

    #[test]
    fn unknown_transport_falls_back_to_auto() {
        use qp2p_core::session::WsMode;
        assert_eq!(ws_mode_of(None), WsMode::Auto);
        assert_eq!(ws_mode_of(Some("WS")), WsMode::Always);
        assert_eq!(ws_mode_of(Some("poll")), WsMode::Never);
        assert_eq!(ws_mode_of(Some("nonsense")), WsMode::Auto);
    }

    #[test]
    fn advanced_settings_are_optional() {
        let cfg: StartConfig = serde_json::from_str(
            r#"{"worker":"https://w.dev","token":"t","upnp":false,
                "signal_transport":"ws","lan_share":["192.168.1.1:80"]}"#,
        )
        .unwrap();
        assert_eq!(cfg.upnp, Some(false));
        assert_eq!(cfg.signal_transport.as_deref(), Some("ws"));
        assert_eq!(cfg.lan_share.len(), 1, "旧写法的字符串条目仍然要收下");
        assert!(matches!(
            cfg.lan_share[0],
            ShareEntry::Target(ref text) if text == "192.168.1.1:80"
        ));

        // 老版本界面不传这三个字段，行为必须与以前完全一致
        let old: StartConfig =
            serde_json::from_str(r#"{"worker":"https://w.dev","token":"t"}"#).unwrap();
        assert_eq!(old.upnp, None, "不传就是默认开");
        assert!(old.signal_transport.is_none());
        assert!(old.lan_share.is_empty(), "不传等于不开放局域网");
    }
}
