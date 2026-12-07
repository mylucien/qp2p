//! 组网上线后的会话循环：拉事件、应答撮合、按规则拨号、定时重注册。
//!
//! 这段逻辑原来在 CLI 里，Android 也要用同一套（打洞规则、退避、事件应答
//! 任何一处走样都会出现"PC 能连、手机连不上"的怪问题），所以下沉到这里。
//! 面向用户的状态输出用回调，CLI 打 `println!`，Android 塞进通知栏或日志。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, RwLock};

use crate::engine::Engine;
use crate::identity::{Identity, NodeId};
use crate::link::tun::{Attach, MeshLinks, WakeReq};
use crate::peer::punch::Punched;
use crate::peer::Role;
use crate::route::Cidr;
use crate::signal::client::{Event, PeerInfo, SignalClient, SignalError};
use crate::signal::ws::{HandshakeRejected, WsItem, WsLink};
use crate::stun::NatKind;

/// 事件轮询间隔：三档自适应。
///
/// 档位只看"现在有没有值得抢时间的事"，而不是"还有没有人没连上"：
/// - **HOT 3 秒**：只在刚发生了值得抢时间的事之后的 [`HOT_WINDOW`] 内——
///   启动、收到对端上线/撮合请求、链路刚断、TUN 来包唤醒、公网映射变化。
/// - **WARM 20 秒**：还有在线且值得尝试的对端没连上；或者一个对端都还不认识（等人加入）；
///   或者全连上了但数据面还在用。
/// - **COLD 60 秒**：全连上且数据面空闲，或休眠。
///
/// 旧版本"只要有一个对端没连上就永远 3 秒"：一台关机的对端，就能让每个在线节点
/// 每天白打 2.9 万次请求（Workers 免费额度 10 万/日）。
const POLL_HOT: Duration = Duration::from_secs(3);
const POLL_WARM: Duration = Duration::from_secs(20);
const POLL_COLD: Duration = Duration::from_secs(60);
/// 事件触发后保持高频轮询的时长。
const HOT_WINDOW: Duration = Duration::from_secs(45);
/// 同一对端两次把轮询拉进 HOT 的最小间隔。
///
/// 一处端口频繁变化的设备每重连一次就广播一次 `peer_online`。没有这道闸，
/// 每个对端每收到一次就续一次 [`HOT_WINDOW`]，全网永远停在 3 秒档（线上实测
/// 1184 次/小时，≈3.04 秒一次）。
///
/// 真正的「从离线回来」走的是另一条路（`was_online == false`），不受这道闸限制，
/// 所以唤醒、换网这类该抢时间的场景照旧立刻进 HOT。这里只拦「本来就在线、
/// 只是又在抖」的重复广播。取 5 分钟：抖动设备的广播基本被吃掉，
/// 请求量回落到 WARM 档的水平（约 180 次/小时）。
const ONLINE_EVT_GAP: Duration = Duration::from_secs(300);
/// 兜底的重新注册间隔。
///
/// 对端上线靠 `peer_online` 广播事件感知、公网映射变化靠周期 STUN 发现，
/// 这里只是防漏的安全网（register 是最贵的请求：8 次查询 + 3 次写入）。
const REGISTER_EVERY: Duration = Duration::from_secs(1800);
/// 长连接模式下的兜底注册间隔。
///
/// 事件是服务端推来的，注册只剩"万一漏了事件"的安全网作用，可以放长四倍：
/// 每个节点每天从 48 次降到 12 次，而 register 是最贵的一次请求
/// （8 次查询 + 3 次写入）。断路器触发时会显式补一次，不受这个间隔影响。
const REGISTER_EVERY_WS: Duration = Duration::from_secs(7200);
/// 一个都连不上时，重新做 STUN 的间隔。
const RENEW_EVERY: Duration = Duration::from_secs(600);

/// 断路器窗口：这段时间内连续失败够次数就退回轮询。
const WS_FAIL_WINDOW: Duration = Duration::from_secs(120);
/// 窗口内的失败次数上限。
const WS_FAIL_LIMIT: usize = 3;
/// 退回轮询后隔多久再试长连接。
const WS_RETRY: Duration = Duration::from_secs(300);
/// 休眠满这么久就断开长连接（手机省电）。
const WS_SLEEP_AFTER: Duration = Duration::from_secs(60);
/// 两次"重绑端口 + 重探 STUN"之间的最小间隔。
/// 对端不可达时不能每轮都重绑，否则端口一直在变，打洞永远开不了。
const RENEW_MIN: Duration = Duration::from_secs(30);
/// 没有任何直连时，连续这么多次拨号失败就怀疑是自己的映射过期，重绑一次。
const RENEW_AFTER_STREAK: u32 = 3;
/// 没有任何直连时，周期 STUN 保活连续这么多轮零回应，说明映射或网络已经死了。
const STUN_MISS_RENEW: u32 = 3;
/// 数据面静默多久算「彻底空闲」。
const IDLE_AFTER: Duration = Duration::from_secs(120);

/// 对一个"在线却连不上"的对端：首轮连续失败几次后进入冷却。
const COOL_AFTER_FIRST: u32 = 6;
/// 冷却结束后的再次尝试只给这么几次机会，不行就继续冷却。
const COOL_AFTER_REPEAT: u32 = 2;
/// 冷却时长：5 分钟起步，每冷却一轮翻倍，封顶 30 分钟。
const COOLDOWN_BASE: Duration = Duration::from_secs(300);
const COOLDOWN_MAX: Duration = Duration::from_secs(1800);

/// 被对端以「重复连接」拒掉之后的退避时长。
///
/// 对端的判死阈值最长 8 秒，10 秒足够它先把那条旧连接摘掉；退避期间
/// 有流量也不会重拨，避免「建好又立刻被关」打成紧环。
const REFUSED_BACKOFF: Duration = Duration::from_secs(10);

/// 「这条重复连接我不要」的关闭原因。
///
/// 两端都是本程序，直接用文本标记：拨号侧据此知道对端还留着另一条，
/// 不必等一次失败的拨号才知道自己被拒了。
const CLOSE_DUPLICATE: &[u8] = b"duplicate";

/// 状态输出回调。
///
/// 包一层而不是直接用 `Arc<dyn Fn>`：后者不能直接当函数调，得 `as_ref()`，
/// 调用点一多就容易写错。这里只暴露 `say`，谁来接都行：
/// CLI 打成 `println!`，Android 写 logcat。
#[derive(Clone)]
pub struct Notify(Arc<dyn Fn(&str) + Send + Sync>);

impl Notify {
    pub fn new<F>(f: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        Self(Arc::new(f))
    }

    pub fn say(&self, message: &str) {
        self.0.as_ref()(message);
    }
}

/// 一次上线会话里不变的东西：身份、令牌、本机名、网络。
pub struct SessionConfig {
    pub client: SignalClient,
    pub identity: Identity,
    pub node_id: NodeId,
    pub name: String,
    /// 网络网段，用于给老版本 Worker 兜底推导对端虚拟地址
    pub net: Option<Cidr>,
    /// 用户指定 / 上次分配到的虚拟地址，重注册时继续沿用
    pub wanted_ip: Option<Ipv4Addr>,
    /// 直连空闲多久自动断开（None = 从不断，桌面默认）
    pub idle_timeout: Option<Duration>,
    /// 注册时拿到的成员列表
    pub peers: Vec<PeerInfo>,
    /// 事件源怎么选。
    pub ws_mode: WsMode,
}

/// 事件源的选择。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsMode {
    /// 先试长连接，连续失败就退回轮询，过一阵再探测（默认）。
    Auto,
    /// 只用长连接：连不上就一直按退避重试，不退回轮询。
    Always,
    /// 只用轮询。
    Never,
}

impl WsMode {
    /// 允不允许用长连接（`Never` 之外的两种都允许起一条）。
    fn wants_ws(self) -> bool {
        !matches!(self, WsMode::Never)
    }

    /// 连不上时要不要退回轮询。强制模式不退回：那是用户明确要求的。
    fn falls_back(self) -> bool {
        matches!(self, WsMode::Auto)
    }
}

/// 该不该从长连接退回轮询。
///
/// `unsupported` 表示服务端明确说"没有 Durable Object"（HTTP 501）——这不是
/// "连不上"，是"没这个功能"，任何模式都必须退回轮询，否则连事件源都没有。
/// 其余失败只有 `auto` 模式才降级，`always` 会继续按短退避重连。
fn should_fall_back(mode: WsMode, unsupported: bool, failures: usize) -> bool {
    unsupported || (mode.falls_back() && failures >= WS_FAIL_LIMIT)
}

/// 后台 WS 任务往主循环送的东西。
enum WsFeed {
    Event(Event),
    /// 连上了：主循环据此清空失败计数。
    Online,
    /// 连接坏了或握不上手，附带原因；任务自己会按退避重连。
    Down(String),
    /// 服务端明确说"没有 Durable Object"（HTTP 501）：一次就该降级，
    /// 不用等失败次数攒够。
    Unsupported(String),
    /// 令牌/签名被拒（HTTP 401/403）：再重试也不会成功，必须停下来告诉用户。
    Fatal(String),
    /// 同一身份被另一条连接接管（关闭码 4000）。继续重连只会互相踢、无限抖动。
    Superseded,
    /// 服务端主动关闭。
    Closed {
        code: u16,
        reason: String,
    },
    /// 被踢下线：应当停止会话。
    Kick(String),
}

/// 等下一轮时被什么叫醒的。
enum Wake {
    Tick,
    Tun(WakeReq),
    /// 来了一条 WS 消息。**必须把它带回去**：`recv()` 已经从队列里取走了，
    /// 不处理就等于丢事件（曾经在这里丢过一次）。
    Ws(WsFeed),
    /// 后台任务的 channel 关了：它已经彻底退出，不会再有任何消息。
    WsDead,
}

/// 后台任务：维持一条 WS 连接，把事件推进队列。
///
/// 重连由它自己负责（退避 1 → 60 秒）。主循环不需要知道连接是怎么断的，
/// 只会在下一轮看到"这一批没有事件"。
async fn ws_feed(
    client: SignalClient,
    identity: Identity,
    mut since: i64,
    tx: tokio::sync::mpsc::Sender<WsFeed>,
) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match WsLink::open(&client, &identity, since, &[]).await {
            Ok(mut link) => {
                let opened = Instant::now();
                // 握手时服务端会把游标钳到它当前的最大 seq（数据被重建、换引擎时
                // 它会比本地小）。这个钳制值必须同步回来：下面的 since 只增不减，
                // 一直停在旧的大值的话，服务端就再也不会补发断线期间的事件，
                // 只会在每次重连时把这些事件当"已处理"跳过。
                since = link.cursor();
                let _ = tx.try_send(WsFeed::Online);
                loop {
                    match link.next().await {
                        WsItem::Event(event) => {
                            // 队列满说明主循环一时没跟上：这条不推进游标，重连时服务端会补发。
                            // 不能在这里 await——阻塞住就收不到 pong，服务端会把我们判成离线。
                            match tx.try_send(WsFeed::Event(event.clone())) {
                                Ok(()) => {
                                    if event.seq > since {
                                        since = event.seq;
                                    }
                                }
                                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                    tracing::warn!(
                                        "[session] WS 事件队列已满，丢弃一条，等重连补发"
                                    );
                                }
                                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return,
                            }
                        }
                        // 第一步撮合仍走 HTTP，socket 上的这几种应答只记日志
                        WsItem::ConnectOk(reply) => {
                            tracing::debug!("[ws] 收到 connect_ok：{reply}");
                        }
                        WsItem::ConnectError { req, error, detail } => {
                            tracing::debug!("[ws] 撮合失败 req={req:?} {error}：{detail}");
                        }
                        WsItem::ResumeOk(cursor) => {
                            tracing::debug!("[ws] resume 已补齐到 {cursor}");
                        }
                        WsItem::Kick(reason) => {
                            let _ = tx.try_send(WsFeed::Kick(reason));
                            let _ = link.close().await;
                            return;
                        }
                        WsItem::Closed { code, reason } => {
                            // 4000 = 同一 node 的新连接接管。自己的重连是"先放弃旧连接、
                            // 再建新的"，旧连接上的 4000 到不了这里；所以收到就是真的
                            // 有另一个实例在用同一身份。继续重连会互相踢成死循环。
                            if code == 4000 {
                                let _ = tx.try_send(WsFeed::Superseded);
                                let _ = link.close().await;
                                return;
                            }
                            let _ = tx.try_send(WsFeed::Closed { code, reason });
                            break;
                        }
                        WsItem::Down(message) => {
                            let _ = tx.try_send(WsFeed::Down(message));
                            break;
                        }
                    }
                }
                // 连接活得够久就把退避复位，别让偶发断线越退越慢
                if opened.elapsed() >= Duration::from_secs(60) {
                    backoff = Duration::from_secs(1);
                }
                let _ = link.close().await;
            }
            Err(e) => {
                let text = format!("{e:#}");
                if let Some(rejected) = e.downcast_ref::<HandshakeRejected>() {
                    if rejected.is_auth_failure() {
                        let _ = tx.try_send(WsFeed::Fatal(text));
                        return;
                    }
                    if rejected.is_unsupported() {
                        let _ = tx.try_send(WsFeed::Unsupported(text));
                        return;
                    }
                }
                let _ = tx.try_send(WsFeed::Down(text));
                if tx.is_closed() {
                    return;
                }
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(60));
    }
}

/// 正在跑的一条后台 WS 任务。
struct WsRun {
    rx: tokio::sync::mpsc::Receiver<WsFeed>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for WsRun {
    fn drop(&mut self) {
        // 丢掉它就必须停掉：否则退回轮询期间后台还在偷偷重连，白烧请求
        self.task.abort();
    }
}

fn start_ws(client: &SignalClient, identity: &Identity, since: i64) -> WsRun {
    let (tx, rx) = tokio::sync::mpsc::channel::<WsFeed>(64);
    let task = tokio::spawn(ws_feed(client.clone(), identity.clone(), since, tx));
    WsRun { rx, task }
}

struct PeerState {
    name: String,
    virtual_ip: Option<Ipv4Addr>,
    connected: bool,
    /// 当前这条直连的 `stable_id`。旧连接关闭的回调要拿它比对，
    /// 否则刚重拨成功的新连接会被上一代的 `closed()` 误标成断开。
    conn_id: Option<usize>,
    /// 尝试过几次（0 表示从没试过，应当立刻连）。换端口后会清零，用来驱动退避。
    attempts: u32,
    last_try: Instant,
    /// 失败原因只打印一次，避免每 20 秒刷屏
    reported: bool,
    /// 服务端最近一次告诉我们的在线状态；拨号返回"对端离线"时也会置 false
    online: bool,
    /// 对端的 NAT 类型（register 回包里的 `nat_type`）
    nat: String,
    /// 连续失败次数。与 `attempts` 不同，换端口不清零，专门用来决定何时冷却。
    fails: u32,
    /// 冷却到这个时刻之前不主动拨号（在线但打不通的对端，比如双方都是对称 NAT）
    cool_until: Option<Instant>,
    /// 已经冷却过几轮，决定下一次冷却多久
    cool_count: u32,
    /// 对端以 `duplicate` 拒掉我们刚建的连接后，退避到这个时刻之前不再拨。
    ///
    /// 和 `cool_until` 分开记：这不是「打不通」，而是对端还留着自己认为可用的
    /// 链路，不该攒 `fails`、也不该进冷却。
    refused_until: Option<Instant>,
    /// 上一次因为这台对端上报 `peer_online` 把轮询拉到 HOT 的时刻。
    ///
    /// 一台端口频繁变化的设备每重连一次就会广播一次 `peer_online`。没有这个时间戳，
    /// 每个对端每次收到都续一次 [`HOT_WINDOW`]，全网就永远停在 3 秒档——线上实测
    /// 1184 次/小时（≈3.04 秒一次）就是这么来的。
    hot_at: Option<Instant>,
}

impl PeerState {
    fn new(peer: &PeerInfo) -> Self {
        let mut state = Self::from_parts(
            peer.name.clone(),
            peer.virtual_ip.parse().ok(),
            peer.nat_type.clone(),
        );
        state.online = peer.online;
        state
    }

    fn from_parts(name: String, virtual_ip: Option<Ipv4Addr>, nat: String) -> Self {
        Self {
            name,
            virtual_ip,
            connected: false,
            conn_id: None,
            attempts: 0,
            last_try: Instant::now(),
            reported: false,
            online: true,
            nat,
            fails: 0,
            cool_until: None,
            cool_count: 0,
            refused_until: None,
            hot_at: None,
        }
    }

    /// 退避：10s、20s、40s、60s（封顶）。
    fn backoff(&self) -> Duration {
        let exp = self.attempts.saturating_sub(1).min(3);
        Duration::from_secs(10 * (1u64 << exp)).min(Duration::from_secs(60))
    }

    fn cooling(&self, now: Instant) -> bool {
        self.cool_until.is_some_and(|t| now < t)
    }

    /// 刚被对端以「重复连接」拒过，暂时不拨。
    fn refused(&self, now: Instant) -> bool {
        self.refused_until.is_some_and(|t| now < t)
    }

    /// 记一次「对端说这条是多余的」。
    ///
    /// 它不是失败：对端认为旧链路还可用。拨号侧只需要退避一轮，等对端
    /// 自己判死那条，或者等它先动手。
    fn note_refused(&mut self, now: Instant) {
        self.refused_until = Some(now + REFUSED_BACKOFF);
    }

    /// 对端刚上线（或刚恢复）：之前积累的失败、冷却、退避统统作废，立刻重试。
    fn mark_online(&mut self) {
        self.online = true;
        self.attempts = 0;
        self.fails = 0;
        self.cool_until = None;
        self.cool_count = 0;
        self.reported = false;
        self.refused_until = None;
    }

    fn mark_offline(&mut self) {
        self.online = false;
        self.attempts = 0;
        self.fails = 0;
    }

    fn mark_connected(&mut self, conn_id: usize) {
        self.connected = true;
        self.conn_id = Some(conn_id);
        self.online = true;
        self.attempts = 0;
        self.fails = 0;
        self.cool_until = None;
        self.cool_count = 0;
        self.reported = false;
        self.refused_until = None;
    }

    /// 连接关闭回调：只有"关闭的这条就是当前那条"才清状态。
    ///
    /// 返回 false 表示这是上一代连接，已经被新连接接替，什么都不该改。
    /// 两端同时判死各自重拨时，旧连接的 `closed()` 会晚于新连接建立才返回，
    /// 不比对身份就会把刚连上的新连接标成断开，然后会话循环再拨一次。
    fn drop_connection(&mut self, conn_id: usize) -> bool {
        if self.conn_id != Some(conn_id) {
            return false;
        }
        self.connected = false;
        self.conn_id = None;
        // attempts 归零 = 允许立刻重连，不用等退避
        self.attempts = 0;
        self.last_try = Instant::now();
        true
    }

    /// 记一次"对端在线却没打通"。连续失败到阈值就进入冷却。
    ///
    /// `hopeless`：已知两端都是对称 NAT，打洞基本不可能成功，试一次就进入最长冷却。
    fn note_failure(&mut self, now: Instant, hopeless: bool) {
        self.fails += 1;
        let limit = if hopeless {
            1
        } else if self.cool_count == 0 {
            COOL_AFTER_FIRST
        } else {
            COOL_AFTER_REPEAT
        };
        if self.fails >= limit {
            let span = if hopeless {
                COOLDOWN_MAX
            } else {
                cooldown(self.cool_count)
            };
            self.cool_until = Some(now + span);
            self.cool_count = self.cool_count.saturating_add(1);
            self.fails = 0;
            self.attempts = 0;
        }
    }
}

/// 第 n 轮冷却的时长：5 分钟起步，每轮翻倍，封顶 30 分钟。
fn cooldown(round: u32) -> Duration {
    COOLDOWN_BASE
        .saturating_mul(1u32 << round.min(6))
        .min(COOLDOWN_MAX)
}

/// 拨号失败的性质：决定是"对端不在线"还是"在线但没打通"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailKind {
    /// 服务端明确说对端离线 / 不在网络里：不再盲连，等它上线的通知
    Offline,
    /// 其它：撮合失败、没有候选、打洞超时……
    Other,
}

fn error_code(error: &anyhow::Error) -> Option<&str> {
    error.downcast_ref::<SignalError>().map(|e| e.code.as_str())
}

fn fail_kind(error: &anyhow::Error) -> FailKind {
    match error_code(error) {
        Some("target_offline" | "target_not_found") => FailKind::Offline,
        _ => FailKind::Other,
    }
}

/// 是否该主动对这个对端发起一轮拨号。
fn should_dial(
    state: &PeerState,
    my_id: &str,
    peer_id: &str,
    now: Instant,
    forced: bool,
    pre: bool,
) -> bool {
    // 预拨只允许常规拨号方（node_id 小的一侧）发起。
    //
    // 这一条是一致性的硬要求，不是保守：预拨侧走 `dedupe = false`（后到顶替），
    // 而对端看到的是"node_id 大的一侧被拨进来的连接"，仍按选边规则判它输。
    // 两端规则不一致时，双方会各留一条、又各自把对方留的那条关掉 ——
    // 预拨本来要消掉中断，结果反而亲手制造一次中断 + 一轮重拨。
    if pre && my_id >= peer_id {
        return false;
    }
    // 预拨（先建后断）：表里连着也要再拨一条，旧的等新的建成再关
    if state.connected && !pre {
        return false;
    }
    // 刚被对端以「重复连接」拒过：它那边还留着自认为可用的那条，
    // 这时每次来包都重拨只会重复「建好 → 被关」。退避一轮，等它自己判死。
    if state.refused(now) {
        return false;
    }
    if forced {
        // 有包要发 / 链路疑似黑洞：不等退避、不看在线/冷却，但 2 秒内不重复拨同一个对端
        return !(state.attempts > 0
            && now.duration_since(state.last_try) < Duration::from_secs(2));
    }
    // 双方都拨会各建一条连接；固定由 node_id 小的一方发起
    if my_id >= peer_id {
        return false;
    }
    // 已知离线的不盲连（它上线时会有 peer_online 通知）；冷却中的不打扰
    if !state.online || state.cooling(now) {
        return false;
    }
    !(state.attempts > 0 && now.duration_since(state.last_try) < state.backoff())
}

struct ListChange {
    /// 有对端从"不在"变成"在线"：值得马上抢时间连接
    new_online: bool,
}

/// 以服务端返回的成员列表为准更新本地对端表。
///
/// - 列表里没有、又没连着的对端删掉（服务端 10 分钟没心跳就清掉了，客户端留着只会白白拨号）
/// - `online` 以服务端为准；离线→在线时清空失败与冷却
/// - 已连着的对端不因为服务端说它离线就丢，链路本身才是事实
fn apply_peer_list(table: &mut HashMap<String, PeerState>, list: &[PeerInfo]) -> ListChange {
    let mut new_online = false;
    for peer in list {
        match table.get_mut(&peer.node_id) {
            Some(state) => {
                state.name = peer.name.clone();
                if let Ok(ip) = peer.virtual_ip.parse() {
                    state.virtual_ip = Some(ip);
                }
                state.nat = peer.nat_type.clone();
                if peer.online && !state.online {
                    state.mark_online();
                    new_online = true;
                } else if !peer.online && state.online && !state.connected {
                    state.mark_offline();
                }
            }
            None => {
                let state = PeerState::new(peer);
                new_online |= state.online;
                table.insert(peer.node_id.clone(), state);
            }
        }
    }
    let known: HashSet<&str> = list.iter().map(|p| p.node_id.as_str()).collect();
    table.retain(|id, state| state.connected || known.contains(id.as_str()));
    ListChange { new_online }
}

/// 选轮询档位用的输入。
struct PollInputs {
    sleeping: bool,
    /// 还在 [`HOT_WINDOW`] 内
    hot: bool,
    /// 有在线、没在冷却、却没连上的对端
    wanted_unconnected: bool,
    /// 一个对端都还不认识（等人加入）
    alone: bool,
    /// 数据面已经静默 [`IDLE_AFTER`] 以上
    idle: bool,
}

fn poll_interval(i: &PollInputs) -> Duration {
    if i.sleeping {
        // 休眠时只保留最低频的轮询：新节点加入最多晚 60 秒发现
        POLL_COLD
    } else if i.hot {
        POLL_HOT
    } else if i.wanted_unconnected || i.alone {
        POLL_WARM
    } else if i.idle {
        POLL_COLD
    } else {
        POLL_WARM
    }
}

/// 信令连续出错时的轮询退避：10、20、40、80、160、300 秒（封顶）。
fn error_backoff(streak: u32) -> Duration {
    if streak == 0 {
        return Duration::ZERO;
    }
    let secs = 10u64 << (streak - 1).min(5);
    Duration::from_secs(secs.min(300))
}

/// 注册失败后的重试间隔：60 → 120 → 240 → 480 → 600 秒（封顶）。
///
/// 和 [`error_backoff`] 分开：那条管「整个信令都不通」，会连带停掉拨号；
/// 注册失败常常只是这一条路径被拒（DO 短暂 503），事件轮询还在跑、直连还在用，
/// 不该按同一个节奏退。
fn register_retry_gap(fails: u32) -> Duration {
    let exp = fails.saturating_sub(1).min(4);
    Duration::from_secs(60 * (1u64 << exp)).min(Duration::from_secs(600))
}

struct RenewInputs {
    live: usize,
    all_lost: bool,
    /// 在线且没在冷却的对端里最大的连续尝试次数
    worst_streak: u32,
    sleeping: bool,
    since_renew: Duration,
    stun_misses: u32,
    /// 在途的打洞任务数
    punching: usize,
}

struct RenewPlan {
    renew: bool,
    /// 触发了"可能换网/映射失效"的判定：把各对端的退避清零，让它们马上重试
    clear_backoff: bool,
    switch_detected: bool,
}

/// 这一轮该重绑、却被在途打洞拦下了吗？
///
/// `all_lost` 是"原本有直连、这一轮一条不剩"的单轮脉冲：会话循环靠 `had_links`
/// 的跳变识别它，一旦把这个跳变消费掉，下一轮就再也报不出来。所以被推迟时
/// 必须保留，等打洞结束再报。否则换网自愈会退化成等 `worst_streak`（监听侧
/// 永远为 0，因为它不拨号）、`stun_misses` 或 600 秒兜底。
fn renew_deferred(all_lost: bool, punching: usize) -> bool {
    all_lost && punching > 0
}

/// 算下一轮的 `had_links`。
///
/// 正常情况就是"这轮还有活链路吗"；但被在途打洞推迟的那一轮**不能**把
/// `all_lost` 消费掉——它只在一跳为真，清掉之后再也没有第二次，自愈只能退化成
/// 等 3 次拨号失败 / 3 次 STUN 无回应 / 600 秒兜底（监听侧不拨号，
/// `worst_streak` 恒为 0）。所以推迟时保持原值，让下一轮再报一次。
fn next_had_links(
    prev: bool,
    all_lost: bool,
    live: usize,
    sleeping: bool,
    punching: usize,
) -> bool {
    if renew_deferred(all_lost, punching) {
        prev
    } else {
        live > 0 && !sleeping
    }
}

/// 要不要重绑端口 + 重探 STUN。
///
/// **`renew()` 会关闭端点，所有直连一起断**，所以只要还有活链路就绝不能走这条路。
/// 旧版本的 `worst_streak >= 3` 没有这个前提：表里只要有一个关机的对端，
/// 每隔几十秒就会把所有健康直连打断一次。
fn plan_renew(i: &RenewInputs) -> RenewPlan {
    let none = RenewPlan {
        renew: false,
        clear_backoff: false,
        switch_detected: false,
    };
    if i.live > 0 {
        return none;
    }
    // 有打洞在跑：`renew()` 会关端点，把正在打的这条一起关掉；而且它要写锁、
    // 打洞持读锁，双方互等会把会话循环卡住最长一个打洞窗口（监听侧 35 秒）。
    // 推迟没有代价——打洞本身就是"正在尝试恢复连通"，而且 `all_lost` 这种
    // 单轮脉冲会由 [`renew_deferred`] 留到下一轮再报，不会被吞掉。
    if i.punching > 0 {
        return none;
    }
    let trigger = i.all_lost
        || (!i.sleeping && i.worst_streak >= RENEW_AFTER_STREAK)
        || (!i.sleeping && i.stun_misses >= STUN_MISS_RENEW);
    let guarded = i.since_renew < RENEW_MIN;
    RenewPlan {
        renew: i.since_renew >= RENEW_EVERY || (trigger && !guarded),
        clear_backoff: trigger,
        switch_detected: trigger && !guarded,
    }
}

type SharedPeers = Arc<Mutex<HashMap<String, PeerState>>>;

/// 上线的会话。`run()` 一直转到被 `stop()` 或令牌失效。
pub struct Session {
    config: SessionConfig,
    engine: Arc<RwLock<Engine>>,
    mesh: Option<Arc<MeshLinks>>,
    peers: SharedPeers,
    notify: Notify,
    stop: Arc<AtomicBool>,
    /// 正在应答的对端：同一时刻只允许一个 `answer_punch`。
    ///
    /// 服务端可能为同一个对端连着推两条 `punch_request`。两个监听任务会在
    /// 同一个端点上各抢一条连接，后建的那条把先建的顶掉——表现为"连上就断"。
    answers: Arc<std::sync::Mutex<HashMap<String, Arc<Answer>>>>,
    /// 在途的打洞任务数（拨号 + 应答）。
    ///
    /// `renew()` 会关掉端点，正在打的这条会被一起关掉；而且它要写锁、打洞
    /// 要读锁，双方互等会把会话循环卡住最长一个打洞窗口（监听侧 35 秒）。
    /// 所以有打洞在跑就跳过这一轮重绑，下一轮再看。
    punching: Arc<AtomicUsize>,
}

/// 在途打洞的 RAII 计数。drop 时自动减一，panic / 提前 return 都不会漏。
struct PunchGuard(Arc<AtomicUsize>);

impl PunchGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter.clone())
    }
}

impl Drop for PunchGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 一次应答任务的取消开关。
///
/// 对端换了网会带着新候选再发一次 `punch_request`，而旧的应答任务还占着
/// 那个 node_id（最长 35 秒），旧候选已经打不通了。新请求要能把旧的叫停，
/// 而不是被"已经在应答"挡回去。
struct Answer {
    /// 这一轮用的候选，排序后拼成的字符串：用来判断"换网了没有"
    sig: String,
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl Answer {
    fn new(sig: &str) -> Self {
        Self {
            sig: sig.to_string(),
            cancelled: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    fn fire(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// 只给单测用：生产路径靠 [`Self::cancelled`] 等通知。
    #[cfg(test)]
    fn fired(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// 等自己被取消；已经取消过就立即返回。
    async fn cancelled(&self) {
        // 先注册等待者、再检查标志。反过来的话，检查与注册之间来的
        // `notify_waiters` 会丢失，任务就得一直睡到打洞超时。
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.cancelled.load(Ordering::SeqCst) {
            return;
        }
        notified.await;
    }
}

/// 一次"我来应答"的占用。Drop 时释放，保证异常路径也不会把对端永久锁死。
struct AnswerSlot {
    set: Arc<std::sync::Mutex<HashMap<String, Arc<Answer>>>>,
    key: String,
    /// 自己的开关。Drop 时只摘自己那一条——旧任务被取消时，
    /// 表里已经是接手的新任务了，不能把它一起摘掉。
    me: Arc<Answer>,
}

impl AnswerSlot {
    fn cancel_handle(&self) -> Arc<Answer> {
        self.me.clone()
    }
}

impl Drop for AnswerSlot {
    fn drop(&mut self) {
        if let Ok(mut set) = self.set.lock() {
            let mine = set.get(&self.key).is_some_and(|a| Arc::ptr_eq(a, &self.me));
            if mine {
                set.remove(&self.key);
            }
        }
    }
}

/// 抢占某个对端的应答权。
///
/// - 没人在应答：占住。
/// - 已经有人在应答、候选**没变**：返回 None。服务端偶尔会为同一批候选
///   连推两条，重复打一遍只会互相顶掉。
/// - 已经有人在应答、候选**变了**：叫停旧的，自己接手（对端换网了）。
fn claim_answer(
    set: &Arc<std::sync::Mutex<HashMap<String, Arc<Answer>>>>,
    key: &str,
    sig: &str,
) -> Option<AnswerSlot> {
    let mut guard = set.lock().ok()?;
    if let Some(old) = guard.get(key) {
        if old.sig == sig {
            return None;
        }
        old.fire();
        tracing::debug!("[session] 对端 {key} 的候选变了，取消上一次应答");
    }
    let me = Arc::new(Answer::new(sig));
    guard.insert(key.to_string(), me.clone());
    Some(AnswerSlot {
        set: set.clone(),
        key: key.to_string(),
        me,
    })
}

impl Session {
    pub fn new(
        config: SessionConfig,
        engine: Arc<RwLock<Engine>>,
        mesh: Option<Arc<MeshLinks>>,
        notify: Notify,
    ) -> Self {
        let peers = Arc::new(Mutex::new(HashMap::new()));
        Self {
            config,
            engine,
            mesh,
            peers,
            notify,
            stop: Arc::new(AtomicBool::new(false)),
            answers: Arc::new(std::sync::Mutex::new(HashMap::new())),
            punching: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// 用调用方给的停止开关（Android 的「断开」按钮从这里进来）。
    pub fn new_with_stop(
        config: SessionConfig,
        engine: Arc<RwLock<Engine>>,
        mesh: Option<Arc<MeshLinks>>,
        notify: Notify,
        stop: Arc<AtomicBool>,
    ) -> Self {
        let mut session = Self::new(config, engine, mesh, notify);
        session.stop = stop;
        session
    }

    /// 拿一个停止开关：置 true 后循环会在下一轮退出（最多 3 秒）。
    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    /// 当前已建立的直连数。
    pub async fn connected(&self) -> usize {
        self.peers
            .lock()
            .await
            .values()
            .filter(|p| p.connected)
            .count()
    }

    pub async fn run(self) {
        let SessionConfig {
            client,
            identity,
            node_id,
            name,
            net,
            wanted_ip,
            idle_timeout,
            peers: initial,
            ws_mode,
        } = self.config;

        {
            let mut table = self.peers.lock().await;
            for peer in &initial {
                table.insert(peer.node_id.clone(), PeerState::new(peer));
            }
        }

        let mut cursor: i64 = 0;

        // 事件源：WebSocket 长连接或轮询，两者产出的 Event 完全同构。
        // `ws_run` 为 Some 表示此刻用长连接，None 表示轮询——断路器、休眠、
        // 探测重试都只改这一个状态，下游的事件处理不分叉。
        let mut ws_run: Option<WsRun> = None;
        // 断路器退回轮询后，到点再试长连接
        let mut ws_retry_at: Option<Instant> = None;
        // 窗口内的失败时刻（连上就清空）
        let mut ws_failed: Vec<Instant> = Vec::new();
        // 退回轮询后的探测间隔：每失败一次翻倍，最多 1 小时。
        // 旧服务端（没有 DO）上这是每天 20 多次 501，而不是每 5 分钟一次。
        let mut ws_retry_delay = WS_RETRY;
        // "服务端没有 DO"只提示一次，之后每轮探测失败不再刷屏
        let mut ws_unsupported_notified = false;
        // 长连接当前是否连着。只用来把"首次断开 / 恢复"打成 info：
        // 反复重连时每次都打会把日志淹掉，但完全静默会让故障变成黑盒。
        let mut ws_up = false;
        // 休眠起始时刻：满 60 秒断长连接
        let mut sleeping_since: Option<Instant> = None;

        if ws_mode.wants_ws() {
            ws_run = Some(start_ws(&client, &identity, cursor));
            self.notify.say(match ws_mode {
                WsMode::Always => "· 信令走 WebSocket 长连接（强制，连不上会一直重试）",
                _ => "· 优先用 WebSocket 长连接；不可用时自动退回轮询",
            });
        }

        let mut last_register = Instant::now();
        let mut last_renew = Instant::now();
        let mut last_error = String::new();
        // 信令连续出错的轮数：用来退避轮询、暂停拨号与注册
        let mut err_streak: u32 = 0;
        // 注册连续失败次数：单独记，不并进 `err_streak`。
        //
        // 两者语义不同：`err_streak` 管「整个信令都不通」（它会让主循环停掉拨号和
        // 注册），而注册失败可能只是这一条路径被拒（比如 DO 短暂 503），事件轮询
        // 还是通的。并进 `err_streak` 会让本来能用的直连被无谓地停掉。
        //
        // 以前这里完全没有计数：失败只打一条 debug，然后把 `last_register` 拨回
        // 60 秒前重试——DO 持续抛错时就是每 60 秒一次、无限打、还不告诉用户。
        let mut register_fails: u32 = 0;
        // 高频轮询窗口：只有刚发生了值得抢时间的事才打开
        let mut hot_until = Instant::now() + HOT_WINDOW;
        // 上一轮的直连数：变少了说明链路刚断，要抢时间重连
        let mut last_live: usize = 0;
        let mut seen_generation = self.engine.read().await.stun_generation();

        // TUN 收到"目标没连上"的包时会往这里塞一个虚拟地址：
        // 立刻针对这个对端拨号，不用等下一轮定时器
        let (wake_tx, mut wake_rx) = tokio::sync::mpsc::channel::<WakeReq>(16);
        if let Some(mesh) = self.mesh.as_ref() {
            mesh.set_wake(wake_tx).await;
            // 数据面判定直连失效时（A 方案），要能直接告诉用户一句
            let notify = self.notify.clone();
            mesh.set_notice(move |message| notify.say(message));
        }
        let mut forced: Option<WakeReq> = None;
        // 空闲断链之后进入休眠：不主动拨号、也不高频轮询，等 TUN 里有包再来叫醒
        let mut sleeping = false;
        // 上一轮是否有直连：用来识别"原本连着、现在全断了"（多半是换网）
        let mut had_links = false;
        // select 用来唤醒循环的那条 WS 消息，下一轮开头必须先处理掉
        let mut ws_early: Option<WsFeed> = None;
        // 下一次注册要不要请求服务端强制广播 peer_online。
        // 只在换网重报时置位，注册成功后才清——失败时保留，否则换网
        // 那次重报丢了，对端的冷却要等自然到期才解除。
        let mut announce_next = false;

        while !self.stop.load(Ordering::Relaxed) {
            // 本轮是否需要马上重新登记（事件、STUN 观测都可能置位）
            let mut need_register = false;

            // 0) 到点就（重新）试长连接：断路器退避结束、或者休眠被唤醒。
            //    休眠期间不重连——刚为省电断开的连接不能立刻又建回来。
            if ws_run.is_none() && ws_mode.wants_ws() && !sleeping {
                let due = ws_retry_at.is_none_or(|t| Instant::now() >= t);
                if due {
                    // 从 cursor 续上：断线期间攒的事件由服务端按 since 补发一次
                    ws_run = Some(start_ws(&client, &identity, cursor));
                    ws_retry_at = None;
                }
            }

            // 1) 取事件：对端请求撮合时，服务端会往这里塞 punch_request；
            //    对端上线 / 换地址时会塞 peer_online 广播。
            //    WS 模式下这些事件是推来的，主循环只负责把队列掏空。
            let mut ws_failure: Option<String> = None;
            // 服务端明说没有 DO：一次就降级，不用攒失败次数
            let mut ws_unsupported = false;
            let fetched: Result<Vec<Event>, anyhow::Error> = match ws_run.as_mut() {
                Some(run) => {
                    // 上一轮用来唤醒循环的那条也要一起处理（见 Wake::Ws 的注释）
                    let mut items: Vec<WsFeed> = ws_early.take().into_iter().collect();
                    while let Ok(item) = run.rx.try_recv() {
                        items.push(item);
                    }

                    let mut batch = Vec::new();
                    for item in items {
                        match item {
                            WsFeed::Event(event) => batch.push(event),
                            WsFeed::Online => {
                                if !ws_up {
                                    ws_up = true;
                                    tracing::info!("[session] 信令长连接已建立");
                                }
                                ws_failed.clear();
                                // 连上了就把探测间隔复位，下次断了还从 5 分钟起
                                ws_retry_delay = WS_RETRY;
                            }
                            WsFeed::Kick(reason) => {
                                self.notify.say(&format!(
                                    "⚠ {reason}（本节点已被移出这个网络，无法继续）"
                                ));
                                return;
                            }
                            WsFeed::Closed { code, reason } => {
                                ws_failure = Some(format!("连接被关闭 code={code}"));
                                if ws_up {
                                    ws_up = false;
                                    tracing::info!(
                                        "[session] 信令长连接断开（code={code} {reason}），后台自动重连"
                                    );
                                } else {
                                    tracing::debug!("[session] WS 关闭 code={code} {reason}");
                                }
                            }
                            WsFeed::Down(message) => {
                                ws_failure = Some(message.clone());
                                if ws_up {
                                    ws_up = false;
                                    tracing::info!(
                                        "[session] 信令长连接断开：{message}，后台自动重连"
                                    );
                                } else {
                                    tracing::debug!("[session] WS 断开：{message}");
                                }
                            }
                            WsFeed::Unsupported(message) => {
                                ws_unsupported = true;
                                ws_failure = Some(message.clone());
                                ws_up = false;
                            }
                            WsFeed::Fatal(message) => {
                                // 令牌被换掉 / 网络被删：和轮询模式的处理保持一致
                                self.notify.say(&format!("⚠ 加入令牌被拒绝：{message}"));
                                self.notify.say(
                                    "  现有直连还能用，但新节点连不上来了。重新加入：qp2p join <新令牌>",
                                );
                                return;
                            }
                            WsFeed::Superseded => {
                                // 另一条连接用了同一个身份：继续跑只会两边互相踢
                                self.notify.say(
                                    "⚠ 这个节点身份被另一条连接接管了（多半是另一台设备用了同一份配置）",
                                );
                                self.notify
                                    .say("  已停止重连。要在这台设备上用，先关掉另一台。");
                                return;
                            }
                        }
                    }
                    Ok(batch)
                }
                None => client.events(&identity, cursor).await.map(|reply| {
                    cursor = reply.cursor;
                    reply.events
                }),
            };

            match fetched {
                Ok(events) => {
                    for event in events {
                        // WS 模式下 cursor 靠事件自带 seq 推进，重连时当 since 用
                        if event.seq > cursor {
                            cursor = event.seq;
                        }
                        match event.kind.as_str() {
                            "punch_request" => {
                                let Some(from) = event.str("from").and_then(NodeId::parse) else {
                                    continue;
                                };
                                let addrs: Vec<SocketAddr> = event
                                    .strings("candidates")
                                    .iter()
                                    .filter_map(|c| c.parse().ok())
                                    .collect();
                                // 2.2 起的 Worker 直接给虚拟地址；更早的版本没有这个字段，
                                // 用和 Worker 一致的推导算法兜底
                                let ip = event
                                    .str("virtual_ip")
                                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                                    .or_else(|| {
                                        net.map(|cidr| {
                                            crate::identity::derive_virtual_ip(
                                                &from,
                                                cidr.base,
                                                cidr.prefix,
                                                0,
                                            )
                                        })
                                    });
                                let label =
                                    event.str("from_name").unwrap_or("未知节点").to_string();
                                // 对方马上要打进来：这段时间要尽快应答后续事件
                                hot_until = Instant::now() + HOT_WINDOW;

                                let engine = self.engine.clone();
                                let peers = self.peers.clone();
                                let mesh = self.mesh.clone();
                                let notify = self.notify.clone();
                                let answers = self.answers.clone();
                                let punching = self.punching.clone();
                                let my_id = node_id.to_string();
                                let key = from.to_string();
                                // 候选签名：同一批候选的重复请求要跳过，
                                // 换网后的新候选要能把旧应答叫停。
                                let sig = {
                                    let mut v = addrs.clone();
                                    v.sort();
                                    v.iter()
                                        .map(|a| a.to_string())
                                        .collect::<Vec<_>>()
                                        .join(",")
                                };
                                tokio::spawn(async move {
                                    let Some(slot) = claim_answer(&answers, &key, &sig) else {
                                        tracing::debug!(
                                            "[session] 已经在应答 {key}（候选未变），跳过重复的 punch_request"
                                        );
                                        return;
                                    };
                                    // 新请求会 fire 旧槽位：旧任务在打洞窗口里醒来，
                                    // 把端点让给新候选，而不是占着 node_id 空转 35 秒。
                                    // 取消只覆盖打洞本身，`on_connected` 一旦开始就不可取消。
                                    answer_punch(
                                        engine,
                                        peers,
                                        mesh,
                                        notify,
                                        punching,
                                        my_id,
                                        from,
                                        label,
                                        ip,
                                        addrs,
                                        slot.cancel_handle(),
                                    )
                                    .await;
                                });
                            }
                            "peer_online" => {
                                let Some(id) = event.str("node_id") else {
                                    continue;
                                };
                                if id == node_id.as_str() {
                                    continue;
                                }
                                let ip = event.str("virtual_ip").and_then(|s| s.parse().ok());
                                let label = event.str("name").unwrap_or("").to_string();
                                let nat = event.str("nat_type").unwrap_or("").to_string();
                                let mut table = self.peers.lock().await;
                                let mut wake = false;
                                match table.get_mut(id) {
                                    Some(state) => {
                                        // 先看它原来是离线还是在线的：只有「真的从离线回来」
                                        // 才值得清退避、把轮询拉到 HOT。一台端口频繁变化的
                                        // 设备每 3 秒重连一次就广播一次，以前每次都 mark_online
                                        // 会把这个对端的 attempts/fails/冷却永远清零，等于
                                        // 无限快速重拨；同时每次都续 HOT，全网退不出 3 秒档。
                                        let was_online = state.online;
                                        if !label.is_empty() {
                                            state.name = label;
                                        }
                                        if ip.is_some() {
                                            state.virtual_ip = ip;
                                        }
                                        state.nat = nat;
                                        if !was_online {
                                            state.mark_online();
                                            state.hot_at = Some(Instant::now());
                                            wake = true;
                                        } else if state
                                            .hot_at
                                            .is_none_or(|t| t.elapsed() >= ONLINE_EVT_GAP)
                                        {
                                            // 兜底：同一对端这么久没让我们抢过时间了，
                                            // 就再给一次 HOT 窗口，防止长期停在 WARM。
                                            //
                                            // 顺手把这段时间攒的失败与冷却清掉：服务端已经把
                                            // 重复广播按 60 秒节流，能走到这里说明它是**隔了一阵
                                            // 又主动报了一次到**（多半换了端口）。不清的话，
                                            // 一台反复换端口的设备会一直卡在 5 分钟冷却里，
                                            // 只能等冷却自然到期。这里最多 5 分钟清一次，
                                            // 不会退化成「每次广播都无限重拨」。
                                            state.attempts = 0;
                                            state.fails = 0;
                                            state.cool_until = None;
                                            state.refused_until = None;
                                            state.reported = false;
                                            state.hot_at = Some(Instant::now());
                                            wake = true;
                                        }
                                    }
                                    None => {
                                        // 新认识的对端：一定是第一次上线
                                        let mut state = PeerState::from_parts(label, ip, nat);
                                        state.hot_at = Some(Instant::now());
                                        table.insert(id.to_string(), state);
                                        wake = true;
                                    }
                                }
                                drop(table);
                                if wake {
                                    // 它马上会来连我，或者我这一轮就能去连它
                                    hot_until = Instant::now() + HOT_WINDOW;
                                }
                            }
                            _ => {}
                        }
                    }
                    if err_streak >= 2 {
                        // 信令断了一阵子：期间的 peer_online 可能已经被服务端清掉，补一次全量同步
                        need_register = true;
                    }
                    if !last_error.is_empty() {
                        self.notify.say("· 信令已恢复");
                        last_error.clear();
                    }
                    err_streak = 0;
                }
                Err(e) => {
                    // 令牌被换掉 / 网络被删：再轮询也没有意义
                    if token_rejected(&e) {
                        self.notify.say("⚠ 加入令牌已失效（网络被删除，或管理员换了准入密码）。现有直连还能用，但新节点连不上来了。");
                        return;
                    }
                    if error_code(&e) == Some("unknown_node") {
                        // 服务端已经把本节点清掉了（睡眠 / 离线超过 10 分钟）：
                        // 马上重新登记。这不是信令故障，不进退避。
                        need_register = true;
                    } else {
                        err_streak = err_streak.saturating_add(1);
                        // 只在不重复的时候喊一声
                        let text = format!("{e:#}");
                        if text != last_error {
                            self.notify.say(&format!("⚠ 拉取事件失败：{text}"));
                            last_error = text;
                        }
                    }
                }
            }

            // 1.2) 断路器：长连接连着失败够次数就退回轮询，过一阵再探
            if let Some(reason) = ws_failure {
                ws_failed.push(Instant::now());
                ws_failed.retain(|t| t.elapsed() < WS_FAIL_WINDOW);
                let must_poll = should_fall_back(ws_mode, ws_unsupported, ws_failed.len());
                if must_poll {
                    if ws_unsupported && !ws_unsupported_notified {
                        ws_unsupported_notified = true;
                        self.notify.say(&format!(
                            "· 服务端没有 Durable Object（{reason}），本次只能用轮询；之后每隔一段时间再探一次"
                        ));
                    } else if !ws_unsupported {
                        self.notify.say(&format!(
                            "⚠ 长连接连续失败（{reason}），改用轮询，{} 分钟后再试",
                            ws_retry_delay.as_secs() / 60
                        ));
                    }
                    // drop 会 abort 后台任务，别让它在轮询期间继续重连
                    ws_run = None;
                    ws_early = None;
                    // 轮询期间没有长连接；不置位的话下次超时恢复时不会打"已建立"
                    ws_up = false;
                    ws_retry_at = Some(Instant::now() + ws_retry_delay);
                    ws_retry_delay = (ws_retry_delay * 2).min(Duration::from_secs(3600));
                    ws_failed.clear();
                    // 断开期间的事件可能已被服务端清理（5 分钟 TTL），补一次全量同步
                    need_register = true;
                }
            }

            // 1.5) 把"链路上其实已经没了"的对端标回未连接：
            // 否则全连上之后会一直停在冷却档，断了也发现不了
            if let Some(mesh) = self.mesh.as_ref() {
                let alive = mesh.peer_ips().await;
                let mut table = self.peers.lock().await;
                for state in table.values_mut() {
                    if state.connected && state.virtual_ip.is_none_or(|ip| !alive.contains(&ip)) {
                        state.connected = false;
                        state.conn_id = None;
                        state.attempts = 0;
                    }
                }
            }

            // 1.6) 直连数变化 + 周期 STUN 保活
            let live_now = {
                let table = self.peers.lock().await;
                table.values().filter(|p| p.connected).count()
            };
            if live_now < last_live && !sleeping {
                // 链路刚断：对端多半马上会重拨，这段时间要快
                hot_until = Instant::now() + HOT_WINDOW;
            }
            last_live = live_now;
            {
                let engine = self.engine.read().await;
                // 有直连时 QUIC 自己的 keepalive 在刷新映射，不必让射频多醒一次
                engine.stun_set_active(live_now == 0 && !sleeping);
                let generation = engine.stun_generation();
                if generation != seen_generation {
                    seen_generation = generation;
                    need_register = true;
                    hot_until = Instant::now() + HOT_WINDOW;
                    tracing::info!("[session] 公网映射变化，重新登记");
                }
            }

            // 2) 主动发起：node_id 小的一方负责拨号，避免两边同时重复建连
            if sleeping {
                // 休眠中不主动连，否则刚断开又立刻拨回去，空闲断链毫无意义
                if forced.is_some() {
                    sleeping = false;
                    hot_until = Instant::now() + HOT_WINDOW;
                }
            }
            // 信令不通时撮合必然失败，别白白打请求、耗电
            if !sleeping && err_streak < 2 {
                let my_symmetric = {
                    let engine = self.engine.read().await;
                    engine.upnp().is_none() && engine.nat_kind() == NatKind::Symmetric
                };
                dial_round(
                    &client,
                    &identity,
                    &node_id,
                    &self.engine,
                    &self.peers,
                    &self.mesh,
                    &self.notify,
                    &self.punching,
                    forced.take(),
                    my_symmetric,
                )
                .await;
            }

            // 2.5) 换网检测：原本有直连、现在一条不剩，或没有直连时连续拨号失败 / STUN 无回应
            //      → 立刻重绑端口 + 重探 STUN，紧接着用新候选注册。
            //      这是"换网后最坏等 10 分钟"的解药：谁换了网，谁自己马上重报。
            let (live, worst_streak) = {
                let table = self.peers.lock().await;
                let now = Instant::now();
                (
                    table.values().filter(|p| p.connected).count(),
                    table
                        .values()
                        .filter(|p| p.online && !p.cooling(now))
                        .map(|p| p.attempts)
                        .max()
                        .unwrap_or(0),
                )
            };
            // 空闲休眠造成的断开是有意的，不能当成换网去重绑端口
            let all_lost = !sleeping && had_links && live == 0;
            let punching = self.punching.load(Ordering::Relaxed);
            had_links = next_had_links(had_links, all_lost, live, sleeping, punching);
            let stun_misses = self.engine.read().await.stun_misses();
            let plan = plan_renew(&RenewInputs {
                live,
                all_lost,
                worst_streak,
                sleeping,
                since_renew: last_renew.elapsed(),
                stun_misses,
                punching,
            });
            let mut force_register = need_register;
            if plan.clear_backoff {
                // 先清退避：不清的话每轮都会判定"连续失败"，把注册打成连发
                for state in self.peers.lock().await.values_mut() {
                    state.attempts = 0;
                }
            }
            if plan.renew {
                let mut guard = self.engine.write().await;
                // 排队等锁期间可能刚有一条直连 attach 上来（打洞任务先释放了
                // 读锁）。这时重绑会把刚建好的连接一起关掉，两端都看到
                // `ApplicationClosed("renew")`——而这次重绑本来就是"一条都
                // 没有"才发起的，既然有了就不必了。
                let attached = match self.mesh.as_ref() {
                    Some(mesh) => mesh.peer_count().await,
                    None => 0,
                };
                if attached > 0 {
                    tracing::info!(
                        "[session] 跳过刷新端点：等锁期间已有 {attached} 条直连，重绑会打断它们"
                    );
                } else {
                    last_renew = Instant::now();
                    let renewed = guard.renew().await;
                    // 下面要读 generation，先把写锁放掉，否则自己把自己锁死
                    drop(guard);
                    match renewed {
                        Ok(()) => {
                            tracing::info!("[session] 端点已刷新（换网或长时间不通）");
                            if plan.switch_detected {
                                self.notify
                                    .say("· 网络可能变了：已重新探测公网地址，正在重报");
                                // 新网络的映射可能和旧的一模一样（端口保留型 NAT），
                                // 候选没变服务端就不会广播；而对端很可能已经因为
                                // 「在线却打不通」进了冷却，必须让它收到一次上线通知。
                                announce_next = true;
                            }
                            // 换了端口就必须立刻上报，否则对端还拿着旧地址打空炮
                            force_register = true;
                            hot_until = Instant::now() + HOT_WINDOW;
                            // renew 之后 generation 会变，这里先对齐，免得下一轮重复登记
                            seen_generation = self.engine.read().await.stun_generation();
                        }
                        Err(e) => {
                            tracing::debug!("[session] 端点刷新失败: {e:#}");
                            // 没换成就没必要强制登记；定时登记照旧
                            force_register = need_register;
                        }
                    }
                }
            }

            // 3) 重新注册：兜底定时，或候选地址变了要马上让对端知道。
            //    长连接在跑时隔四倍：事件是推来的，注册只是防漏的安全网。
            let register_every = if ws_run.is_some() {
                REGISTER_EVERY_WS
            } else {
                REGISTER_EVERY
            };
            // 连续失败时按 60→120→240→480→600 秒退避；成功一次就清零。
            // `force_register`（候选变了、公网映射变了、断路器补报）不受退避限制：
            // 那些是「不报就会让对端一直打空炮」的情况，宁可多打一次。但失败之后
            // 强制也至少隔 10 秒——否则「事件每轮都触发强制」就等于把退避绕过去了。
            let register_gap = if register_fails == 0 {
                register_every
            } else {
                register_retry_gap(register_fails).min(register_every)
            };
            let force_due = force_register
                && (register_fails == 0 || last_register.elapsed() >= Duration::from_secs(10));
            if (force_due || last_register.elapsed() >= register_gap) && err_streak < 2 {
                last_register = Instant::now();
                let (candidates, fp, nat) = {
                    let engine = self.engine.read().await;
                    (
                        candidate_strings(&engine),
                        engine.tls_fp(),
                        nat_type(&engine),
                    )
                };
                match client
                    .register(
                        &identity,
                        &name,
                        &fp,
                        &candidates,
                        nat,
                        wanted_ip,
                        announce_next,
                    )
                    .await
                {
                    Ok(reply) => {
                        // 服务端默默丢掉的候选在这里可见：CGNAT 的 STUN 映射和
                        // HTTP 出口 IP 不一致时，用户以前只会看到"连不上"。
                        if !reply.dropped_candidates.is_empty() {
                            tracing::warn!(
                                "[session] 服务端丢弃了 {} 个候选：{}（常见原因：出口 IP 与 STUN 映射不一致）",
                                reply.dropped_candidates.len(),
                                reply.dropped_candidates.join(", ")
                            );
                        }
                        if register_fails > 0 {
                            register_fails = 0;
                            tracing::info!("[session] 登记已恢复");
                        }
                        // 送出去了才清：失败时保留，下一轮继续带
                        announce_next = false;
                        let mut table = self.peers.lock().await;
                        if apply_peer_list(&mut table, &reply.peers).new_online {
                            hot_until = Instant::now() + HOT_WINDOW;
                        }
                    }
                    Err(e) => {
                        // 令牌被换掉 / 网络被删：再重试一万次也没用，但也不能像
                        // 事件轮询那样直接 return——现有直连还能用，只是新节点
                        // 连不上来了。提示一次，之后照常按退避重试（用户拿到新
                        // 令牌后要能自动恢复）。
                        if token_rejected(&e) {
                            let text = format!("⚠ 登记被服务端拒绝（{e:#}）：可能网络已被删除或换了准入密码。现有直连还能用，但新节点连不上来。");
                            if text != last_error {
                                self.notify.say(&text);
                                last_error = text;
                            }
                        }
                        register_fails = register_fails.saturating_add(1);
                        let gap = register_retry_gap(register_fails);
                        let text = format!("{e:#}");
                        tracing::debug!(
                            "[session] 刷新注册失败（第 {} 次，{} 秒后重试）: {text}",
                            register_fails,
                            gap.as_secs()
                        );
                        // 第一次失败和「退避档位变大」时各提示一次，不每分钟刷屏。
                        // 一直不提示的话，DO 持续抛错时用户只会看到「连不上」。
                        let prev = if register_fails > 1 {
                            register_retry_gap(register_fails - 1)
                        } else {
                            Duration::ZERO
                        };
                        if (register_fails == 1 || gap != prev) && !token_rejected(&e) {
                            self.notify.say(&format!(
                                "⚠ 刷新登记失败：{text}（{} 秒后重试）",
                                gap.as_secs()
                            ));
                        }
                        // 退避由 register_gap 决定，这里只把计时基准拨到「现在」，
                        // 让下一轮从 0 开始等。以前是拨回 register_every-60 秒，
                        // 等于固定 60 秒一次，退避形同虚设。
                        last_register = Instant::now();
                    }
                }
            }

            // 5) 空闲断链（可选）：移动端省电，桌面默认关
            if let (Some(mesh), Some(timeout)) = (self.mesh.as_ref(), idle_timeout) {
                let dropped = mesh.drop_all_idle(timeout).await;
                if dropped > 0 {
                    let mut table = self.peers.lock().await;
                    for state in table.values_mut() {
                        state.connected = false;
                        state.conn_id = None;
                        state.attempts = 0;
                    }
                    sleeping = true;
                    self.notify.say(&format!(
                        "· 空闲 {}s，断开 {dropped} 条直连（有流量会自动重连）",
                        timeout.as_secs()
                    ));
                }
            }

            // 5.5) 休眠联动：进入休眠满 60 秒就断长连接，省电也省服务端 socket。
            //      不设 ws_retry_at，所以一有流量唤醒就会立刻接回来。
            if sleeping {
                match sleeping_since {
                    Some(t) if t.elapsed() >= WS_SLEEP_AFTER && ws_run.is_some() => {
                        ws_run = None;
                        ws_early = None;
                        ws_up = false;
                        tracing::info!(
                            "[session] 空闲满 {} 秒，断开信令长连接（有流量会自动重连）",
                            WS_SLEEP_AFTER.as_secs()
                        );
                    }
                    None => sleeping_since = Some(Instant::now()),
                    _ => {}
                }
            } else {
                sleeping_since = None;
            }

            // 6) 等下一轮：按"现在有没有值得抢时间的事"选档位；TUN 来了包就立刻醒
            let interval = {
                let now = Instant::now();
                let (wanted_unconnected, alone) = {
                    let table = self.peers.lock().await;
                    (
                        table
                            .values()
                            .any(|p| !p.connected && p.online && !p.cooling(now)),
                        table.is_empty(),
                    )
                };
                let idle = self.mesh.as_ref().map(|m| m.idle_for()).unwrap_or_default();
                poll_interval(&PollInputs {
                    sleeping,
                    hot: now < hot_until,
                    wanted_unconnected,
                    alone,
                    idle: idle >= IDLE_AFTER,
                })
                // 信令出错时只会更慢，不会更快
                .max(error_backoff(err_streak))
            };
            // 长连接在跑时事件会主动叫醒循环，定时器只当兜底（扫描链路、重注册）
            let wake = match ws_run.as_mut() {
                Some(run) => {
                    tokio::select! {
                        _ = tokio::time::sleep(interval) => Wake::Tick,
                        Some(req) = wake_rx.recv() => Wake::Tun(req),
                        item = run.rx.recv() => match item {
                            Some(item) => Wake::Ws(item),
                            None => Wake::WsDead,
                        },
                    }
                }
                None => {
                    tokio::select! {
                        _ = tokio::time::sleep(interval) => Wake::Tick,
                        Some(req) = wake_rx.recv() => Wake::Tun(req),
                    }
                }
            };
            match wake {
                Wake::Tick => {}
                Wake::Ws(item) => ws_early = Some(item),
                Wake::WsDead => {
                    // 后台任务彻底退出了（panic / 被 abort）。不清掉的话主循环会
                    // 永远等一个再也不会来的事件：既不收事件，也不重连。
                    tracing::warn!("[session] 长连接任务已退出，5 秒后重建");
                    ws_run = None;
                    ws_early = None;
                    ws_retry_at = Some(Instant::now() + Duration::from_secs(5));
                }
                Wake::Tun(req) => {
                    // **不要排空通道**。每个对端的上游已经有节流：普通唤醒 3 秒、
                    // 预拨 30 秒、判死重建只触发一次，所以这里不会被打成连发。
                    // 反过来，一次 `reap_unhealthy` 可能给多个对端都发预拨，
                    // 排空会把除最后一个之外全丢掉——而那些对端的 30 秒冷却
                    // 已经记上了，等于它们的先建后断被静默跳过。
                    let mut req = req;
                    // 上一轮还没被消费的预拨标记只对同一个对端有效：
                    // `forced` 可能因为信令连错、休眠而多留一轮。
                    if let Some(f) = forced {
                        if f.pre && f.ip == req.ip {
                            req.pre = true;
                        }
                    }
                    forced = Some(req);
                    hot_until = Instant::now() + HOT_WINDOW;
                    // 休眠里断开的长连接：一有流量就立刻接回来
                    ws_retry_at = None;
                }
            }
        }

        self.notify.say("· 会话已停止");
    }
}

/// 对端请求撮合：我们作为 listener 守着，等它打进来。
#[allow(clippy::too_many_arguments)]
async fn answer_punch(
    engine: Arc<RwLock<Engine>>,
    peers: SharedPeers,
    mesh: Option<Arc<MeshLinks>>,
    notify: Notify,
    punching: Arc<AtomicUsize>,
    my_id: String,
    from: NodeId,
    label: String,
    ip: Option<Ipv4Addr>,
    addrs: Vec<SocketAddr>,
    cancel: Arc<Answer>,
) {
    if addrs.is_empty() {
        return;
    }
    let (connected, known_ip) = {
        let mut table = peers.lock().await;
        let state = table
            .entry(from.to_string())
            .or_insert_with(|| PeerState::from_parts(label.clone(), ip, String::new()));
        if ip.is_some() {
            state.virtual_ip = ip;
        }
        (state.connected, state.virtual_ip)
    };
    if connected {
        // 表里说"连着"也照办，两种情形都必须应答：
        // - 本机已经把那条直连摘掉了（判死过就摘表 + 关连接），对端正等着；
        // - 对端在做**预拨**（它那边怀疑黑洞，先建一条新的）。拒绝应答等于让
        //   先建后断永远失败——单向黑洞时，发现问题的是它那一侧。
        //
        // 多建出来的重复连接由 `attach` 收口：预拨带 `dedupe=false`，后到顶替；
        // 正常重拨按 id 规则只留一条，不会来回抖。
        let alive = match (mesh.as_ref(), known_ip) {
            (Some(mesh), Some(ip)) => mesh.contains(ip).await,
            _ => false,
        };
        if alive {
            tracing::debug!("[session] {label} 已连着还要重打洞，按先建后断处理");
        } else {
            tracing::info!("[session] {label} 请求重新打洞（本机已摘掉那条直连），照它说的办");
        }
    }

    // 从这里到函数结束都算"在途打洞"：`on_connected` 里的 attach 也要在
    // 计数内，否则 renew 可能在 attach 前拿到写锁，把刚建好的连接关掉。
    let _punching = PunchGuard::enter(&punching);

    let result = {
        // 取消只包住打洞窗口：`on_connected` 半路被丢弃会留下"表里连着、mesh 里
        // 没有"（或者 attach 了却没挂 closed 监视）的半截状态，还得靠下一轮对账兜。
        tokio::select! {
            result = async {
                let engine = engine.read().await;
                engine
                    .punch_as(
                        &addrs,
                        Role::Listener,
                        Engine::attempt_timeout(Role::Listener),
                        Some(from.clone()),
                    )
                    .await
            } => result,
            _ = cancel.cancelled() => {
                tracing::debug!("[session] {label} 换了新候选，放弃上一次应答");
                return;
            }
        }
    };

    match result {
        // 这条是对端拨进来的，不是本机预拨：选边照常参与
        Ok(punched) => {
            on_connected(
                &peers, &mesh, &notify, &my_id, from, label, ip, punched, false,
            )
            .await
        }
        Err(e) => tracing::debug!("[session] 应答 {label} 的打洞失败: {e}"),
    }
}

/// 主动拨号：只对"我该发起"且没连上的成员执行。
#[allow(clippy::too_many_arguments)]
async fn dial_round(
    client: &SignalClient,
    identity: &Identity,
    node_id: &NodeId,
    engine: &Arc<RwLock<Engine>>,
    peers: &SharedPeers,
    mesh: &Option<Arc<MeshLinks>>,
    notify: &Notify,
    punching: &Arc<AtomicUsize>,
    force: Option<WakeReq>,
    my_symmetric: bool,
) {
    let pre = force.is_some_and(|f| f.pre);
    let targets: Vec<(String, String, bool)> = {
        let mut table = peers.lock().await;
        let now = Instant::now();
        let mut out = Vec::new();
        for (id, state) in table.iter_mut() {
            let forced = force.is_some_and(|f| Some(f.ip) == state.virtual_ip);
            if force.is_some() && !forced {
                continue;
            }
            if !should_dial(state, node_id.as_str(), id, now, forced, pre) {
                // 预拨被拒最常见的原因就是"我不是 node_id 小的一侧"。
                // 不解释一句的话，日志里只有 tun 那边的"先拨一条新的试试"，
                // 后面什么都没有，看起来像预拨坏了。
                if pre && state.connected && node_id.as_str() >= id.as_str() {
                    tracing::debug!(
                        "[session] {id} 疑似黑洞，但预拨只由 node_id 小的一侧发起，等对端动手"
                    );
                }
                continue;
            }
            state.attempts += 1;
            state.last_try = now;
            // 两端都是对称 NAT：打洞几乎不可能成功，失败一次就进入最长冷却
            let hopeless = my_symmetric && state.nat == "symmetric";
            out.push((id.clone(), state.name.clone(), hopeless));
        }
        out
    };

    let my_id = node_id.to_string();
    for (target_id, label, hopeless) in targets {
        let Some(target) = NodeId::parse(&target_id) else {
            continue;
        };
        let client = client.clone();
        let identity = identity.clone();
        let engine = engine.clone();
        let peers = peers.clone();
        let mesh = mesh.clone();
        let notify = notify.clone();
        let punching = punching.clone();
        let my_id = my_id.clone();

        // 每个对端一个任务：撮合是 HTTP，打洞要几十秒，串行会把整轮拖长
        tokio::spawn(async move {
            let reply = match client.connect(&identity, &target).await {
                Ok(reply) => reply,
                Err(e) => {
                    let kind = fail_kind(&e);
                    report_failure(
                        &peers,
                        &notify,
                        &target_id,
                        &label,
                        &format!("{e}"),
                        kind,
                        hopeless,
                        pre,
                    )
                    .await;
                    return;
                }
            };
            let addrs = reply.socket_addrs();
            if addrs.is_empty() {
                report_failure(
                    &peers,
                    &notify,
                    &target_id,
                    &label,
                    "对端没有可用地址",
                    FailKind::Other,
                    hopeless,
                    pre,
                )
                .await;
                return;
            }
            let ip = reply.target_virtual_ip.parse::<Ipv4Addr>().ok();

            // 从这里到任务结束都算"在途打洞"，`on_connected` 的 attach 也在内
            let _punching = PunchGuard::enter(&punching);

            let result = {
                let engine = engine.read().await;
                engine
                    .punch_as(
                        &addrs,
                        Role::Dialer,
                        Engine::attempt_timeout(Role::Dialer),
                        Some(target.clone()),
                    )
                    .await
            };

            match result {
                Ok(punched) => {
                    on_connected(
                        &peers, &mesh, &notify, &my_id, target, label, ip, punched, pre,
                    )
                    .await
                }
                Err(e) => {
                    report_failure(
                        &peers,
                        &notify,
                        &target_id,
                        &label,
                        &format!("{e}"),
                        FailKind::Other,
                        hopeless,
                        pre,
                    )
                    .await;
                }
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn on_connected(
    peers: &SharedPeers,
    mesh: &Option<Arc<MeshLinks>>,
    notify: &Notify,
    my_id: &str,
    node_id: NodeId,
    label: String,
    ip: Option<Ipv4Addr>,
    punched: Punched,
    pre: bool,
) {
    // 预拨的连接**永远**参与"后到顶替"、不走选边：它的目的就是在旧连接
    // 还活着时把它换掉，选边规则可能把它判给旧的那条（比如对方 id 更小），
    // 结果就是预拨白跑一趟、黑洞照旧。
    //
    // 这里能和**对端**的选边结论一致，靠的是 `should_dial` 里"预拨只由
    // node_id 小的一侧发起"。对端看到的新连接一定是小 id 拨的，两种旧连接
    // 都留新的：
    // - 旧连接也是小 id 拨的 → 两条同源，选边分不出胜负，退回后到顶替；
    // - 旧连接是大 id 拨的 → 选边明确判"小 id 拨的那条"赢。
    // 改预拨的发起方规则时，这两条要一起改。
    let dedupe = punched.dedupe() && !pre;
    let conn = punched.conn;

    // 1. 先只解析地址，不改状态：选边输了的话这条连接整个丢弃，
    //    连 `connected` 都不该被它碰一下。
    let ip = {
        let mut table = peers.lock().await;
        match table.get_mut(node_id.as_str()) {
            Some(state) => {
                if ip.is_some() {
                    state.virtual_ip = ip;
                }
                state.virtual_ip
            }
            None => ip,
        }
    };

    // 2. 选边 + 插入在 mesh 的同一个写锁里完成。两个 on_connected 同时到达时，
    //    先只读判断再单独插入会让双方都看到"表里没有旧连接"，选边失效。
    let mut replaced = None;
    if let (Some(mesh), Some(ip)) = (mesh, ip) {
        match mesh
            .attach(ip, conn.clone(), my_id, node_id.as_str(), dedupe)
            .await
        {
            Attach::Accepted { replaced: old } => replaced = old,
            Attach::Rejected => {
                // 两端同时重拨，这条是输家。对端会独立算出同一个结论并留下赢家，
                // 所以这里直接关掉，不碰状态、不报"连接断开"。
                tracing::info!("[session] 与 {label} 的重复连接让位给另一条，丢弃这条");
                conn.close(0u32.into(), CLOSE_DUPLICATE);
                return;
            }
        }
    }

    // 3. 先标记新连接，再关被顶掉的旧连接。反过来旧连接的 `closed()` 回调
    //    可能抢在标记前拿到锁、匹配上当时的 `conn_id`，把 `connected`
    //    短暂清成 false，主循环就会白拨一轮。
    {
        let mut table = peers.lock().await;
        if let Some(state) = table.get_mut(node_id.as_str()) {
            state.mark_connected(conn.stable_id());
        }
    }
    if let Some(old) = replaced {
        old.close(0u32.into(), b"replaced");
    }

    match ip {
        Some(ip) => notify.say(&format!(
            "✓ 直连已建立：{label} ({ip}) rtt={:?}",
            conn.rtt()
        )),
        None => notify.say(&format!(
            "✓ 直连已建立：{label}（服务端没给虚拟地址）rtt={:?}",
            conn.rtt()
        )),
    }

    // 断开后允许重新拨号
    let peers = peers.clone();
    let conn_id = conn.stable_id();
    tokio::spawn(async move {
        let reason = conn.closed().await;
        // 对端主动以 `duplicate` 关掉这条：它那边还留着自认为可用的那条。
        // 这是 `attach` 判输时我们发给对方的关闭原因，只看对端发回来的这一份，
        // 不会把本机主动关掉的 `replaced` 误认成「被拒」。
        let refused = matches!(
            &reason,
            quinn::ConnectionError::ApplicationClosed(frame)
                if frame.reason.as_ref() == CLOSE_DUPLICATE
        );
        let mut table = peers.lock().await;
        if let Some(state) = table.get_mut(node_id.as_str()) {
            if refused {
                // 即使这条已经不是当前连接也要记：对端刚才明确拒绝了我们的重拨。
                state.note_refused(Instant::now());
            }
            // 只处理"这条连接还是当前那条"的情况：两端同时判死、各自重拨时，
            // 上一代的 closed() 会在新连接建立之后才返回。
            if !state.drop_connection(conn_id) {
                tracing::debug!("[session] 与 {label} 的旧连接已关闭（已由新连接接替）: {reason}");
                return;
            }
        }
        if refused {
            tracing::info!(
                "[session] 与 {label} 重拨被对端判为重复连接，{:?} 内不再重试",
                REFUSED_BACKOFF
            );
        }
        tracing::info!("[session] 与 {label} 的连接断开: {reason}");
    });
}

#[allow(clippy::too_many_arguments)]
async fn report_failure(
    peers: &SharedPeers,
    notify: &Notify,
    node_id: &str,
    label: &str,
    reason: &str,
    kind: FailKind,
    hopeless: bool,
    pre: bool,
) {
    // 预拨只是"旧链路可能不行了，先另起一条备用"，失败**不代表这个对端有问题**：
    // 旧链路可能一直通着。所以这里不能碰 `fails` / `cool_until` / `online` /
    // `reported`，也不能弹提示——否则一次失败预拨就给健康连接攒失败次数
    // （6 次进 5 分钟冷却），等旧链路真断时反而拨不出去，还会把"暂时连不上"
    // 提前播出去、让后面真正的失败不再提示。
    if pre {
        tracing::debug!("[session] 预拨 {label} 没有成功（旧连接不受影响）: {reason}");
        return;
    }
    let first = {
        let mut table = peers.lock().await;
        match table.get_mut(node_id) {
            Some(state) => {
                match kind {
                    // 对端不在线：不再盲连，等 peer_online 通知或下一次注册带回它
                    FailKind::Offline => state.mark_offline(),
                    FailKind::Other => state.note_failure(Instant::now(), hopeless),
                }
                let first = !state.reported;
                state.reported = true;
                first
            }
            None => true,
        }
    };
    if !first {
        tracing::debug!("[session] 仍然连不上 {label}: {reason}");
        return;
    }
    match kind {
        FailKind::Offline => notify.say(&format!("· {label} 当前不在线，它上线后会自动连接")),
        FailKind::Other if hopeless => notify.say(&format!(
            "· 暂时连不上 {label}：两端都是对称 NAT，直连基本打不通（会低频重试）"
        )),
        FailKind::Other => notify.say(&format!("· 暂时连不上 {label}：{reason}（会自动重试）")),
    }
}

/// 可用来打洞的候选地址（过滤掉回环、链路本地之类）。
pub fn candidate_strings(engine: &Engine) -> Vec<String> {
    // live_candidates：带着周期 STUN 观测到的最新公网映射，而不是启动时那份
    engine
        .live_candidates()
        .iter()
        .filter(|c| c.is_usable() && dialable(&c.addr))
        .map(|c| c.addr.to_string())
        .collect()
}

/// 注册时报给服务端的 NAT 类型。
///
/// `upnp`：路由器上有确定的端口映射，等同开放；
/// `cone` / `symmetric`：两台以上 STUN 服务器观测后的映射行为；
/// `srflx`：只有一台服务器回应，判不了；`host`：STUN 全都不通。
pub fn nat_type(engine: &Engine) -> &'static str {
    if engine.upnp().is_some() {
        return "upnp";
    }
    match engine.nat_kind() {
        NatKind::Cone => "cone",
        NatKind::Symmetric => "symmetric",
        NatKind::Unknown if engine.srflx().is_some() => "srflx",
        NatKind::Unknown => "host",
    }
}

fn dialable(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            o[0] != 0
                && o[0] != 127
                && !(o[0] == 169 && o[1] == 254)
                && o[0] < 224
                && addr.port() != 0
        }
        IpAddr::V6(_) => false,
    }
}

/// 令牌被作废（网络删除 / 换过准入密码）导致的错误。
///
/// `stale_net_rev` / `network_deleted` 是数据面（DO）判定的同一件事的另一面：
/// 前者是"你带来的网络版本比数据面见过的旧"（换过密钥），后者是"网络已删除"。
/// 两条都不该重试——拿着同一个令牌再轮询一万次也没用。
pub fn token_rejected(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<crate::signal::client::SignalError>()
        .map(|e| {
            matches!(
                e.code.as_str(),
                "wrong_secret"
                    | "invalid_token"
                    | "network_not_found"
                    | "stale_net_rev"
                    | "network_deleted"
            )
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 降级判据：auto 攒够失败才退，always 只有"服务端没这功能"时才退。
    #[test]
    fn fallback_decision() {
        assert!(!should_fall_back(WsMode::Auto, false, WS_FAIL_LIMIT - 1));
        assert!(should_fall_back(WsMode::Auto, false, WS_FAIL_LIMIT));
        assert!(!should_fall_back(WsMode::Always, false, 100));
        assert!(should_fall_back(WsMode::Always, true, 0));
        assert!(should_fall_back(WsMode::Auto, true, 0));
    }

    /// 三种传输方式的语义：auto 允许长连接且会降级，always 不降级，never 不试。
    #[test]
    fn ws_mode_semantics() {
        assert!(WsMode::Auto.wants_ws() && WsMode::Auto.falls_back());
        assert!(WsMode::Always.wants_ws() && !WsMode::Always.falls_back());
        assert!(!WsMode::Never.wants_ws() && !WsMode::Never.falls_back());
    }

    #[test]
    fn only_dialable_candidates_are_reported() {
        let ok: SocketAddr = "203.0.113.7:51820".parse().unwrap();
        assert!(dialable(&ok));
        for bad in [
            "127.0.0.1:51820",
            "0.0.0.0:51820",
            "169.254.1.1:51820",
            "224.0.0.1:51820",
            "[::1]:51820",
        ] {
            assert!(!dialable(&bad.parse().unwrap()), "{bad} 不该上报");
        }
    }

    fn state(attempts: u32) -> PeerState {
        let mut s = PeerState::from_parts(String::new(), None, String::new());
        s.attempts = attempts;
        s
    }

    fn peer(id: &str, online: bool) -> PeerInfo {
        PeerInfo {
            node_id: id.to_string(),
            name: id.to_string(),
            virtual_ip: String::new(),
            nat_type: "cone".to_string(),
            tls_fp: String::new(),
            candidates: Vec::new(),
            last_seen: 0,
            online,
        }
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(state(1).backoff(), Duration::from_secs(10));
        assert_eq!(state(2).backoff(), Duration::from_secs(20));
        assert_eq!(state(3).backoff(), Duration::from_secs(40));
        assert_eq!(state(9).backoff(), Duration::from_secs(60));
    }

    // ---------- 轮询档位 ----------

    fn inputs() -> PollInputs {
        PollInputs {
            sleeping: false,
            hot: false,
            wanted_unconnected: false,
            alone: false,
            idle: false,
        }
    }

    #[test]
    fn unconnected_peer_no_longer_pins_polling_at_hot() {
        // 旧行为：只要有对端没连上就永远 3 秒。现在要靠"刚发生了事"才进 HOT
        let wanting = PollInputs {
            wanted_unconnected: true,
            ..inputs()
        };
        assert_eq!(poll_interval(&wanting), POLL_WARM);
        let hot = PollInputs {
            hot: true,
            wanted_unconnected: true,
            ..inputs()
        };
        assert_eq!(poll_interval(&hot), POLL_HOT);
    }

    #[test]
    fn healthy_idle_goes_cold_and_active_stays_warm() {
        assert_eq!(
            poll_interval(&PollInputs {
                idle: true,
                ..inputs()
            }),
            POLL_COLD
        );
        assert_eq!(poll_interval(&inputs()), POLL_WARM);
    }

    #[test]
    fn alone_polls_warm_not_hot() {
        // 网络里只有自己：等别人加入，但没必要每 3 秒问一次
        assert_eq!(
            poll_interval(&PollInputs {
                alone: true,
                idle: true,
                ..inputs()
            }),
            POLL_WARM
        );
    }

    #[test]
    fn sleeping_is_always_cold_even_inside_hot_window() {
        assert_eq!(
            poll_interval(&PollInputs {
                sleeping: true,
                hot: true,
                wanted_unconnected: true,
                ..inputs()
            }),
            POLL_COLD
        );
    }

    #[test]
    fn error_backoff_grows_and_caps_at_five_minutes() {
        let secs: Vec<u64> = (0..9).map(|n| error_backoff(n).as_secs()).collect();
        assert_eq!(secs, vec![0, 10, 20, 40, 80, 160, 300, 300, 300]);
    }

    /// 注册失败退避：60 起步、翻倍、600 秒封顶。
    ///
    /// 以前完全没有这一档——失败只把 last_register 拨回 60 秒前，等价于
    /// 「永远 60 秒一次」。DO 抛错的那两天里，这就是持续打请求的来源之一。
    #[test]
    fn register_retry_gap_starts_at_a_minute_and_caps() {
        let secs: Vec<u64> = (1..8).map(|n| register_retry_gap(n).as_secs()).collect();
        assert_eq!(secs, vec![60, 120, 240, 480, 600, 600, 600]);
    }

    // ---------- renew 规划：活链路不能被打断 ----------

    fn renew_inputs() -> RenewInputs {
        RenewInputs {
            live: 0,
            all_lost: false,
            worst_streak: 0,
            sleeping: false,
            since_renew: Duration::from_secs(120),
            stun_misses: 0,
            punching: 0,
        }
    }

    #[test]
    fn a_deferred_network_switch_is_reported_again_next_round() {
        // 回归：`all_lost` 只在一跳为真。旧版本不管有没有被推迟都清掉
        // `had_links`，于是"换网那一刻恰好有应答在途"会把自愈退化成等
        // 3 次 STUN 无回应或 600 秒兜底。
        //
        // 这里调的是主循环真正用的 `next_had_links`，不是三行逻辑的拷贝：
        // 谁把它改回无条件清零，这条测试就会红。
        let mut had_links = true;
        let sleeping = false;
        let mut reported = Vec::new();
        for punching in [1usize, 1, 0] {
            let live = 0;
            let all_lost = !sleeping && had_links && live == 0;
            had_links = next_had_links(had_links, all_lost, live, sleeping, punching);
            reported.push(all_lost);
        }
        assert_eq!(
            reported,
            [true, true, true],
            "打洞结束后必须还能再报出一次全断"
        );
        // 没有被推迟时必须照常清零，否则每轮都会重报全断、反复重绑
        assert!(!next_had_links(true, true, 0, false, 0));
        // 还有活链路时不受影响
        assert!(next_had_links(true, false, 2, false, 0));
    }

    #[test]
    fn renew_waits_while_a_punch_is_in_flight() {
        // 黑洞摘除后 live 归零，正常情况下会立刻重绑；但只要还有打洞在跑，
        // 重绑就会把正在建立的连接一起关掉，还会把会话循环卡在写锁上。
        let base = RenewInputs {
            live: 0,
            all_lost: true,
            ..renew_inputs()
        };
        assert!(plan_renew(&base).renew, "没有打洞时该重绑");
        let busy = RenewInputs {
            punching: 1,
            ..base
        };
        assert!(!plan_renew(&busy).renew, "有打洞在跑就推迟一轮");
    }

    #[test]
    fn answer_slot_skips_duplicates_but_lets_new_candidates_in() {
        let set = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let old = claim_answer(&set, "node-a", "1.1.1.1:1000").expect("第一次应答");

        // 服务端连推两条同样的 request：跳过，别再打一遍
        assert!(
            claim_answer(&set, "node-a", "1.1.1.1:1000").is_none(),
            "候选没变就该跳过"
        );

        // 对端换网：新候选要能接手，旧任务被叫停
        let new = claim_answer(&set, "node-a", "2.2.2.2:2000").expect("新候选要能接手");
        assert!(old.cancel_handle().fired(), "旧应答必须被取消");
        assert!(!new.cancel_handle().fired(), "新应答不能被自己取消");

        // 旧任务的 Drop 不能把接手的新槽位一起摘掉
        drop(old);
        assert!(
            claim_answer(&set, "node-a", "2.2.2.2:2000").is_none(),
            "新槽位还在，重复请求仍应跳过"
        );

        // 新任务收尾后才真正释放
        drop(new);
        assert!(
            claim_answer(&set, "node-a", "2.2.2.2:2000").is_some(),
            "槽位释放后应能重新占用"
        );
    }

    #[test]
    fn live_links_are_never_torn_down_by_a_failing_peer() {
        // 回归：旧代码里，表里有一个打不通的对端 + 其它直连都健康时，
        // worst_streak >= 3 会触发 renew()，把所有健康直连一起关掉。
        let plan = plan_renew(&RenewInputs {
            live: 2,
            worst_streak: 5,
            stun_misses: 9,
            since_renew: Duration::from_secs(10_000),
            ..renew_inputs()
        });
        assert!(!plan.renew);
        assert!(!plan.clear_backoff);
    }

    #[test]
    fn no_links_and_repeated_failures_trigger_renew() {
        let plan = plan_renew(&RenewInputs {
            worst_streak: 3,
            ..renew_inputs()
        });
        assert!(plan.renew && plan.clear_backoff && plan.switch_detected);
    }

    #[test]
    fn network_switch_triggers_renew() {
        let plan = plan_renew(&RenewInputs {
            all_lost: true,
            ..renew_inputs()
        });
        assert!(plan.renew && plan.switch_detected);
    }

    #[test]
    fn silent_stun_keepalive_triggers_renew_when_idle() {
        let plan = plan_renew(&RenewInputs {
            stun_misses: STUN_MISS_RENEW,
            ..renew_inputs()
        });
        assert!(plan.renew);
        // 休眠时 STUN 保活是关着的，misses 是陈旧值，不能据此重绑
        let sleeping = plan_renew(&RenewInputs {
            stun_misses: STUN_MISS_RENEW,
            sleeping: true,
            ..renew_inputs()
        });
        assert!(!sleeping.renew);
    }

    #[test]
    fn renew_is_rate_limited_but_still_clears_backoff() {
        let plan = plan_renew(&RenewInputs {
            all_lost: true,
            since_renew: Duration::from_secs(5),
            ..renew_inputs()
        });
        assert!(!plan.renew, "刚重绑过，不能连着再绑");
        assert!(plan.clear_backoff, "但要让对端重试");
    }

    #[test]
    fn periodic_renew_only_when_idle_for_long_enough() {
        let due = plan_renew(&RenewInputs {
            since_renew: RENEW_EVERY,
            ..renew_inputs()
        });
        assert!(due.renew && !due.switch_detected);
        assert!(!plan_renew(&renew_inputs()).renew);
    }

    // ---------- 拨号判定 ----------

    #[test]
    fn dial_skips_offline_cooling_and_listener_side() {
        let now = Instant::now();
        let mut s = state(0);
        assert!(
            should_dial(&s, "aaa", "bbb", now, false, false),
            "我小，我拨"
        );
        assert!(
            !should_dial(&s, "bbb", "aaa", now, false, false),
            "我大，等对方拨"
        );

        s.online = false;
        assert!(
            !should_dial(&s, "aaa", "bbb", now, false, false),
            "离线不盲连"
        );
        assert!(
            should_dial(&s, "aaa", "bbb", now, true, false),
            "但有包要发时照连"
        );

        s.online = true;
        s.cool_until = Some(now + Duration::from_secs(60));
        assert!(
            !should_dial(&s, "aaa", "bbb", now, false, false),
            "冷却中不打扰"
        );
        assert!(should_dial(
            &s,
            "aaa",
            "bbb",
            now + Duration::from_secs(61),
            false,
            false
        ));
    }

    #[test]
    fn dial_respects_backoff_and_connected() {
        let now = Instant::now();
        let mut s = state(2);
        s.last_try = now;
        assert!(
            !should_dial(&s, "aaa", "bbb", now, false, false),
            "退避期内"
        );
        assert!(should_dial(
            &s,
            "aaa",
            "bbb",
            now + Duration::from_secs(21),
            false,
            false
        ));
        s.connected = true;
        assert!(
            !should_dial(
                &s,
                "aaa",
                "bbb",
                now + Duration::from_secs(99),
                false,
                false
            ),
            "连着就不拨"
        );
        assert!(
            should_dial(&s, "aaa", "bbb", now + Duration::from_secs(99), true, true),
            "预拨：小 id 侧连着也要拨（旧连接等新的建成再关）"
        );
        assert!(
            !should_dial(&s, "bbb", "aaa", now + Duration::from_secs(99), true, true),
            "预拨只能由常规拨号方发起：大 id 侧走 dedupe=false 会和对端选边打架"
        );
    }

    // ---------- 失败与冷却 ----------

    #[test]
    fn failures_lead_to_cooldown_with_growing_spans() {
        let now = Instant::now();
        let mut s = state(0);
        for _ in 0..COOL_AFTER_FIRST - 1 {
            s.note_failure(now, false);
            assert!(!s.cooling(now));
        }
        s.note_failure(now, false);
        assert!(s.cooling(now));
        assert_eq!(s.cool_until, Some(now + Duration::from_secs(300)));
        assert_eq!((s.fails, s.attempts), (0, 0));

        // 冷却过后只给 2 次机会，下一轮冷却翻倍
        let later = now + Duration::from_secs(301);
        for _ in 0..COOL_AFTER_REPEAT {
            s.note_failure(later, false);
        }
        assert_eq!(s.cool_until, Some(later + Duration::from_secs(600)));
    }

    #[test]
    fn cooldown_caps_at_thirty_minutes() {
        assert_eq!(cooldown(0), Duration::from_secs(300));
        assert_eq!(cooldown(1), Duration::from_secs(600));
        assert_eq!(cooldown(2), Duration::from_secs(1200));
        assert_eq!(cooldown(3), Duration::from_secs(1800));
        assert_eq!(cooldown(40), Duration::from_secs(1800));
    }

    #[test]
    fn hopeless_pair_gets_one_try_then_longest_cooldown() {
        let now = Instant::now();
        let mut s = state(1);
        s.note_failure(now, true);
        assert_eq!(s.cool_until, Some(now + COOLDOWN_MAX));
    }

    /// 旧连接的关闭回调不能把新连接标成断开（两端同时重拨时会撞上）。
    #[test]
    fn stale_connection_close_does_not_break_new_one() {
        let mut s = state(1);
        s.mark_connected(7);
        // 上一代连接（id=6）这时才关：它已经被 7 接替，状态必须保持不变
        assert!(!s.drop_connection(6), "旧连接不该改动状态");
        assert!(s.connected && s.conn_id == Some(7));

        // 当前这条关闭：清干净，并且允许立刻重连
        assert!(s.drop_connection(7));
        assert!(!s.connected && s.conn_id.is_none() && s.attempts == 0);
    }

    #[test]
    fn coming_online_or_connecting_clears_penalties() {
        let now = Instant::now();
        let mut s = state(4);
        s.note_failure(now, true);
        s.mark_offline();
        s.mark_online();
        assert!(!s.cooling(now) && s.cool_count == 0 && s.attempts == 0 && s.fails == 0);

        s.note_failure(now, true);
        s.mark_connected(1);
        assert!(s.connected && !s.cooling(now) && s.cool_count == 0);
    }

    // ---------- 对端表合并 ----------

    #[test]
    fn peer_list_prunes_vanished_peers_but_keeps_live_links() {
        let mut table: HashMap<String, PeerState> = HashMap::new();
        table.insert("gone".into(), state(0));
        let mut live = state(0);
        live.connected = true;
        table.insert("live-but-forgotten".into(), live);
        table.insert("stay".into(), state(0));

        apply_peer_list(&mut table, &[peer("stay", true)]);

        assert!(!table.contains_key("gone"), "服务端已清掉、又没连着：删除");
        assert!(table.contains_key("live-but-forgotten"), "链路还在：保留");
        assert!(table.contains_key("stay"));
    }

    #[test]
    fn peer_list_tracks_online_flag_and_reports_new_arrivals() {
        let mut table: HashMap<String, PeerState> = HashMap::new();
        // 新出现的在线对端 → new_online
        assert!(apply_peer_list(&mut table, &[peer("a", true)]).new_online);
        // 没变化 → 不算
        assert!(!apply_peer_list(&mut table, &[peer("a", true)]).new_online);
        // 离线
        assert!(!apply_peer_list(&mut table, &[peer("a", false)]).new_online);
        assert!(!table["a"].online);
        // 又上线：清掉之前的惩罚，并报告
        table.get_mut("a").unwrap().cool_count = 3;
        assert!(apply_peer_list(&mut table, &[peer("a", true)]).new_online);
        assert!(table["a"].online && table["a"].cool_count == 0);
    }

    #[test]
    fn new_offline_peer_is_known_but_not_wanted() {
        let mut table: HashMap<String, PeerState> = HashMap::new();
        let change = apply_peer_list(&mut table, &[peer("off", false)]);
        assert!(!change.new_online);
        assert!(!table["off"].online);
    }

    #[test]
    fn old_worker_without_online_field_defaults_to_online() {
        let json = r#"{"node_id":"abc","name":"n"}"#;
        let p: PeerInfo = serde_json::from_str(json).unwrap();
        assert!(p.online, "老 Worker 不返回 online：按在线处理，保持旧行为");
    }

    /// 预拨失败不能给健康连接攒失败次数：旧链路可能一直是通的。
    /// 回归：以前预拨走的是普通失败路径，6 次就把对端打进 5 分钟冷却，
    /// 等旧链路真断时反而拨不出去，还会提前播「暂时连不上」。
    #[tokio::test]
    async fn pre_dial_failure_does_not_touch_peer_state() {
        let peers: SharedPeers = Arc::new(Mutex::new(HashMap::new()));
        {
            let mut table = peers.lock().await;
            let mut state = PeerState::from_parts("B".to_string(), None, String::new());
            state.connected = true;
            state.attempts = 3;
            state.fails = COOL_AFTER_FIRST - 1; // 再失败一次就要进冷却
            state.reported = true;
            table.insert("bbb".to_string(), state);
        }
        let said = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let notify = {
            let said = said.clone();
            Notify::new(move |m: &str| {
                said.lock().unwrap().push(m.to_string());
            })
        };

        report_failure(
            &peers,
            &notify,
            "bbb",
            "B",
            "timeout",
            FailKind::Other,
            false,
            true,
        )
        .await;

        let table = peers.lock().await;
        let state = &table["bbb"];
        assert_eq!(
            state.fails,
            COOL_AFTER_FIRST - 1,
            "预拨失败不能累计失败次数"
        );
        assert!(state.cool_until.is_none(), "预拨失败不能触发冷却");
        assert!(state.online, "预拨失败不能把对端标成离线");
        assert!(state.reported, "也不能改掉「失败已提示过」的标记");
        assert!(state.connected, "旧连接的状态完全不动");
        assert_eq!(state.attempts, 3, "也不能顶掉正常拨号的退避档位");
        drop(table);
        assert!(said.lock().unwrap().is_empty(), "预拨失败不该弹用户提示");
    }

    #[test]
    fn duplicate_refusal_backs_off_without_counting_a_failure() {
        let now = Instant::now();
        let mut s = PeerState::from_parts("B".to_string(), None, String::new());
        s.note_refused(now);

        // 有流量时的 forced 唤醒也要被挡住：否则每个包都是一轮「建好又被关」
        assert!(!should_dial(&s, "bbb", "aaa", now, true, false));
        assert!(!should_dial(&s, "aaa", "bbb", now, false, false));

        // 被拒不是失败，不该进冷却、不该改在线状态
        assert_eq!(s.fails, 0);
        assert!(s.cool_until.is_none());
        assert!(s.online);

        // 退避过后立刻恢复（forced 分支不看冷却）
        assert!(should_dial(
            &s,
            "bbb",
            "aaa",
            now + REFUSED_BACKOFF,
            true,
            false
        ));

        // 真连上之后不再背着这个退避
        s.mark_connected(7);
        assert!(!s.refused(now));
    }

    #[test]
    fn failure_kind_follows_server_error_code() {
        let mk = |code: &str| {
            anyhow::Error::new(SignalError {
                status: 410,
                code: code.to_string(),
                message: String::new(),
            })
        };
        assert_eq!(fail_kind(&mk("target_offline")), FailKind::Offline);
        assert_eq!(fail_kind(&mk("target_not_found")), FailKind::Offline);
        assert_eq!(fail_kind(&mk("target_stale")), FailKind::Other);
        assert_eq!(fail_kind(&anyhow::anyhow!("timeout")), FailKind::Other);
    }
}
