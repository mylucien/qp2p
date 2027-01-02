//! 数据面 v2 的会话循环：注册、事件、对端目录、按需 STUN。
//!
//! 与 [`crate::session`] 的分工：那个是 QUIC 时代的主循环（拨号、打洞、选边、
//! 判死重建一大堆），`--dataplane v1`（仅桌面端对比测试）还在用；这里是 v2 的——
//! 数据面换成 [`WirePeer`] 之后**没有主动拨号这回事**：
//!
//! - 建连由 TUN 来包触发（`wire::pump` 查目录 → `ensure_connected`），
//! - 握手包自己就是打洞探针，收到 init 就地应答，
//! - 所以这里只剩「把目录喂准 + 把候选报上去」这一件事。
//!
//! 少了什么：`dial_round`、`answer_punch`、`on_connected`、选边去重、
//! 判死重建、预拨、休眠断链——它们要么由数据面自己解决，要么在懒打洞下不存在。

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::identity::{Identity, NodeId};
use crate::session::{start_ws_with, token_rejected, Notify, WsFeed};
use crate::signal::client::{Event, PeerInfo, SignalClient};
use crate::stun::{self, NatKind};
use crate::wire::dir::{Directory, PeerRecord, SharedDirectory};
use crate::wire::keys::binding_message;
use crate::wire::peer::WirePeer;
use crate::wire::pump::SharedRoutes;
use crate::PROTOCOL_VERSION;

/// 兜底的重新注册间隔。事件是推来的，注册只是「万一漏了」的安全网。
const REGISTER_EVERY: Duration = Duration::from_secs(7200);
/// 注册失败后的重试上限：60 → 120 → … → 600 秒。
const REGISTER_RETRY_MAX: Duration = Duration::from_secs(600);
/// 多久重新问一次 STUN（映射可能被 NAT 提前回收）。
const STUN_EVERY: Duration = Duration::from_secs(600);
/// 打洞前映射超过这个岁数就重新问一次 STUN（NAT 的 UDP 映射常在 30 秒回收）
const STUN_FRESH: Duration = Duration::from_secs(20);
/// 同一对端两次撮合的最小间隔（服务端限 2 秒）
const WAKE_GAP: Duration = Duration::from_millis(2500);
/// 唤醒路径上的 STUN 不能久等
const WAKE_STUN_TIMEOUT: Duration = Duration::from_millis(500);
/// WS 撮合这么久没应答就改走一次 HTTP
const CONNECT_REPLY_TIMEOUT: Duration = Duration::from_secs(2);
/// 单次 STUN 探测等多久。
const STUN_TIMEOUT: Duration = Duration::from_millis(1500);
/// 没有事件时的主循环节拍：有对端没连上就快一点，其余慢一点。
const TICK_ACTIVE: Duration = Duration::from_secs(5);
const TICK_IDLE: Duration = Duration::from_secs(30);
/// 服务端没有 Durable Object 时，隔多久再探一次。
const WS_RETRY: Duration = Duration::from_secs(300);
/// 信令长连接断开多久还没连回来才提示：边缘节点重置空闲长连接很常见，
/// 通常 1 秒内就自动重连，这种瞬时断开不该每次都写进系统日志。
/// 超过这个时长还没恢复，才是真的断了（对端确实无法唤醒本节点）。
const WS_DOWN_NOTIFY: Duration = Duration::from_secs(30);

/// 一次性传入的运行参数。
pub struct RunnerConfig {
    pub client: SignalClient,
    pub identity: Identity,
    pub name: String,
    /// 网络网段，用于给不带 `virtual_ip` 的老服务端兜底推导对端地址
    pub net: Option<crate::route::Cidr>,
    pub wanted_ip: Option<Ipv4Addr>,
    pub peers: Vec<PeerInfo>,
    /// 数据面端点（隧道 socket）
    pub wire: Arc<WirePeer>,
    /// pump 用的摊平映射
    pub routes: SharedRoutes,
    /// 对端目录
    pub dir: SharedDirectory,
    /// STUN 服务器（在**隧道同一个 socket** 上问）
    pub stun: Vec<String>,
    /// 额外要报给服务端的内网地址（Android 由 Kotlin 枚举后传进来）
    pub local_addrs: Vec<std::net::IpAddr>,
}

/// 数据面 v2 的会话。
pub struct Runner {
    cfg: RunnerConfig,
    notify: Notify,
    stop: Arc<AtomicBool>,
}

impl Runner {
    pub fn new(cfg: RunnerConfig, notify: Notify) -> Self {
        Self {
            cfg,
            notify,
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// 用调用方给的停止开关（外壳的「断开」按钮从这里进来）。
    pub fn with_stop(mut self, stop: Arc<AtomicBool>) -> Self {
        self.stop = stop;
        self
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    pub async fn run(self) {
        let RunnerConfig {
            client,
            identity,
            name,
            net,
            wanted_ip,
            peers: initial,
            wire,
            routes,
            dir,
            stun: stun_servers,
            local_addrs,
        } = self.cfg;
        let node_id = identity.node_id();
        let notify = self.notify.clone();
        let my_key = wire.public_key();

        // 目录初值来自注册回包。不带公钥的（老服务端 / 老对端）会被跳过：
        // 没有公钥就没法握手，留在表里只会让 pump 拿空 key 发 init。
        {
            let records: Vec<PeerRecord> = initial.iter().filter_map(peer_record).collect();
            let mut guard = dir.write().unwrap_or_else(|e| e.into_inner());
            guard.replace_all(&records);
            sync_routes(&guard, &routes);
        }

        let mut cursor: i64 = 0;
        let mut ws_run = Some(start_ws_with(&client, &identity, cursor, &["lazy"]));
        let mut ws_up = false;
        let mut ws_retry_at: Option<Instant> = None;
        let mut ws_retry_delay = WS_RETRY;
        let mut ws_unsupported_notified = false;
        // 长连接断开后的提示状态：宽限期过了还没连回来才 notify 一次
        let mut ws_down_since: Option<Instant> = None;
        let mut ws_down_notified = false;
        let mut ws_down_reason = String::new();

        // 启动就注册一次：得先拿到自己的虚拟地址和成员列表
        let mut last_register = Instant::now() - REGISTER_EVERY;
        let mut register_fails: u32 = 0;
        let mut last_stun = Instant::now() - STUN_EVERY;
        let mut public: Option<SocketAddr> = None;
        let mut nat = NatKind::Unknown;
        let mut announce_next = false;
        let mut force_register = false;
        let mut dropped_notified: Vec<String> = Vec::new();
        let mut old_peers_notified = false;
        let (wake_tx, mut wake_rx) = tokio::sync::mpsc::channel::<[u8; 32]>(64);
        wire.set_waker(wake_tx);
        if let Some(net) = net {
            wire.set_tunnel_net(net);
        }
        let mut woken: Vec<[u8; 32]> = Vec::new();
        let mut last_wake: std::collections::HashMap<[u8; 32], Instant> = Default::default();
        let mut waking = false;
        let mut netwatch = crate::netwatch::NetWatch::start();
        let mut net_changed = false;
        // 换网后还没通过长连接上报新地址：记下换网时刻（10 秒兜底用）
        let mut announce_since: Option<Instant> = None;
        // 长连接连上后要发 update 并重新打洞：和上面的兜底计时分开，
        // 否则 HTTP 兜底先跑掉后 WS 再连上就不会补 update / repunch_all 了
        let mut announce_on_online = false;
        let mut seen_addrs = local_snapshot(&wire, &local_addrs);
        let mut next_req: i64 = 0;
        // req → 正在等 WS 应答的撮合
        let mut asked: std::collections::HashMap<i64, Asked> = Default::default();
        // select 里醒来拿到的那一条，下一轮开头必须处理（不处理等于丢事件）
        let mut pending: Option<WsFeed> = None;

        while !self.stop.load(Ordering::Relaxed) {
            // 长连接断开超过宽限期还没连回来：这时对端确实唤醒不了本节点，提示一次
            if !ws_up
                && !ws_down_notified
                && ws_down_since.is_some_and(|t| t.elapsed() >= WS_DOWN_NOTIFY)
            {
                ws_down_notified = true;
                notify.say(&format!(
                    "⚠ 信令长连接断开（{}），仍在自动重连",
                    ws_down_reason
                ));
                notify.say("  断开期间本节点只能主动连出去，对端无法唤醒它。直连不受影响。");
            }
            // 换网后长连接迟迟连不上：退回 HTTP 登记上报新地址（只试一次）
            if announce_since.is_some_and(|t| t.elapsed() >= Duration::from_secs(10)) {
                announce_since = None;
                force_register = true;
            }
            // 0) 长连接需要时重建（服务端没有 DO 时按长退避探测）
            if ws_run.is_none() && !ws_retry_at.is_some_and(|t| Instant::now() < t) {
                ws_run = Some(start_ws_with(&client, &identity, cursor, &["lazy"]));
            }

            // 1) 掏空事件队列
            let mut ws_failure: Option<String> = None;
            let mut saw_unknown_node = false;
            let mut unsupported = false;
            let mut items: Vec<WsFeed> = pending.take().into_iter().collect();
            if let Some(run) = ws_run.as_mut() {
                while let Ok(item) = run.rx.try_recv() {
                    items.push(item);
                }
            }
            for item in items {
                match item {
                    WsFeed::Event(event) => {
                        if event.seq > cursor {
                            cursor = event.seq;
                        }
                        // 目录里还没有的节点要连进来（刚加入、广播没收到）：立刻刷新目录，
                        // 否则它的 init 会按非成员丢掉
                        if event.kind == "punch_request" {
                            let from = event.str("from").unwrap_or_default();
                            let known = dir
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .iter()
                                .any(|(_, e)| e.node_id == from);
                            if !known {
                                force_register = true;
                            }
                        }
                        // 对端要打洞：我方映射可能早过期了，顺手刷新
                        if on_event(&event, net, &dir, &routes, &wire)
                            && last_stun.elapsed() >= STUN_FRESH
                        {
                            last_stun = Instant::now() - STUN_EVERY;
                        }
                    }
                    WsFeed::ConnectOk(value) => {
                        let ask = value["req"].as_i64().and_then(|req| asked.remove(&req));
                        if ask.is_none() {
                            tracing::debug!("[runner] connect_ok 没有对应 req：{value}");
                        }
                        if let (Some(ask), Ok(reply)) = (
                            ask,
                            serde_json::from_value::<crate::signal::client::ConnectReply>(value),
                        ) {
                            let addrs = reply.socket_addrs();
                            tracing::debug!(
                                "[runner] 撮合应答 key={} 候选={addrs:?}",
                                hex::encode(&ask.key[..4])
                            );
                            apply_reply(&ask, addrs, &dir, &routes, &wire);
                        }
                    }
                    WsFeed::ConnectError { req, error } => {
                        // 对端离线、限频等：HTTP 重试结果也一样，直接放弃
                        if req.and_then(|req| asked.remove(&req)).is_some() {
                            tracing::debug!("[runner] 撮合失败：{error}");
                        }
                    }
                    WsFeed::Online => {
                        announce_since = None;
                        // 每次连上都用 update 补报当前候选：attachment 跟着 socket 走，
                        // 新连接是空的；没有 update 时服务端会回落到 nodes 表里上一次
                        // HTTP register 留下的旧候选（端口可能早变了）。
                        // 只发一条 WS 消息，不产生 HTTP 请求也不写库。
                        if let Some(run) = ws_run.as_ref() {
                            run.request(serde_json::json!({
                                "t": "update",
                                "candidates": candidates_of(&wire, public, &local_addrs),
                            }));
                        }
                        if std::mem::take(&mut announce_on_online) {
                            last_wake.clear();
                            wire.repunch_all().await;
                        }
                        if !ws_up {
                            ws_up = true;
                            tracing::info!("[runner] 信令长连接已建立");
                        }
                        // 之前提示过「信令长连接断开」的话，连回来时给个收尾
                        if std::mem::take(&mut ws_down_notified) {
                            notify.say("· 信令长连接已恢复");
                        }
                        ws_down_since = None;
                        ws_down_reason.clear();
                        ws_unsupported_notified = false;
                        ws_retry_delay = WS_RETRY;
                    }
                    WsFeed::Kick(reason) => {
                        notify.say(&format!("⚠ {reason}（本节点已被移出这个网络）"));
                        notify.say("  信令与隧道都会停止；重新加入请用新的令牌。");
                        return;
                    }
                    WsFeed::Fatal(message) => {
                        // 这里 return 之后 cmd_up 会 abort pump，直连也会断——
                        // 提示必须如实说，不能写成「现有直连还能用」
                        notify.say(&format!("⚠ 加入令牌被拒绝：{message}"));
                        notify.say("  信令和隧道都会停止。拿到新令牌后重新 qp2p up。");
                        return;
                    }
                    WsFeed::Superseded => {
                        notify.say(
                            "⚠ 这个节点身份被另一条连接接管了（多半是另一台设备用了同一份配置）",
                        );
                        notify.say("  已停止重连。要在这台设备上用，先关掉另一台。");
                        return;
                    }
                    WsFeed::Unsupported(message) => {
                        unsupported = true;
                        ws_failure = Some(message);
                    }
                    WsFeed::Closed { code, reason } => {
                        ws_failure = Some(format!("连接被关闭 code={code} {reason}"));
                    }
                    WsFeed::Down(message) => {
                        ws_failure = Some(message);
                    }
                    WsFeed::UnknownNode(message) => {
                        saw_unknown_node = true;
                        ws_failure = Some(message);
                    }
                }
            }

            if let Some(reason) = ws_failure {
                if ws_up {
                    ws_up = false;
                    if !unsupported {
                        // 先记下断开时刻：宽限期内连回来就一声不吭（只留 debug 日志）
                        ws_down_since = Some(Instant::now());
                        ws_down_notified = false;
                        ws_down_reason = reason.clone();
                    }
                    tracing::debug!("[runner] 信令长连接断开（{reason}），等待自动重连");
                } else if ws_down_since.is_some() {
                    // 还在断线中：更新最近一次的失败原因，到点提示时用它
                    ws_down_reason = reason.clone();
                }
                if unsupported {
                    // 这种状态由下面的专门提示说明，不再走「断开」倒计时
                    ws_down_since = None;
                    ws_down_notified = false;
                    // 没有 Durable Object 的服务端永远没有推送能力：只剩自己往外连。
                    // 按长退避继续探，服务端升级后能自动恢复。
                    if !ws_unsupported_notified {
                        ws_unsupported_notified = true;
                        notify.say(&format!("⚠ 服务端没有 Durable Object（{reason}）"));
                        notify
                            .say("  要信令服务升到 2.7 以上才能推送事件。在此之前只能主动连出去。");
                    }
                    ws_run = None;
                    ws_retry_at = Some(Instant::now() + ws_retry_delay);
                    ws_retry_delay = (ws_retry_delay * 2).min(Duration::from_secs(3600));
                }
                // 服务端不认这个节点（多半是长连接被误当僵尸清掉了，或者服务端
                // 数据重建）：立刻重新 register，别等下一次定时/换映射重报——
                // 那可能要两小时，期间对端完全唤醒不了本节点。
                // 只在本轮登记没失败过时触发，避免登记持续失败时每秒打 Worker。
                if saw_unknown_node && register_fails == 0 {
                    force_register = true;
                    tracing::info!("[runner] 服务端不认识本节点（unknown_node），立即重新登记");
                }
            }

            while let Ok(key) = wake_rx.try_recv() {
                woken.push(key);
            }
            if !woken.is_empty() && last_stun.elapsed() >= STUN_FRESH {
                last_stun = Instant::now() - STUN_EVERY;
                waking = true;
            }

            if std::mem::take(&mut net_changed) {
                // 一次切网会连着来好几条通知，等它们落定
                tokio::time::sleep(Duration::from_millis(500)).await;
                let mut now = local_snapshot(&wire, &local_addrs);
                if now == seen_addrs {
                    // 本机地址集合没变：只是路由/邻居/链路层的例行通知
                    // （DHCP 续租、路由刷新、定时网络脚本等），不是换网。
                    // 不重置信令、不刷 STUN、不改映射——否则会出现每 10 分钟
                    // 一次「网络有变化，已上报新地址」的误报（新田花园实测）。
                    tracing::debug!("[runner] 链路事件但本机地址未变，忽略");
                } else {
                    // 接口可能还在陆续加减地址：连续两次采样一致才算落定
                    for _ in 0..3 {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        let again = local_snapshot(&wire, &local_addrs);
                        if again == now {
                            break;
                        }
                        now = again;
                    }
                    seen_addrs = now;
                    wire.forget_bad_paths().await;
                    // 真实切网：重问 STUN 拿新映射；失败就保留旧值（别把候选清空）
                    let obs = wire.stun_probe(&stun_servers, STUN_TIMEOUT).await;
                    if !obs.is_empty() {
                        if obs.len() > 1 || nat == stun::classify(&[]) {
                            nat = stun::classify(&obs);
                        }
                        if let Some(fresh) = stun::pick_mapping(&obs) {
                            if public.is_some() && Some(fresh) != public {
                                tracing::info!("[runner] 公网映射变化 {public:?} → {fresh:?}");
                            }
                            public = Some(fresh);
                        }
                    }
                    last_stun = Instant::now();
                    notify.say("网络有变化，已上报新地址");
                    // 旧长连接绑在旧地址上，多半已经半死：丢掉重建，连上后再上报和打洞
                    ws_run = None;
                    ws_up = false;
                    ws_retry_at = None;
                    // 这里不 register：它是同步等待的 HTTP 请求，连接池里绑着旧地址的
                    // 连接要超时十几秒，整个控制循环（含打洞）都会卡住。
                    // 新地址由长连接连上后的 update 上报；10 秒还连不上才 HTTP 兜底。
                    announce_since = Some(Instant::now());
                    announce_on_online = true;
                    // 上面发出的唤醒下一轮立刻处理
                    continue;
                }
            }

            // 2) 定期重新问 STUN：映射可能被 NAT 提前回收，换了就要重报
            if last_stun.elapsed() >= STUN_EVERY {
                last_stun = Instant::now();
                let limit = if std::mem::take(&mut waking) {
                    WAKE_STUN_TIMEOUT
                } else {
                    STUN_TIMEOUT
                };
                let obs = wire.stun_probe(&stun_servers, limit).await;
                if !obs.is_empty() {
                    // 只回来一个时判不出类型，保留上次的
                    if obs.len() > 1 || nat == stun::classify(&[]) {
                        nat = stun::classify(&obs);
                    }
                    let fresh = stun::pick_mapping(&obs);
                    if fresh.is_some() && fresh != public {
                        let had_public = public.is_some();
                        if had_public {
                            tracing::info!("[runner] 公网映射变化 {public:?} → {fresh:?}");
                        }
                        public = fresh;
                        // 端口变化优先走长连接 update（不占 HTTP 请求、也不写库）：
                        // NAT 映射常常撑不到 10 分钟，每次换端口都 HTTP register
                        // 会让每个节点每天多出上百次 Worker/DO 请求。
                        // 长连接不在时才退回 HTTP register（它同时带 announce，
                        // 清掉对端可能残留的冷却）。
                        let update = serde_json::json!({
                            "t": "update",
                            "candidates": candidates_of(&wire, public, &local_addrs),
                        });
                        let sent = ws_up && ws_run.as_ref().is_some_and(|run| run.request(update));
                        if !sent {
                            if had_public {
                                // 新映射可能和旧的一模一样（端口保留型 NAT）：服务端
                                // 看不出变化，但对端可能已经进了冷却，要求广播一次上线
                                announce_next = true;
                            }
                            force_register = true;
                        }
                    }
                } else if public.is_none() {
                    tracing::debug!("[runner] STUN 没有回应，先只报内网候选");
                }
            }

            // 3) 注册（兜底定时 / 映射变了 / 首次）
            let gap = if register_fails == 0 {
                REGISTER_EVERY
            } else {
                register_retry_gap(register_fails)
            };
            if force_register || last_register.elapsed() >= gap {
                let candidates = candidates_of(&wire, public, &local_addrs);
                let binding = {
                    let msg = binding_message(&node_id.to_string(), &my_key);
                    hex::encode(identity.sign(&msg))
                };
                last_register = Instant::now();
                force_register = false;
                match client
                    .register(
                        &identity,
                        &name,
                        "",
                        &candidates,
                        nat.as_str(),
                        wanted_ip,
                        announce_next,
                        Some((&my_key, binding.as_str())),
                    )
                    .await
                {
                    Ok(reply) => {
                        if register_fails > 0 {
                            register_fails = 0;
                            tracing::info!("[runner] 登记已恢复");
                        }
                        announce_next = false;
                        if reply.dropped_candidates.is_empty() {
                            dropped_notified.clear();
                        } else {
                            // 客户端已经按服务端规则过滤过；真还有被丢的（比如
                            // 双栈下请求走 v6、服务端拿到的是 v4 映射），同一批
                            // 地址只提示一次，别每 10 分钟注册一次就刷一行
                            let mut dropped = reply.dropped_candidates.clone();
                            dropped.sort();
                            if dropped != dropped_notified {
                                dropped_notified = dropped;
                                tracing::warn!(
                                    "[runner] 服务端丢弃了 {} 个候选（已忽略）：{}",
                                    reply.dropped_candidates.len(),
                                    reply.dropped_candidates.join(", ")
                                );
                            } else {
                                tracing::debug!(
                                    "[runner] 服务端仍丢弃 {} 个候选（与上次相同）",
                                    reply.dropped_candidates.len()
                                );
                            }
                        }
                        // 同网络里有旧协议的节点时，v2 与它们天然不通：与其让用户
                        // 看到「成员在线但 ping 不通」，不如直接讲清楚
                        if !old_peers_notified {
                            let old = reply
                                .peers
                                .iter()
                                .filter(|p| p.protocol != 0 && p.protocol < PROTOCOL_VERSION)
                                .count();
                            if old > 0 {
                                old_peers_notified = true;
                                notify.say(&format!(
                                    "⚠ 网络里有 {old} 个节点还是旧协议（数据面 v1），v2 与它们不能互通",
                                ));
                                notify.say(
                                    "  两端都升到 0.2.x（三端都走 v2）；或只在桌面端用 --dataplane v1 做对比。",
                                );
                            }
                        }
                        let records: Vec<PeerRecord> =
                            reply.peers.iter().filter_map(peer_record).collect();
                        // 一个能握手的都没有，几乎一定是服务端太旧（不返回 x25519）：
                        // 这种状态在 v2 上只表现为「目录是空的、ping 谁都不通」，很难猜
                        if !records.is_empty() && records.iter().all(|r| r.pubkey.is_none()) {
                            tracing::warn!(
                                "[runner] 对端都没有 X25519 公钥（服务端可能低于 2.8.12），v2 无法建连"
                            );
                            notify.say(
                                "⚠ 对端都没上报 X25519 公钥（服务端版本低于 2.8.12？），数据面 v2 建不了连",
                            );
                            notify.say("  临时办法：加 --dataplane v1 走旧的 QUIC 路径。");
                        }
                        let mut guard = dir.write().unwrap_or_else(|e| e.into_inner());
                        guard.replace_all(&records);
                        sync_routes(&guard, &routes);
                    }
                    Err(e) => {
                        let text = format!("{e:#}");
                        if token_rejected(&e) {
                            notify.say(&format!(
                                "⚠ 登记被服务端拒绝（{text}）：可能网络已被删除或换了准入密码。现有直连还能用，但新节点连不上来。"
                            ));
                        }
                        register_fails = register_fails.saturating_add(1);
                        let secs = register_retry_gap(register_fails).as_secs();
                        tracing::debug!(
                            "[runner] 注册失败（第 {} 次，{secs} 秒后重试）：{text}",
                            register_fails
                        );
                        if register_fails == 1 {
                            notify.say(&format!("⚠ 刷新登记失败：{text}（{secs} 秒后重试）"));
                        }
                    }
                }
            }

            // 撮合放在 STUN 和登记之后：对端拿到的是我方最新地址
            for key in woken.drain(..) {
                if last_wake.get(&key).is_some_and(|t| t.elapsed() < WAKE_GAP) {
                    tracing::debug!("[runner] 唤醒撮合被节流 remote={}", hex::encode(&key[..4]));
                    continue;
                }
                let target = {
                    let guard = dir.read().unwrap_or_else(|e| e.into_inner());
                    guard.ip_of(&key).and_then(|ip| {
                        let id = crate::identity::NodeId::parse(&guard.get(&ip)?.node_id)?;
                        Some((ip, id))
                    })
                };
                let Some((ip, target)) = target else {
                    tracing::debug!(
                        "[runner] 唤醒撮合找不到目标 remote={}",
                        hex::encode(&key[..4])
                    );
                    continue;
                };
                last_wake.insert(key, Instant::now());
                next_req += 1;
                let ask = Asked {
                    key,
                    ip,
                    target,
                    at: Instant::now(),
                };
                let request = serde_json::json!({
                    "t": "connect",
                    "req": next_req,
                    "target": ask.target.to_string(),
                    "candidates": candidates_of(&wire, public, &local_addrs),
                });
                tracing::debug!(
                    "[runner] 发起撮合 req={next_req} target={} key={}",
                    ask.target,
                    hex::encode(&key[..4])
                );
                if ws_up && ws_run.as_ref().is_some_and(|w| w.request(request)) {
                    asked.insert(next_req, ask);
                } else {
                    tracing::debug!("[runner] WS 撮合发不出去，改走 HTTP");
                    connect_over_http(ask, &client, &identity, &dir, &routes, &wire);
                }
            }
            // WS 没应答（半开连接等）：退回一次 HTTP
            let late: Vec<i64> = asked
                .iter()
                .filter(|(_, a)| a.at.elapsed() >= CONNECT_REPLY_TIMEOUT)
                .map(|(req, _)| *req)
                .collect();
            for req in late {
                if let Some(ask) = asked.remove(&req) {
                    connect_over_http(ask, &client, &identity, &dir, &routes, &wire);
                }
            }

            // 4) 等下一轮：事件来了立刻醒，否则按「有没有对端还没连上」选节拍
            let mut period = if any_peer_unconnected(&wire, &dir).await {
                TICK_ACTIVE
            } else {
                TICK_IDLE
            };
            // 换网后等 WS 上报有 10 秒兜底：别让空闲时的 30 秒节拍拖慢兜底
            if let Some(since) = announce_since {
                let left = Duration::from_secs(10).saturating_sub(since.elapsed());
                period = period.min(left.max(Duration::from_millis(20)));
            }
            // 断开宽限期到点时要准时提示，同样别被 30 秒节拍拖慢
            if let Some(since) = ws_down_since {
                if !ws_down_notified {
                    let left = WS_DOWN_NOTIFY.saturating_sub(since.elapsed());
                    period = period.min(left.max(Duration::from_millis(20)));
                }
            }
            let closed = match ws_run.as_mut() {
                Some(run) => tokio::select! {
                    _ = tokio::time::sleep(period) => false,
                    _ = netwatch.changed() => {
                        net_changed = true;
                        false
                    }
                    Some(key) = wake_rx.recv() => {
                        woken.push(key);
                        false
                    }
                    item = run.rx.recv() => {
                        match item {
                            Some(item) => {
                                pending = Some(item);
                                false
                            }
                            // 通道关了 = 后台任务已经彻底退出。不处理的话下一轮
                            // select! 会立刻返回，变成 100% CPU 的空转且永不重连。
                            None => true,
                        }
                    }
                },
                None => {
                    tokio::select! {
                        _ = tokio::time::sleep(period) => {}
                        Some(key) = wake_rx.recv() => woken.push(key),
                        _ = netwatch.changed() => net_changed = true,
                    }
                    false
                }
            };
            if closed {
                tracing::warn!("[runner] 长连接任务已退出，5 秒后重建");
                ws_run = None;
                ws_retry_at = Some(Instant::now() + Duration::from_secs(5));
            }
        }

        notify.say("· 会话已停止");
    }
}

struct Asked {
    key: [u8; 32],
    ip: std::net::Ipv4Addr,
    target: crate::identity::NodeId,
    at: Instant,
}

/// 撮合应答：记下对端此刻的地址并朝它握手。
fn apply_reply(
    ask: &Asked,
    addrs: Vec<SocketAddr>,
    dir: &SharedDirectory,
    routes: &SharedRoutes,
    wire: &Arc<WirePeer>,
) {
    if addrs.is_empty() {
        return;
    }
    {
        let mut guard = dir.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(&ask.ip) {
            let rec = PeerRecord {
                node_id: entry.node_id.clone(),
                name: entry.name.clone(),
                pubkey: Some(entry.pubkey),
                virtual_ip: ask.ip,
                candidates: addrs.iter().map(ToString::to_string).collect(),
                online: true,
            };
            guard.upsert(&rec);
        }
        sync_routes(&guard, routes);
    }
    let (wire, key) = (wire.clone(), ask.key);
    // 撮合应答常比直连握手慢一步：会话已经建好就不要再开一轮握手，
    // 并发的多把会话会把三槽表挤乱（双方各发各的、回包解不开）。
    tokio::spawn(async move {
        if wire.has_usable_session(&key).await {
            return;
        }
        if let Err(e) = wire.connect(key, &addrs).await {
            tracing::debug!("[runner] 握手失败：{e:#}");
        }
    });
}

fn connect_over_http(
    ask: Asked,
    client: &SignalClient,
    identity: &Identity,
    dir: &SharedDirectory,
    routes: &SharedRoutes,
    wire: &Arc<WirePeer>,
) {
    let (client, identity) = (client.clone(), identity.clone());
    let (dir, routes, wire) = (dir.clone(), routes.clone(), wire.clone());
    tokio::spawn(async move {
        match client.connect(&identity, &ask.target).await {
            Ok(reply) => apply_reply(&ask, reply.socket_addrs(), &dir, &routes, &wire),
            Err(e) => tracing::debug!("[runner] 撮合失败：{e:#}"),
        }
    });
}

/// 处理一条事件。v2 只关心「对端是谁、地址是多少」。
fn on_event(
    event: &Event,
    net: Option<crate::route::Cidr>,
    dir: &SharedDirectory,
    routes: &SharedRoutes,
    wire: &Arc<WirePeer>,
) -> bool {
    match event.kind.as_str() {
        "peer_removed" => {
            let Some(node_id) = event.str("node_id") else {
                return false;
            };
            let mut guard = dir.write().unwrap_or_else(|e| e.into_inner());
            let gone = guard
                .iter()
                .find(|(_, e)| e.node_id == node_id)
                .map(|(ip, _)| *ip);
            if let Some(ip) = gone {
                guard.remove(&ip);
                sync_routes(&guard, routes);
            }
        }
        // 对端上线 / 换地址：更新目录。建连不靠这个——来包时 pump 按目录直接握手。
        "peer_online" | "punch_info" => {
            let Some(rec) = record_from_event(event, net) else {
                return false;
            };
            let changed = {
                let mut guard = dir.write().unwrap_or_else(|e| e.into_inner());
                guard.upsert(&rec)
            };
            if changed {
                let guard = dir.read().unwrap_or_else(|e| e.into_inner());
                sync_routes(&guard, routes);
            }
        }
        // 对端要求撮合：**必须也向它的候选发探针**。
        //
        // 只等它打过来是不够的：对称 NAT / 双硬 NAT 下，只有我们这边也发过包，
        // 对方的入包才会被自己那侧的 NAT 放行。设计稿 §3 的「收到推送立即发探针」
        // 就是这个意思。
        "punch_request" => {
            let Some(rec) = record_from_event(event, net) else {
                return false;
            };
            // 事件不带公钥：只认目录里（注册时验过签）的那把
            let (key, known) = {
                let guard = dir.read().unwrap_or_else(|e| e.into_inner());
                match guard.get(&rec.virtual_ip) {
                    Some(e) if e.node_id == rec.node_id => (e.pubkey, e.candidates.clone()),
                    _ => return false,
                }
            };
            // 事件里的地址是此刻的，排在前面；目录里的兜底
            let mut endpoints: Vec<SocketAddr> = rec
                .candidates
                .iter()
                .filter_map(|c| c.trim().parse().ok())
                .collect();
            for addr in known {
                if !endpoints.contains(&addr) {
                    endpoints.push(addr);
                }
            }
            if endpoints.is_empty() {
                return false;
            }
            let wire = wire.clone();
            tracing::debug!(
                "[runner] 收到 punch_request remote={} 候选={endpoints:?}",
                hex::encode(&key[..4])
            );
            // 对端明确在找人打洞：哪怕我方还挂着一条“可用”会话，也重新握手。
            //
            // 以前“有会话就只发保活开孔”的优化有致命盲区：那条会话可能是
            // 跨运营商 v6 的黑洞路径或半死路径，对端正是因为收不到才发起撮合；
            // 我方只往旧路径发空包，永远不会切回可用的 v4（实测 ping 通几秒
            // 后失联、每 10 秒重连一次）。新握手走 v4 优先；同时发起的两把
            // 会话由 `SessionTable::heard` 的跟随提升和 `cancel_pending` 收敛。
            // 这里不能再反过来触发撮合。
            tokio::spawn(async move {
                if let Err(e) = wire.connect(key, &endpoints).await {
                    tracing::debug!("[runner] 应答撮合失败：{e:#}");
                }
            });
            return true;
        }
        _ => {}
    }
    false
}

/// 有在线、但还没有会话的对端吗（只用来选定时器节拍，不影响正确性）。
async fn any_peer_unconnected(wire: &Arc<WirePeer>, dir: &SharedDirectory) -> bool {
    let keys: Vec<[u8; 32]> = {
        let guard = dir.read().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .filter(|(_, e)| e.online)
            .map(|(_, e)| e.pubkey)
            .collect()
    };
    for key in keys {
        if !wire.has_session(&key).await {
            return true;
        }
    }
    false
}

/// 把目录同步到 pump 的摊平映射表。
///
/// 全量重建而不是增量：目录最多几十个对端，重建比维护三份 diff 便宜，
/// 也不会出现「某次更新忘了刷」的漏。
fn sync_routes(dir: &Directory, routes: &SharedRoutes) {
    let mut table = routes.write().unwrap_or_else(|e| e.into_inner());
    table.clear();
    for (ip, entry) in dir.iter() {
        table.add(*ip, entry.pubkey, entry.candidates.clone());
    }
}

/// 事件字段拼成目录记录。
///
/// `punch_info` 用 `from/name/candidates`，`peer_online` 用 `node_id/virtual_ip`，
/// 这里统一。
fn record_from_event(event: &Event, net: Option<crate::route::Cidr>) -> Option<PeerRecord> {
    let raw = event
        .str("node_id")
        .or_else(|| event.str("from"))
        .or_else(|| event.str("id"))?;
    let node_id = crate::identity::NodeId::parse(raw)?;
    let ip = event
        .str("virtual_ip")
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .or_else(|| {
            net.map(|cidr| crate::identity::derive_virtual_ip(&node_id, cidr.base, cidr.prefix, 0))
        })?;
    Some(PeerRecord {
        node_id: node_id.to_string(),
        name: event
            .str("name")
            .or_else(|| event.str("from_name"))
            .unwrap_or("")
            .to_string(),
        pubkey: verified_key(event, &node_id.to_string()),
        virtual_ip: ip,
        candidates: event.strings("candidates").to_vec(),
        online: true,
    })
}

/// 事件里的 X25519 公钥只有带着能验过的绑定签名才采用。
fn verified_key(event: &Event, node_id: &str) -> Option<[u8; 32]> {
    let key = parse_key(event.str("x25519")?)?;
    let (ed, sig) = (event.str("pubkey")?, event.str("xsig")?);
    (!ed.is_empty() && !sig.is_empty() && binding_ok(node_id, ed, &key, sig)).then_some(key)
}

fn parse_key(text: &str) -> Option<[u8; 32]> {
    hex::decode(text.trim()).ok()?.try_into().ok()
}

/// 注册回包里的对端 → 目录记录。
///
/// 两件事在这里做，而不是在目录里：**验绑定**与**过滤协议版本**。
/// 验绑定是防「恶意 / 被攻破的信令服务器」的唯一手段——它可以塞给你任意公钥，
/// 但它伪造不出 node_id 对应私钥对绑定内容的签名。
fn peer_record(peer: &PeerInfo) -> Option<PeerRecord> {
    if peer.protocol != 0 && peer.protocol < PROTOCOL_VERSION {
        tracing::info!(
            "[runner] 跳过 {}：对端协议版本 {}，本机 {}",
            peer.node_id,
            peer.protocol,
            PROTOCOL_VERSION
        );
        return None;
    }
    let pubkey = parse_key(&peer.x25519);
    if let Some(key) = pubkey {
        if !binding_ok(&peer.node_id, &peer.pubkey, &key, &peer.xsig) {
            tracing::warn!(
                "[runner] 丢弃 {}：X25519 绑定签名校验失败（信令可能被改过）",
                peer.node_id
            );
            return None;
        }
    }
    Some(PeerRecord {
        node_id: peer.node_id.clone(),
        name: peer.name.clone(),
        pubkey,
        virtual_ip: peer
            .virtual_ip
            .parse::<Ipv4Addr>()
            .unwrap_or(Ipv4Addr::UNSPECIFIED),
        candidates: peer.candidates.clone(),
        online: peer.online,
    })
}

/// 校验「这个 node_id 确实拥有这把 X25519 公钥」。
///
/// `xsig` 是节点的 Ed25519 身份对 `qp2p-x25519|<node_id>|hex(pub)` 的签名。
/// 另外顺带自查 `node_id == sha256(ed_pubkey)[..32]`——服务端注册时也查，
/// 但这里自己查一遍，服务端被改时也能挡住。
///
/// 空 `xsig` 视为对端/服务端太旧，放行但记一条 warning：那种情况下 MITM
/// 确实防不住，只能靠升级服务端（2.8.14+）。
fn binding_ok(node_id: &str, ed_pubkey: &str, x25519: &[u8; 32], xsig: &str) -> bool {
    if xsig.is_empty() || ed_pubkey.is_empty() {
        tracing::debug!("[runner] {node_id} 没有绑定签名（服务端低于 2.8.14？），跳过校验");
        return true;
    }
    let Ok(ed) = hex::decode(ed_pubkey.trim()) else {
        return false;
    };
    let Ok(ed) = <[u8; 32]>::try_from(ed) else {
        return false;
    };
    if NodeId::from_pubkey(&ed).to_string() != node_id {
        return false;
    }
    let Ok(sig) = hex::decode(xsig.trim()) else {
        return false;
    };
    let Ok(sig) = <[u8; 64]>::try_from(sig) else {
        return false;
    };
    Identity::verify(&ed, &binding_message(node_id, x25519), &sig)
}

/// 注册失败后的重试间隔：60 → 120 → 240 → 480 → 600 秒。
fn register_retry_gap(fails: u32) -> Duration {
    let exp = fails.saturating_sub(1).min(4);
    Duration::from_secs(60 * (1u64 << exp)).min(REGISTER_RETRY_MAX)
}

/// 上报的候选：公网映射 + 本机网卡地址（外加显式绑定时的那个地址）。
///
/// 公网映射必须是「隧道这个 socket」问出来的——另起端口学到的属于那个端口。
fn candidates_of(
    wire: &WirePeer,
    public: Option<SocketAddr>,
    extra: &[std::net::IpAddr],
) -> Vec<String> {
    crate::socket::v2_candidates(wire, public, extra)
}

/// 本机地址快照：候选里的本机部分（不含 STUN 公网映射）+ 系统选路的出口源地址。
///
/// 用来判断 netlink 的链路/路由通知是不是真的换网了：DHCP 续租、路由刷新、
/// 定时脚本之类也会让 netlink 冒事件，但本机地址集合不变；多 WAN 切换时接口
/// 地址可能都没变、只有默认路由变，所以把 `primary_ipv4` 也纳入快照
/// （Android 上 `extra` 是启动时固定的，切网也靠它发现）。
fn local_snapshot(wire: &WirePeer, extra: &[std::net::IpAddr]) -> Vec<String> {
    let mut snap = candidates_of(wire, None, extra);
    if let Some(ip) = crate::socket::primary_ipv4() {
        snap.push(format!("via {ip}"));
    }
    snap.sort();
    snap.dedup();
    snap
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_backoff_grows_then_caps() {
        let secs: Vec<u64> = (1..8).map(|n| register_retry_gap(n).as_secs()).collect();
        assert_eq!(secs, vec![60, 120, 240, 480, 600, 600, 600]);
    }

    #[test]
    fn event_records_need_a_pubkey_to_be_useful() {
        // 没有 x25519 的对端进不了目录（没法握手），但节点本身仍会被记录下来
        let mut map = serde_json::Map::new();
        map.insert("from".into(), serde_json::Value::String("aa".repeat(16)));
        map.insert(
            "candidates".into(),
            serde_json::Value::Array(vec![serde_json::Value::String("1.2.3.4:5".into())]),
        );
        map.insert(
            "virtual_ip".into(),
            serde_json::Value::String("10.0.0.2".into()),
        );
        let event = Event {
            seq: 1,
            kind: "punch_info".into(),
            data: map,
        };
        let rec = record_from_event(&event, None).expect("能解析出虚拟地址");
        assert!(rec.pubkey.is_none());
        assert_eq!(rec.candidates, vec!["1.2.3.4:5".to_string()]);
        assert_eq!(rec.virtual_ip, Ipv4Addr::new(10, 0, 0, 2));
    }
}
