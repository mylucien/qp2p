//! 会话：一次 Noise 握手换来的对称密钥 + 两端索引 + 当前端点。
//!
//! 关键点是**会话与 socket 解耦**：会话只记 `endpoint`，不持有 socket。
//! 对端漫游（换了源地址）时，同一个会话仍然能解密它发来的包，于是直接更新
//! `endpoint`，不需要重新握手。这也是把索引做成随机 u32 的原因——重连时不会
//! 和旧会话撞号。

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rustc_hash::FxHashMap;

use super::replay::ReplayWindow;

/// 单向流量时，收方补一个空包的时间。
///
/// 没有这个，纯「只发不收」的应用（推大文件、单向推流）会让发方以为对端死了：
/// 我们的数据面没有 QUIC 那种连接级 ack，「发了没收到」本身分不清是链路坏还是
/// 对端无话可说。让收方每隔一秒回一个空包，这个判断才成立。
pub const KEEPALIVE_AFTER: Duration = Duration::from_secs(1);
/// 保活时机的随机抖动上限。
///
/// 几十个节点如果都在「收到包之后整 1 秒」回空包，同时在线时会在边缘形成
/// 整齐的小脉冲——那本身就是个指纹。给每条会话错开 0~600 ms。
const KEEPALIVE_JITTER_MS: u64 = 600;
/// 发了包、却这么久没收到任何合法包 → 判定可疑，丢掉会话让下个包重新握手。
///
/// 必须大于「保活上限 + 一个 RTT」：对端收到数据后最迟在
/// `KEEPALIVE_AFTER + KEEPALIVE_JITTER_MS`（1.6 秒）才回空包，再算上往返，
/// 高 RTT 链路（4G 常见 200~400 ms）在 1.5 秒阈值下必然被误杀。
/// 3 秒覆盖到 RTT 1.4 秒，仍远小于 TCP 重传超时。**待 netem 实测后再按
/// srtt 自适应**（我们的数据面没有 ack，拿不到 srtt，只能先保守固定）。
pub const SUSPECT_AFTER: Duration = Duration::from_secs(3);

/// 到点就该重协商，避免同一把密钥用太久。
pub const REKEY_AFTER: Duration = Duration::from_secs(120);
/// 超过这个时间还没重协商成功的会话不再用来发新包（还能收，避免把在途数据掐断）。
pub const REKEY_GRACE: Duration = Duration::from_secs(180);

pub struct Session {
    /// 我们自己分配的索引：对端发来的包里 `receiver_index` 应该等于它。
    pub local_index: u32,
    /// 对端分配的索引：我们发包时写进 `receiver_index`。
    pub remote_index: u32,
    /// 对端静态公钥（会话表的另一个键）。
    pub remote_public: [u8; 32],
    /// 当前对端地址。漫游时会被就地更新。
    pub endpoint: SocketAddr,
    /// 发出去的包数（诊断用，也是重协商的第二个触发条件）。
    pub sent: u64,
    /// 收到的包数。
    pub received: u64,
    established: Instant,
    last_active: Instant,
    /// 上一次收到包的时刻（发空包保活的判据）
    last_recv: Instant,
    /// 上一次发出包的时刻
    last_send: Instant,
    /// 下一次该补保活的时刻（带抖动，收到包时重算）
    keepalive_due: Instant,
    /// 上次收到包之后又发出去了几个包（不包含空保活）
    sent_since_recv: u64,
    /// 第一个还没得到任何回应的数据包是什么时候发的
    unanswered_since: Option<Instant>,
    /// 最近一次收到**非空**数据（空保活不算，否则两端会无限互 ping）
    last_data_recv: Option<Instant>,
    /// 本机是不是这条会话的握手发起方（只有发起方提前重协商）
    pub initiator: bool,
    /// 上次因为静默太久而刷新打洞是什么时候
    refreshed: Option<Instant>,
    transport: snow::StatelessTransportState,
    send_counter: u64,
    replay: ReplayWindow,
}

impl Session {
    pub fn new(
        local_index: u32,
        remote_index: u32,
        remote_public: [u8; 32],
        endpoint: SocketAddr,
        transport: snow::StatelessTransportState,
    ) -> Self {
        let now = Instant::now();
        Self {
            local_index,
            remote_index,
            remote_public,
            endpoint,
            sent: 0,
            received: 0,
            established: now,
            last_active: now,
            last_recv: now,
            last_send: now,
            keepalive_due: now + keepalive_gap(),
            sent_since_recv: 0,
            unanswered_since: None,
            last_data_recv: None,
            initiator: false,
            refreshed: None,
            transport,
            send_counter: 0,
            replay: ReplayWindow::new(),
        }
    }

    /// 下一个要用的发送计数（报文头要先写它，再由 [`Session::seal`] 递增）。
    pub fn next_counter(&self) -> u64 {
        self.send_counter
    }

    /// 加密一个内层包。返回密文长度，密文写进 `out`。
    pub fn seal(&mut self, plain: &[u8], out: &mut [u8]) -> Result<usize> {
        let counter = self.send_counter;
        let n = self
            .transport
            .write_message(counter, plain, out)
            .context("会话加密失败")?;
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .context("会话计数器溢出，必须重协商")?;
        self.sent = self.sent.saturating_add(1);
        let now = Instant::now();
        self.last_send = now;
        if is_data(plain) {
            self.last_active = now;
            self.unanswered_since.get_or_insert(now);
        }
        // 空包是保活，不算「发了数据等回应」
        if !plain.is_empty() {
            self.sent_since_recv = self.sent_since_recv.saturating_add(1);
        }
        Ok(n)
    }

    /// 解密一个内层包。`counter` 由报文头给出，会先过重放窗口。
    pub fn open(&mut self, counter: u64, ciphertext: &[u8], out: &mut [u8]) -> Result<usize> {
        // **先解密、再记账**。反过来的话，任何能发出「receiver_index + 大 counter」
        // 的伪造包都能把窗口推到高位并清空位图，之后所有正常包都被判成重放——
        // 链路上一看得到索引的人就能把这条会话打瘫。
        let n = self
            .transport
            .read_message(counter, ciphertext, out)
            .context("会话解密失败（报文被改或密钥已换）")?;
        if !self.replay.check_and_update(counter) {
            anyhow::bail!("重放包（counter={counter}）");
        }
        self.received = self.received.saturating_add(1);
        self.heard(is_data(&out[..n]));
        Ok(n)
    }

    /// 收到了对端的合法包（可能是同一对端的另一把会话密钥收到的）
    fn heard(&mut self, data: bool) {
        let now = Instant::now();
        self.last_recv = now;
        self.sent_since_recv = 0;
        self.unanswered_since = None;
        if data {
            self.last_active = now;
            self.last_data_recv = Some(now);
            self.keepalive_due = now + keepalive_gap();
        }
    }

    /// 对端在另一把（旧）会话上发来了包：当前会话还没收到过对端，但「对端活着」
    /// 要记到它头上。保留原来的保活时刻——旧会话连续来包不能把 `keepalive_due`
    /// 无限往后推，否则新会话永远发不出保活、对端也就一直切不过来。
    fn peer_heard_on_other(&mut self, data: bool) {
        let due = self.keepalive_due;
        self.heard(data);
        if data {
            self.keepalive_due = self.keepalive_due.min(due);
        }
    }

    /// 静默久到 NAT 映射可能已经回收：发包的同时应该并行重新打洞。
    /// 返回 `true` 时记下时间，3 秒内不再重复。
    pub fn take_stale(&mut self) -> bool {
        let stale = self.last_recv.elapsed() >= STALE_AFTER
            && self.refreshed.is_none_or(|t| t.elapsed() >= SUSPECT_AFTER);
        if stale {
            self.refreshed = Some(Instant::now());
        }
        stale
    }

    /// 正在因静默过久重新打洞，且旧路径还没有任何回应。
    pub fn repunching(&self) -> bool {
        self.refreshed
            .is_some_and(|t| t.elapsed() < SUSPECT_AFTER && self.last_recv < t)
    }

    /// 对端在另一个地址上成功解出了包：就地更新端点（漫游）。
    pub fn roam_to(&mut self, endpoint: SocketAddr) -> bool {
        if self.endpoint == endpoint {
            return false;
        }
        self.endpoint = endpoint;
        self.last_active = Instant::now();
        true
    }

    /// 只有收、没有发：该补一个空包，否则对端会把「发了没回应」当成黑洞。
    ///
    /// 判据是「上一次发比上一次收更早」——发完之后又收到了，就说明对端在回话，
    /// 不需要我们保活。
    pub fn needs_keepalive(&self, now: Instant) -> bool {
        self.last_data_recv.is_some_and(|d| self.last_send <= d) && now >= self.keepalive_due
    }

    /// 发了数据却很久没收到任何包：链路多半是黑洞，丢掉会话让下个包重新握手。
    ///
    /// 阈值必须大于 [`KEEPALIVE_AFTER`]：对端收到数据后会在一秒内回空包，
    /// 正常单向流量因此永远不会触发这里。
    pub fn suspicious(&self, now: Instant) -> bool {
        self.unanswered_since
            .is_some_and(|t| now.saturating_duration_since(t) >= SUSPECT_AFTER)
    }

    /// 该不该重新握手。
    pub fn needs_rekey(&self) -> bool {
        self.established.elapsed() >= REKEY_AFTER
    }

    /// 连「宽限期」都过了：不再用它发新包。
    pub fn expired_for_send(&self) -> bool {
        self.established.elapsed() >= REKEY_GRACE
    }

    pub fn idle_for(&self) -> Duration {
        self.last_active.elapsed()
    }

    pub fn age(&self) -> Duration {
        self.established.elapsed()
    }

    /// 会话建立的时刻：收到数据时用来判断哪一轮并行握手已经多余。
    pub fn established_at(&self) -> Instant {
        self.established
    }
}

/// 这么久没收到对端任何包，就不再相信 NAT 映射还在（常见回收时间 30 秒起）。
pub const STALE_AFTER: Duration = Duration::from_secs(25);

/// 内层载荷是不是真数据。空包或首字节版本号为 0 的是保活填充。
pub fn is_data(plain: &[u8]) -> bool {
    plain.first().is_some_and(|b| b >> 4 != 0)
}

/// 会话表。每个对端最多三把会话：current 用来发，previous / next 只用来收。
#[derive(Default)]
pub struct SessionTable {
    by_index: FxHashMap<u32, Session>,
    by_remote: FxHashMap<[u8; 32], Slots>,
}

#[derive(Clone, Copy)]
struct Slots {
    current: u32,
    previous: Option<u32>,
    next: Option<u32>,
}

impl SessionTable {
    /// 本机发起并收到 resp 的会话：立刻启用，旧的降为 previous。
    pub fn insert(&mut self, mut session: Session) {
        session.initiator = true;
        self.promote(session.remote_public, session.local_index);
        self.by_index.insert(session.local_index, session);
    }

    /// 应答对端 init 建出的会话：对端用它发来数据之前不替换 current，
    /// 否则重放一个旧 init 就能顶掉正在用的会话。
    pub fn insert_responder(&mut self, session: Session) {
        let index = session.local_index;
        tracing::debug!(
            "[sess] 新建应答会话 remote={} local_idx={index:#x}",
            hex::encode(&session.remote_public[..4]),
        );
        match self.by_remote.get_mut(&session.remote_public) {
            Some(slots) => {
                if let Some(old) = slots.next.replace(index) {
                    self.by_index.remove(&old);
                }
            }
            None => {
                self.by_remote.insert(
                    session.remote_public,
                    Slots {
                        current: index,
                        previous: None,
                        next: None,
                    },
                );
            }
        }
        self.by_index.insert(index, session);
    }

    fn promote(&mut self, remote: [u8; 32], index: u32) {
        let slots = self.by_remote.entry(remote).or_insert(Slots {
            current: index,
            previous: None,
            next: None,
        });
        if slots.current == index {
            return;
        }
        tracing::debug!(
            "[sess] 切换活动会话 remote={} {:#x} → {index:#x} (prev={:?} next={:?})",
            hex::encode(&remote[..4]),
            slots.current,
            slots.previous,
            slots.next,
        );
        if slots.next == Some(index) {
            slots.next = None;
        }
        let old_prev = slots.previous.replace(slots.current);
        slots.current = index;
        // 从 previous 提升时 old_prev 就是 index 自己：不能把它从 by_index 删掉
        if let Some(old) = old_prev {
            if old != index {
                self.by_index.remove(&old);
            }
        }
    }

    /// 某条会话解密成功后调用。
    ///
    /// 来包落在 current / next，或落在**还年轻**的 previous 上，都把它提为 current：
    /// 双方同时发起握手时会各有一把「自己发起」的会话，各自都往自己的那把发；
    /// 如果只提升 next，对端在另一把上发来的数据不会改变我方发包选的那把，
    /// 于是两边永远发在两个不同的会话上，回包互相解不开，3 秒后双双判黑洞。
    /// 跟随对端实际用来发包的会话（WireGuard 的做法），两边自然收敛到同一把。
    ///
    /// 例外：已经到重协商年龄（`>= REKEY_AFTER`）的旧 previous **不再**把 current
    /// 抢回去。重协商刚把新会话设成 current、对端还在旧会话上发包时，如果旧会话
    /// 一收到包就提回 current，下一拍 `due_rekey` 又看到旧会话到龄 → 每秒重握手
    /// 一次（2026-12-31 实测日志每秒一条「直连已建立」）。旧会话仍照常收包
    /// （previous 槽能解密），只是发包继续用新会话，直到对端也切到新会话。
    pub fn heard(&mut self, remote: &[u8; 32], index: u32, data: bool) {
        let Some(slots) = self.by_remote.get(remote).copied() else {
            return;
        };
        if slots.current != index {
            let promote = slots.next == Some(index)
                || self
                    .by_index
                    .get(&index)
                    .is_some_and(|s| s.age() < REKEY_AFTER);
            if promote {
                self.promote(*remote, index);
            } else if let Some(current) = self.by_index.get_mut(&slots.current) {
                // 不抢回 current，但对端确实还活着：清掉新会话的可疑计时，并让它
                // 回一个保活，对端收到后才会切过来
                current.peer_heard_on_other(data);
            }
        }
        if let Some(session) = self.by_index.get_mut(&index) {
            session.heard(data);
        }
    }

    /// 该提前重协商的会话（本机发起、到龄、最近还有数据）。
    pub fn due_rekey(&self) -> Vec<([u8; 32], SocketAddr)> {
        self.current()
            .filter(|s| s.initiator && s.needs_rekey() && s.idle_for() < SUSPECT_AFTER)
            .map(|s| (s.remote_public, s.endpoint))
            .collect()
    }

    pub fn endpoints(&self) -> Vec<([u8; 32], SocketAddr)> {
        self.current()
            .map(|s| (s.remote_public, s.endpoint))
            .collect()
    }

    fn current(&self) -> impl Iterator<Item = &Session> {
        self.by_remote
            .values()
            .filter_map(|s| self.by_index.get(&s.current))
    }

    /// 这个对端现在有没有**还能发包**的会话。`None` = 没有会话。
    pub fn usable(&self, remote: &[u8; 32]) -> Option<bool> {
        let index = self.by_remote.get(remote)?.current;
        self.by_index.get(&index).map(|s| !s.expired_for_send())
    }

    /// 表里有没有这个对端（按静态公钥认）的会话。
    pub fn contains_remote(&self, remote: &[u8; 32]) -> bool {
        self.by_remote.contains_key(remote)
    }

    pub fn by_index(&mut self, index: u32) -> Option<&mut Session> {
        self.by_index.get_mut(&index)
    }

    pub fn by_remote(&mut self, remote: &[u8; 32]) -> Option<&mut Session> {
        let index = self.by_remote.get(remote)?.current;
        self.by_index.get_mut(&index)
    }

    /// 摘掉这个对端的全部会话。
    pub fn remove_remote(&mut self, remote: &[u8; 32]) {
        if let Some(s) = self.by_remote.remove(remote) {
            for i in [Some(s.current), s.previous, s.next].into_iter().flatten() {
                self.by_index.remove(&i);
            }
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn maintain(
        &mut self,
        now: Instant,
    ) -> (Vec<(SocketAddr, [u8; 32])>, Vec<([u8; 32], SocketAddr)>) {
        let keepalive = self
            .current()
            .filter(|s| s.needs_keepalive(now))
            .map(|s| (s.endpoint, s.remote_public))
            .collect();
        let suspect: Vec<([u8; 32], SocketAddr)> = self
            .current()
            .filter(|s| s.suspicious(now))
            .map(|s| (s.remote_public, s.endpoint))
            .collect();
        for (remote, _) in &suspect {
            tracing::info!(
                "[sess] 摘除会话 remote={}：发了没回应",
                hex::encode(&remote[..4])
            );
            self.remove_remote(remote);
        }
        (keepalive, suspect)
    }

    /// 丢掉空闲太久的会话（不检测、不保活，下次有包再握）。
    pub fn drop_idle(&mut self, idle: Duration) -> usize {
        // 0 = 保持在线（从不断开）：GUI「空闲断开 0」与 `--idle 0` 都靠这个语义
        if idle.is_zero() {
            return 0;
        }
        let stale: Vec<[u8; 32]> = self
            .current()
            .filter(|s| s.idle_for() >= idle)
            .map(|s| s.remote_public)
            .collect();
        for remote in &stale {
            self.remove_remote(remote);
        }
        stale.len()
    }

    pub fn len(&self) -> usize {
        self.by_remote.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_remote.is_empty()
    }

    /// 找到一个「可用且不撞号」的本地索引。
    /// 分配一个新的接收索引。
    ///
    /// 用 32 位随机数而不是自增：会话表里已有的要避开，同时**和正在握手的
    /// pending 索引撞车的概率是 2^-32**——撞了会覆盖掉那条握手的中间状态。
    /// 这里不引用 pending 表（两张表各自的锁顺序不能互相嵌套），靠随机性覆盖。
    pub fn fresh_index(&self) -> u32 {
        loop {
            let candidate = rand::random::<u32>();
            // 0 留给「未分配」，避免和默认值混淆
            if candidate != 0 && !self.by_index.contains_key(&candidate) {
                return candidate;
            }
        }
    }
}

/// 一次保活的间隔：基准 + 0~600 ms 抖动。
fn keepalive_gap() -> Duration {
    let jitter = rand::random::<u64>() % KEEPALIVE_JITTER_MS.max(1);
    KEEPALIVE_AFTER + Duration::from_millis(jitter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::handshake::{default_psk, prologue, Handshake};
    use crate::wire::keys::StaticKeys;

    fn endpoint() -> SocketAddr {
        "127.0.0.1:51820".parse().unwrap()
    }

    /// 用真实握手造一对会话，验证加解密、重放拒绝、漫游更新端点。
    #[test]
    fn sessions_seal_open_and_roam() {
        let a = StaticKeys::generate();
        let b = StaticKeys::generate();
        let pro = prologue("home");
        let psk = default_psk("home", b.public());

        let mut init = Handshake::initiator(&a, b.public(), &psk, &pro).unwrap();
        let mut resp = Handshake::responder(&b, &psk, &pro).unwrap();

        let mut buf = [0u8; 256];
        let n = init.write_message(&[], &mut buf).unwrap();
        let mut payload = [0u8; 256];
        resp.read_message(&buf[..n], &mut payload).unwrap();
        let n2 = resp.write_message(&[], &mut buf).unwrap();
        init.read_message(&buf[..n2], &mut payload).unwrap();

        let mut alice = Session::new(
            1001,
            2002,
            *b.public(),
            endpoint(),
            init.into_transport().unwrap(),
        );
        let mut bob = Session::new(
            2002,
            1001,
            *a.public(),
            endpoint(),
            resp.into_transport().unwrap(),
        );

        let mut ct = [0u8; 256];
        let mut out = [0u8; 256];
        let clen = alice.seal(b"ping", &mut ct).unwrap();
        let plen = bob.open(0, &ct[..clen], &mut out).unwrap();
        assert_eq!(&out[..plen], b"ping");

        // 同一个 counter 再来一次 = 重放
        assert!(bob.open(0, &ct[..clen], &mut out).is_err());

        // 漫游：bob 看到的源地址变了，但密钥没变
        let moved: SocketAddr = "10.0.0.9:6000".parse().unwrap();
        assert!(bob.roam_to(moved));
        assert_eq!(bob.endpoint, moved);
        assert!(!bob.roam_to(moved), "同一地址不该算漫游");
    }

    /// 单向流量：只收的一方该补保活，只发的一方在没回应时被判可疑。
    #[test]
    fn keepalive_and_suspect_split_one_way_traffic() {
        let a = StaticKeys::generate();
        let b = StaticKeys::generate();
        let pro = prologue("home");
        let psk = default_psk("home", b.public());
        let mut init = Handshake::initiator(&a, b.public(), &psk, &pro).unwrap();
        let mut resp = Handshake::responder(&b, &psk, &pro).unwrap();
        let mut buf = [0u8; 256];
        let n = init.write_message(&[], &mut buf).unwrap();
        let mut payload = [0u8; 256];
        resp.read_message(&buf[..n], &mut payload).unwrap();
        let n2 = resp.write_message(&[], &mut buf).unwrap();
        init.read_message(&buf[..n2], &mut payload).unwrap();

        let mut sender = Session::new(
            1,
            2,
            *b.public(),
            endpoint(),
            init.into_transport().unwrap(),
        );
        let mut receiver = Session::new(
            2,
            1,
            *a.public(),
            endpoint(),
            resp.into_transport().unwrap(),
        );
        let t0 = Instant::now();
        let mut ct = [0u8; 256];
        let mut out = [0u8; 256];

        // 发方向：发了一个包，对端还没回。刚发完不算可疑。
        let clen = sender.seal(b"data", &mut ct).unwrap();
        assert!(!sender.suspicious(t0));
        assert!(!sender.needs_keepalive(t0), "自己刚发过，不需要保活别人");

        // 收方向：收到了包、自己还没发过 → 一秒后要补保活
        receiver.open(0, &ct[..clen], &mut out).unwrap();
        assert!(!receiver.needs_keepalive(t0));
        assert!(receiver.needs_keepalive(t0 + Duration::from_secs(2)));

        // 发方向：2 秒还不该怀疑（高 RTT 链路上对端可能还没回）
        assert!(!sender.suspicious(t0 + Duration::from_secs(2)));
        // 过了 3 秒阈值才算黑洞
        assert!(sender.suspicious(t0 + Duration::from_secs(4)));
    }

    #[test]
    fn table_keeps_latest_session_per_peer() {
        let a = StaticKeys::generate();
        let b = StaticKeys::generate();
        let pro = prologue("home");
        let psk = default_psk("home", b.public());

        let build = || {
            let mut init = Handshake::initiator(&a, b.public(), &psk, &pro).unwrap();
            let mut resp = Handshake::responder(&b, &psk, &pro).unwrap();
            let mut buf = [0u8; 256];
            let n = init.write_message(&[], &mut buf).unwrap();
            let mut payload = [0u8; 256];
            resp.read_message(&buf[..n], &mut payload).unwrap();
            let n2 = resp.write_message(&[], &mut buf).unwrap();
            init.read_message(&buf[..n2], &mut payload).unwrap();
            init.into_transport().unwrap()
        };

        let mut table = SessionTable::default();
        let idx1 = table.fresh_index();
        table.insert(Session::new(idx1, 1, *b.public(), endpoint(), build()));
        let idx2 = table.fresh_index();
        assert_ne!(idx1, idx2, "新索引不能和现有会话撞号");
        table.insert(Session::new(idx2, 1, *b.public(), endpoint(), build()));

        assert_eq!(table.len(), 1, "同一对端只保留最新一条");
        assert!(table.by_remote(b.public()).is_some());
        assert!(table.by_index(idx1).is_some(), "上一把保留着收在途包");
        assert!(table.by_index(idx2).is_some());
        let idx3 = table.fresh_index();
        table.insert(Session::new(idx3, 1, *b.public(), endpoint(), build()));
        assert!(table.by_index(idx1).is_none(), "第三把进来，最老的退场");
    }

    /// 收到落在 previous / next / current 任意槽的包，都应把该会话提为
    /// current（跟随对端发包用的那一把），且不能误删被提升的会话。
    #[test]
    fn inbound_session_is_always_promoted_and_kept() {
        let a = StaticKeys::generate();
        let b = StaticKeys::generate();
        let pro = prologue("home");
        let psk = default_psk("home", b.public());
        let build = || {
            let mut init = Handshake::initiator(&a, b.public(), &psk, &pro).unwrap();
            let mut resp = Handshake::responder(&b, &psk, &pro).unwrap();
            let mut buf = [0u8; 256];
            let n = init.write_message(&[], &mut buf).unwrap();
            let mut payload = [0u8; 256];
            resp.read_message(&buf[..n], &mut payload).unwrap();
            let n2 = resp.write_message(&[], &mut buf).unwrap();
            init.read_message(&buf[..n2], &mut payload).unwrap();
            init.into_transport().unwrap()
        };

        let mut table = SessionTable::default();
        let first = table.fresh_index();
        table.insert(Session::new(first, 1, *b.public(), endpoint(), build()));
        let second = table.fresh_index();
        table.insert_responder(Session::new(second, 1, *b.public(), endpoint(), build()));

        // next 槽来包 → 提升为 current，旧的降为 previous
        table.heard(b.public(), second, true);
        assert_eq!(table.by_remote(b.public()).unwrap().local_index, second);
        assert!(
            table.by_index(first).is_some(),
            "降为 previous 的会话仍要能收包"
        );

        // previous 槽来包 → 反过来提升它，且不能把它自己从 by_index 删掉
        table.heard(b.public(), first, true);
        assert_eq!(table.by_remote(b.public()).unwrap().local_index, first);
        assert!(
            table.by_index(first).is_some(),
            "被提升的 previous 不能被误删"
        );
        assert!(table.by_index(second).is_some());
    }

    #[test]
    fn stale_previous_session_must_not_win_back_current() {
        let a = StaticKeys::generate();
        let b = StaticKeys::generate();
        let pro = prologue("home");
        let psk = default_psk("home", b.public());
        let build = || {
            let mut init = Handshake::initiator(&a, b.public(), &psk, &pro).unwrap();
            let mut resp = Handshake::responder(&b, &psk, &pro).unwrap();
            let mut buf = [0u8; 256];
            let n = init.write_message(&[], &mut buf).unwrap();
            let mut payload = [0u8; 256];
            resp.read_message(&buf[..n], &mut payload).unwrap();
            let n2 = resp.write_message(&[], &mut buf).unwrap();
            init.read_message(&buf[..n2], &mut payload).unwrap();
            init.into_transport().unwrap()
        };

        let mut table = SessionTable::default();
        let old = table.fresh_index();
        table.insert(Session::new(old, 1, *b.public(), endpoint(), build()));
        // 旧会话到龄：本该被重协商替换
        table.by_index(old).unwrap().established =
            Instant::now() - REKEY_AFTER - Duration::from_secs(1);
        let new = table.fresh_index();
        table.insert(Session::new(new, 2, *b.public(), endpoint(), build()));
        assert_eq!(table.by_remote(b.public()).unwrap().local_index, new);

        // 对端还在旧会话上发包：旧会话能收，但 current 必须保持新会话
        table.heard(b.public(), old, true);
        assert_eq!(
            table.by_remote(b.public()).unwrap().local_index,
            new,
            "到龄的旧 previous 不能抢回 current"
        );
        assert!(table.by_index(old).is_some(), "旧会话仍要能收在途包");
    }

    fn rekeyed_table() -> (SessionTable, [u8; 32], u32, u32) {
        let a = StaticKeys::generate();
        let b = StaticKeys::generate();
        let pro = prologue("home");
        let psk = default_psk("home", b.public());
        let build = || {
            let mut init = Handshake::initiator(&a, b.public(), &psk, &pro).unwrap();
            let mut resp = Handshake::responder(&b, &psk, &pro).unwrap();
            let (mut buf, mut payload) = ([0u8; 256], [0u8; 256]);
            let n = init.write_message(&[], &mut buf).unwrap();
            resp.read_message(&buf[..n], &mut payload).unwrap();
            let n = resp.write_message(&[], &mut buf).unwrap();
            init.read_message(&buf[..n], &mut payload).unwrap();
            init.into_transport().unwrap()
        };
        let mut t = SessionTable::default();
        let old = t.fresh_index();
        t.insert(Session::new(old, 1, *b.public(), endpoint(), build()));
        t.by_index(old).unwrap().established =
            Instant::now() - REKEY_AFTER - Duration::from_secs(1);
        let new = t.fresh_index();
        t.insert(Session::new(new, 2, *b.public(), endpoint(), build()));
        (t, *b.public(), old, new)
    }

    #[test]
    fn reply_on_old_session_clears_suspicion_on_current() {
        let (mut t, peer, old, _) = rekeyed_table();
        let mut out = [0u8; 64];
        t.by_remote(&peer).unwrap().seal(b"data", &mut out).unwrap(); // 在新会话上发
        t.heard(&peer, old, true); // 对端的回应还走在旧会话上
        let later = Instant::now() + Duration::from_secs(4);
        assert!(
            !t.by_remote(&peer).unwrap().suspicious(later),
            "收到了回应却仍判黑洞"
        );
    }

    #[test]
    fn data_on_old_session_triggers_keepalive_on_current() {
        let (mut t, peer, old, _) = rekeyed_table();
        t.heard(&peer, old, true); // 对端没切过来（确认空包丢了），单向往我方发
        let later = Instant::now() + Duration::from_secs(3);
        assert!(
            t.by_remote(&peer).unwrap().needs_keepalive(later),
            "不会在新会话上发任何东西，对端永远不切换"
        );
    }

    #[test]
    fn continuous_old_session_data_does_not_postpone_keepalive() {
        let (mut t, peer, old, _) = rekeyed_table();
        t.heard(&peer, old, true);
        let due = t.by_remote(&peer).unwrap().keepalive_due;
        t.heard(&peer, old, true);
        t.heard(&peer, old, true);
        // keepalive_gap 带随机抖动，可能取到更早的时刻，但绝不能晚于最初定下的 due
        assert!(
            t.by_remote(&peer).unwrap().keepalive_due <= due,
            "旧会话连续来包不能把新会话的保活时刻一直往后推"
        );
    }

    #[test]
    fn zero_idle_means_keep_online() {
        let a = StaticKeys::generate();
        let b = StaticKeys::generate();
        let pro = prologue("home");
        let psk = default_psk("home", b.public());
        let mut init = Handshake::initiator(&a, b.public(), &psk, &pro).unwrap();
        let mut resp = Handshake::responder(&b, &psk, &pro).unwrap();
        let mut buf = [0u8; 256];
        let n = init.write_message(&[], &mut buf).unwrap();
        let mut payload = [0u8; 256];
        resp.read_message(&buf[..n], &mut payload).unwrap();
        let n2 = resp.write_message(&[], &mut buf).unwrap();
        init.read_message(&buf[..n2], &mut payload).unwrap();

        let mut table = SessionTable::default();
        table.insert(Session::new(
            7,
            9,
            *b.public(),
            endpoint(),
            init.into_transport().unwrap(),
        ));
        // 0 = 保持在线（GUI「空闲断开 0」与 `--idle 0` 的语义）：刚建好也不会被摘
        assert_eq!(table.drop_idle(Duration::ZERO), 0);
        assert!(!table.is_empty());
    }
}
