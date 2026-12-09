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
        self.last_active = Instant::now();
        self.last_send = Instant::now();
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
        self.last_active = Instant::now();
        self.last_recv = Instant::now();
        self.sent_since_recv = 0;
        self.keepalive_due = self.last_recv + keepalive_gap();
        Ok(n)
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
        self.last_send <= self.last_recv && now >= self.keepalive_due
    }

    /// 发了数据却很久没收到任何包：链路多半是黑洞，丢掉会话让下个包重新握手。
    ///
    /// 阈值必须大于 [`KEEPALIVE_AFTER`]：对端收到数据后会在一秒内回空包，
    /// 正常单向流量因此永远不会触发这里。
    pub fn suspicious(&self, now: Instant) -> bool {
        self.sent_since_recv > 0 && now.duration_since(self.last_recv) >= SUSPECT_AFTER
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
}

/// 会话表。索引和公钥各建一份映射，两者指向同一个会话。
#[derive(Default)]
pub struct SessionTable {
    by_index: FxHashMap<u32, Session>,
    by_remote: FxHashMap<[u8; 32], u32>,
}

impl SessionTable {
    pub fn insert(&mut self, session: Session) {
        let index = session.local_index;
        let remote = session.remote_public;
        // 同一对端只留最新一条：旧会话的密钥在换新之后就该退场
        if let Some(old) = self.by_remote.insert(remote, index) {
            if old != index {
                self.by_index.remove(&old);
            }
        }
        self.by_index.insert(index, session);
    }

    /// 这个对端现在有没有**还能发包**的会话。`None` = 没有会话。
    pub fn usable(&self, remote: &[u8; 32]) -> Option<bool> {
        let index = *self.by_remote.get(remote)?;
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
        let index = *self.by_remote.get(remote)?;
        self.by_index.get_mut(&index)
    }

    pub fn remove_index(&mut self, index: u32) {
        if let Some(s) = self.by_index.remove(&index) {
            if self.by_remote.get(&s.remote_public) == Some(&index) {
                self.by_remote.remove(&s.remote_public);
            }
        }
    }

    /// 挑出需要保活 / 判定可疑的会话，并直接丢掉可疑的那些。
    ///
    /// 返回 `(需要补空包的端点, 丢掉了几条可疑会话)`。丢掉之后下个内层包会重新
    /// 握手——握手包本身就是探针，所以不需要单独的「重打洞」路径。
    pub fn maintain(&mut self, now: Instant) -> (Vec<(SocketAddr, [u8; 32])>, usize) {
        let keepalive: Vec<(SocketAddr, [u8; 32])> = self
            .by_index
            .values()
            .filter(|s| s.needs_keepalive(now))
            .map(|s| (s.endpoint, s.remote_public))
            .collect();

        let suspect: Vec<u32> = self
            .by_index
            .values()
            .filter(|s| s.suspicious(now))
            .map(|s| s.local_index)
            .collect();
        for index in &suspect {
            self.remove_index(*index);
        }
        (keepalive, suspect.len())
    }

    /// 丢掉空闲太久的会话（不检测、不保活，下次有包再握）。
    pub fn drop_idle(&mut self, idle: Duration) -> usize {
        let stale: Vec<u32> = self
            .by_index
            .values()
            .filter(|s| s.idle_for() >= idle)
            .map(|s| s.local_index)
            .collect();
        for index in &stale {
            self.remove_index(*index);
        }
        stale.len()
    }

    pub fn len(&self) -> usize {
        self.by_index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_index.is_empty()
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
        assert!(table.by_index(idx1).is_none(), "旧索引已退场");
        assert!(table.by_index(idx2).is_some());
    }

    #[test]
    fn idle_sessions_are_dropped() {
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
        // 空闲窗口设成 0：刚建好也会被当成空闲
        assert_eq!(table.drop_idle(Duration::ZERO), 1);
        assert!(table.is_empty());
    }
}
