//! IPv6 坏路径记忆。
//!
//! 跨运营商 v6 常见单向黑洞：握手能过，数据全丢。只靠「v4 先发」挡不住
//! 反复选中它，所以会话因没回应被摘掉时记一笔，冷却期内有 v4 可用就不走它。
//!
//! 冷却只是「往后排」，不是封禁：别的路 [`LAST_RESORT`] 内没应答，照样试它。
//!
//! 只记 v6：v4 是兜底路径，一次短暂断网不该把它也关进小黑屋。
//! 对端没有 v4 时完全不生效，纯 v6 节点照常重连。

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rustc_hash::FxHashMap;

/// 冷却中的路径最迟这么久之后放行（它可能是唯一能通的那条）
pub const LAST_RESORT: Duration = Duration::from_millis(1400);
const BASE: Duration = Duration::from_secs(30);
const MAX: Duration = Duration::from_secs(600);
/// 距上次失败这么久就从头算起
const FORGET: Duration = Duration::from_secs(1800);

#[derive(Default)]
pub struct BadPaths {
    failed: FxHashMap<([u8; 32], IpAddr), (Instant, u32)>,
    /// 最近一次握手时这个对端有没有 v4 候选
    has_v4: FxHashMap<[u8; 32], bool>,
    /// 应答方：被暂缓的 init 第一次出现的时间（重传的 sender 索引不变）
    held: FxHashMap<([u8; 32], u32), Instant>,
}

impl BadPaths {
    /// 会话在 `endpoint` 上发了没回应。
    pub fn fail(&mut self, remote: [u8; 32], endpoint: SocketAddr, now: Instant) {
        if !endpoint.is_ipv6() {
            return;
        }
        let entry = self
            .failed
            .entry((remote, endpoint.ip()))
            .or_insert((now, 0));
        if now.duration_since(entry.0) > FORGET {
            entry.1 = 0;
        }
        *entry = (now, entry.1.saturating_add(1));
    }

    /// 这个地址现在要不要避开（对端没有 v4 时永远不避开）。
    pub fn avoid(&self, remote: &[u8; 32], endpoint: SocketAddr, now: Instant) -> bool {
        if !self.has_v4.get(remote).copied().unwrap_or(false) {
            return false;
        }
        self.failed
            .get(&(*remote, endpoint.ip()))
            .is_some_and(|(at, n)| {
                let cooldown = BASE
                    .saturating_mul(1 << n.saturating_sub(1).min(8))
                    .min(MAX);
                now.duration_since(*at) < cooldown
            })
    }

    /// 握手前过一遍候选：记下有没有 v4，把正在冷却的 v6 摘出来返回（留作兜底）。
    pub fn filter(
        &mut self,
        remote: [u8; 32],
        candidates: &mut Vec<SocketAddr>,
        now: Instant,
    ) -> Vec<SocketAddr> {
        if candidates.iter().any(SocketAddr::is_ipv4) {
            self.has_v4.insert(remote, true);
        } else if candidates.len() > 1 {
            // 单个地址多半是「朝当前端点重握」，不能据此断定对端没有 v4
            self.has_v4.insert(remote, false);
        }
        let (bad, good) = candidates
            .iter()
            .partition(|a| self.avoid(&remote, **a, now));
        *candidates = good;
        bad
    }

    /// 应答方：冷却中的路径来的 init 先不理，等对端别的路；同一个 init
    /// 过了兜底时限还在重传，说明别的路不通，放行。
    pub fn hold_off(
        &mut self,
        remote: [u8; 32],
        sender: u32,
        src: SocketAddr,
        now: Instant,
    ) -> bool {
        if !self.avoid(&remote, src, now) {
            return false;
        }
        self.held
            .retain(|_, first| now.duration_since(*first) < Duration::from_secs(10));
        let first = *self.held.entry((remote, sender)).or_insert(now);
        now.duration_since(first) < LAST_RESORT
    }

    /// 换了网络，旧结论作废（包括「对端有没有 v4」：新网络下候选可能完全不同）。
    pub fn clear(&mut self) {
        self.failed.clear();
        self.held.clear();
        self.has_v4.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: [u8; 32] = [1; 32];

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn after_filter(paths: &mut BadPaths, list: &[&str], at: Instant) -> usize {
        let mut c: Vec<SocketAddr> = list.iter().map(|s| addr(s)).collect();
        paths.filter(PEER, &mut c, at);
        c.len()
    }

    #[test]
    fn failed_v6_cools_down_and_backs_off() {
        let (mut p, t) = (BadPaths::default(), Instant::now());
        let both = ["1.2.3.4:1", "[2001:db8::1]:1"];
        assert_eq!(after_filter(&mut p, &both, t), 2);
        p.fail(PEER, addr("[2001:db8::1]:1"), t);
        assert_eq!(after_filter(&mut p, &both, t + Duration::from_secs(29)), 1);
        assert_eq!(after_filter(&mut p, &both, t + Duration::from_secs(31)), 2);
        let t2 = t + Duration::from_secs(31);
        p.fail(PEER, addr("[2001:db8::1]:1"), t2);
        assert_eq!(after_filter(&mut p, &both, t2 + Duration::from_secs(59)), 1);
        assert_eq!(after_filter(&mut p, &both, t2 + Duration::from_secs(61)), 2);
        p.fail(PEER, addr("[2001:db8::1]:1"), t2);
        p.clear();
        assert_eq!(after_filter(&mut p, &both, t2), 2);
    }

    #[test]
    fn v4_is_never_blocked_and_v6_only_peer_keeps_working() {
        let (mut p, t) = (BadPaths::default(), Instant::now());
        p.fail(PEER, addr("1.2.3.4:1"), t);
        assert_eq!(after_filter(&mut p, &["1.2.3.4:1"], t), 1);
        p.fail(PEER, addr("[2001:db8::1]:1"), t);
        let v6_only = ["[2001:db8::1]:1", "[2001:db8::2]:1"];
        assert_eq!(after_filter(&mut p, &v6_only, t), 2);
    }
    #[test]
    fn cooled_path_is_still_the_last_resort() {
        let (mut p, t) = (BadPaths::default(), Instant::now());
        let v6 = addr("[2001:db8::1]:1");
        after_filter(&mut p, &["1.2.3.4:1", "[2001:db8::1]:1"], t);
        p.fail(PEER, v6, t);
        assert!(p.hold_off(PEER, 7, v6, t), "第一份先不理");
        assert!(p.hold_off(PEER, 7, v6, t + Duration::from_millis(900)));
        assert!(!p.hold_off(PEER, 7, v6, t + LAST_RESORT), "一直重传就放行");
    }
}
