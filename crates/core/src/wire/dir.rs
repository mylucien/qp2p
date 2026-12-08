//! 虚拟地址 → 对端身份（X25519 公钥）与候选地址的目录。
//!
//! 懒打洞下，**唯一**决定「这个包往哪发、要不要现在握手」的就是这张表：
//! TUN 来包 → 查目的地址 → 有对端就 `ensure_connected`。所以它必须能被
//! 信令随时改（`peer_online` / `punch_info` / 重注册 / 对端退出），
//! 而读它的是每包一次的快路径。
//!
//! 与 [`super::pump::PumpRoutes`] 的分工：那张表是 pump 用的摊平形式
//! （只认虚拟地址 → 公钥 → 端点），这里是带节点信息的主副本，负责合并信令更新。

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use rustc_hash::FxHashMap;

/// 信令给出的一个对端。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRecord {
    pub node_id: String,
    /// 显示名（只用于日志与 UI，不参与握手）
    pub name: String,
    /// X25519 静态公钥（32 字节）。空表示对端是老版本、没报公钥。
    pub pubkey: Option<[u8; 32]>,
    pub virtual_ip: Ipv4Addr,
    /// 原始 `ip:port` 字符串，由信令下发
    pub candidates: Vec<String>,
    pub online: bool,
}

/// 目录里的一条。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub node_id: String,
    pub name: String,
    pub pubkey: [u8; 32],
    pub candidates: Vec<SocketAddr>,
    pub online: bool,
}

/// 一次 `apply` 之后的净变化，调用方据此刷新 pump 的映射表。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub added: Vec<Ipv4Addr>,
    pub changed: Vec<Ipv4Addr>,
    pub removed: Vec<Ipv4Addr>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }
}

#[derive(Default)]
pub struct Directory {
    peers: FxHashMap<Ipv4Addr, Entry>,
}

/// 共享句柄。读多写少，用 std `RwLock`：临界区里只做一次查表，不跨 await。
pub type SharedDirectory = Arc<RwLock<Directory>>;

impl Directory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn get(&self, ip: &Ipv4Addr) -> Option<&Entry> {
        self.peers.get(ip)
    }

    /// 找某个公钥对应的虚拟地址（收包时按公钥反查，M5 起 v6 也走这条）。
    pub fn ip_of(&self, pubkey: &[u8; 32]) -> Option<Ipv4Addr> {
        self.peers
            .iter()
            .find(|(_, e)| &e.pubkey == pubkey)
            .map(|(ip, _)| *ip)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Ipv4Addr, &Entry)> {
        self.peers.iter()
    }

    pub fn online_ips(&self) -> Vec<Ipv4Addr> {
        self.peers
            .iter()
            .filter(|(_, e)| e.online)
            .map(|(ip, _)| *ip)
            .collect()
    }

    /// 全量替换成信令给的成员快照。
    ///
    /// 认不出公钥的对端**保留原有条目**：信令不给公钥（老服务端 / 老对端）时
    /// 不能把已经能用的条目删掉，那样正在跑的隧道会立刻断。
    pub fn replace_all(&mut self, list: &[PeerRecord]) -> Diff {
        let mut diff = Diff::default();
        let mut seen = Vec::with_capacity(list.len());

        for rec in list {
            seen.push(rec.virtual_ip);
            match self.peers.get_mut(&rec.virtual_ip) {
                Some(entry) => {
                    let mut changed = false;
                    if entry.node_id != rec.node_id {
                        entry.node_id = rec.node_id.clone();
                        changed = true;
                    }
                    if !rec.name.is_empty() {
                        entry.name = rec.name.clone();
                    }
                    if let Some(key) = rec.pubkey {
                        if entry.pubkey != key {
                            entry.pubkey = key;
                            changed = true;
                        }
                    }
                    let addrs = parse_all(&rec.candidates);
                    if !addrs.is_empty() && entry.candidates != addrs {
                        entry.candidates = addrs;
                        changed = true;
                    }
                    if entry.online != rec.online {
                        entry.online = rec.online;
                        changed = true;
                    }
                    if changed {
                        diff.changed.push(rec.virtual_ip);
                    }
                }
                None => {
                    // 没有公钥就没法握手，先不建条目（免得 pump 拿着空公钥发 init）
                    let Some(pubkey) = rec.pubkey else { continue };
                    self.peers.insert(
                        rec.virtual_ip,
                        Entry {
                            node_id: rec.node_id.clone(),
                            name: rec.name.clone(),
                            pubkey,
                            candidates: parse_all(&rec.candidates),
                            online: rec.online,
                        },
                    );
                    diff.added.push(rec.virtual_ip);
                }
            }
        }

        let gone: Vec<Ipv4Addr> = self
            .peers
            .keys()
            .filter(|ip| !seen.contains(ip))
            .copied()
            .collect();
        for ip in gone {
            self.peers.remove(&ip);
            diff.removed.push(ip);
        }
        diff
    }

    /// 单个对端的增量更新（`peer_online` / `punch_info`）。
    ///
    /// 返回 `true` 表示这次更新改动了 pump 需要知道的东西（候选或公钥）。
    pub fn upsert(&mut self, rec: &PeerRecord) -> bool {
        let addrs = parse_all(&rec.candidates);
        match self.peers.get_mut(&rec.virtual_ip) {
            Some(entry) => {
                let mut changed = false;
                if let Some(key) = rec.pubkey {
                    if entry.pubkey != key {
                        entry.pubkey = key;
                        changed = true;
                    }
                }
                if entry.node_id != rec.node_id {
                    entry.node_id = rec.node_id.clone();
                }
                if !rec.name.is_empty() {
                    entry.name = rec.name.clone();
                }
                if !addrs.is_empty() && entry.candidates != addrs {
                    entry.candidates = addrs;
                    changed = true;
                }
                entry.online = rec.online;
                changed
            }
            None => {
                let Some(pubkey) = rec.pubkey else {
                    return false;
                };
                self.peers.insert(
                    rec.virtual_ip,
                    Entry {
                        node_id: rec.node_id.clone(),
                        name: rec.name.clone(),
                        pubkey,
                        candidates: addrs,
                        online: rec.online,
                    },
                );
                true
            }
        }
    }

    pub fn remove(&mut self, ip: &Ipv4Addr) -> bool {
        self.peers.remove(ip).is_some()
    }
}

/// `ip:port` 字符串 → 地址表，丢掉解析不了的。
///
/// 只在「解析结果非空」时才覆盖旧值：一次坏的推送不该把可用地址清空。
fn parse_all(raw: &[String]) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = raw.iter().filter_map(|c| c.trim().parse().ok()).collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> [u8; 32] {
        [b; 32]
    }

    fn rec(ip: [u8; 4], node: &str, k: Option<u8>, cands: &[&str], online: bool) -> PeerRecord {
        PeerRecord {
            node_id: node.to_string(),
            name: node.to_string(),
            pubkey: k.map(key),
            virtual_ip: Ipv4Addr::from(ip),
            candidates: cands.iter().map(|s| s.to_string()).collect(),
            online,
        }
    }

    #[test]
    fn replace_all_adds_and_removes() {
        let mut d = Directory::new();
        let diff = d.replace_all(&[
            rec([10, 0, 0, 2], "aa", Some(1), &["1.2.3.4:51820"], true),
            rec([10, 0, 0, 3], "bb", Some(2), &["1.2.3.5:51820"], true),
        ]);
        assert_eq!(diff.added.len(), 2);
        assert_eq!(d.len(), 2);

        // 少了一个：应当被移出，并在 diff 里报告
        let diff = d.replace_all(&[rec([10, 0, 0, 2], "aa", Some(1), &["1.2.3.4:51820"], true)]);
        assert_eq!(diff.removed, vec![Ipv4Addr::new(10, 0, 0, 3)]);
        assert_eq!(d.len(), 1);
    }

    #[test]
    fn peer_without_pubkey_is_skipped_but_kept_if_known() {
        let mut d = Directory::new();
        d.replace_all(&[rec([10, 0, 0, 2], "aa", Some(1), &["1.2.3.4:51820"], true)]);

        // 老服务端不给公钥：不能把已有条目删掉，否则正在跑的隧道立刻断
        let diff = d.replace_all(&[rec([10, 0, 0, 2], "aa", None, &[], true)]);
        assert!(diff.removed.is_empty(), "不该删掉已知对端");
        assert!(d.get(&Ipv4Addr::new(10, 0, 0, 2)).is_some());
        assert_eq!(d.get(&Ipv4Addr::new(10, 0, 0, 2)).unwrap().pubkey, key(1));

        // 从没见过的、也没有公钥：不建条目（没法握手）
        let diff = d.replace_all(&[
            rec([10, 0, 0, 2], "aa", None, &[], true),
            rec([10, 0, 0, 9], "zz", None, &["9.9.9.9:1"], true),
        ]);
        assert_eq!(d.len(), 1);
        assert!(diff.added.is_empty());
    }

    #[test]
    fn bad_candidates_do_not_wipe_known_addresses() {
        let mut d = Directory::new();
        d.replace_all(&[rec([10, 0, 0, 2], "aa", Some(1), &["1.2.3.4:51820"], true)]);
        assert!(!d.upsert(&rec([10, 0, 0, 2], "aa", Some(1), &["坏地址"], true)));
        assert_eq!(
            d.get(&Ipv4Addr::new(10, 0, 0, 2)).unwrap().candidates,
            vec!["1.2.3.4:51820".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn upsert_reports_only_real_changes() {
        let mut d = Directory::new();
        assert!(d.upsert(&rec([10, 0, 0, 2], "aa", Some(1), &["1.2.3.4:51820"], true)));
        // 同一批候选重复推：不算变化（否则每个 peer_online 都要刷新 pump 表）
        assert!(!d.upsert(&rec([10, 0, 0, 2], "aa", Some(1), &["1.2.3.4:51820"], true)));
        // 端口变了：算变化
        assert!(d.upsert(&rec([10, 0, 0, 2], "aa", Some(1), &["1.2.3.4:51821"], true)));
    }

    #[test]
    fn ip_of_finds_peer_by_pubkey() {
        let mut d = Directory::new();
        d.replace_all(&[rec([10, 0, 0, 2], "aa", Some(7), &["1.2.3.4:1"], true)]);
        assert_eq!(d.ip_of(&key(7)), Some(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(d.ip_of(&key(8)), None);
    }
}
