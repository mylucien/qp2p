//! 报文头。
//!
//! 三类报文共用一个「类型」字段，但**不明文出现**：`type ^ mask`，
//! `mask` 由 `network_id` 派生，同一网络里所有节点一致、外部观察者不知道。
//! 这样抓包看不到固定魔数，也挡掉基于固定首字节的 DPI 规则。
//!
//! ```text
//! 数据：  [0..4) type(masked) | [4..8) receiver_index | [8..16) counter | ct..
//! init：  [0..4) type(masked) | [4..8) sender_index  | noise.. | mac1(16)
//! resp：  [0..4) type(masked) | [4..8) sender_index  | [8..12) receiver_index | noise.. | mac1(16)
//! ```
//!
//! `receiver_index` 保持明文是必要的：接收方要**先**按它找到会话，才知道用哪把
//! 密钥解 `type`。这和 WireGuard 把 receiver index 放在明文是同一个理由；区别是
//! 我们的 index 是随机数，看不出结构。

use blake2::digest::Digest;

/// 数据报文头长度（不含密文）。
pub const DATA_HEADER_LEN: usize = 16;
/// `type` 字段长度，三类报文都一样。
pub const TYPE_LEN: usize = 4;
/// mac1 长度。
pub const MAC1_LEN: usize = 16;

pub const TYPE_INIT: u32 = 1;
pub const TYPE_RESP: u32 = 2;
pub const TYPE_DATA: u32 = 4;

/// 由 `network_id` 派生的类型掩码。调用方缓存一次即可（每条报文都用它）。
pub fn type_mask(network_id: &str) -> [u8; TYPE_LEN] {
    let mut h = blake2::Blake2s256::new();
    h.update(b"qp2p-type-mask|");
    h.update(network_id.as_bytes());
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

/// 把明文类型写进 `out[0..4]`（带掩码）。
/// 每包一变的头部掩码：用包尾 16 字节（AEAD 标签或 mac1，本身就像随机数）
/// 加网络密钥派生，盖住前 16 字节。类型、索引、计数器在线上都看不出规律。
/// 再调用一次即还原。短于 32 字节的包原样不动。
#[derive(Clone)]
pub struct Cloak(blake2::Blake2s256);

impl Cloak {
    pub fn new(network_id: &str, psk: Option<&[u8; 32]>) -> Self {
        let mut h = blake2::Blake2s256::new();
        h.update(b"qp2p-hdr-v2|");
        h.update(psk.map_or(&[0u8; 32], |p| p));
        h.update(network_id.as_bytes());
        let key = h.finalize();
        let mut keyed = blake2::Blake2s256::new();
        keyed.update(key);
        Cloak(keyed)
    }

    pub fn apply(&self, pkt: &mut [u8]) {
        if pkt.len() < 32 {
            return;
        }
        let mut h = self.0.clone();
        h.update(&pkt[pkt.len() - 16..]);
        for (byte, m) in pkt[..16].iter_mut().zip(h.finalize()) {
            *byte ^= m;
        }
    }
}

pub fn put_type(out: &mut [u8], kind: u32, mask: [u8; TYPE_LEN]) {
    debug_assert!(out.len() >= TYPE_LEN);
    let raw = kind.to_le_bytes();
    for ((slot, byte), m) in out.iter_mut().zip(raw).zip(mask) {
        *slot = byte ^ m;
    }
}

/// 读类型。返回 `None` 表示长度不够。
pub fn get_type(buf: &[u8], mask: [u8; TYPE_LEN]) -> Option<u32> {
    if buf.len() < TYPE_LEN {
        return None;
    }
    let mut raw = [0u8; TYPE_LEN];
    for ((slot, byte), m) in raw.iter_mut().zip(buf).zip(mask) {
        *slot = byte ^ m;
    }
    let kind = u32::from_le_bytes(raw);
    matches!(kind, TYPE_INIT | TYPE_RESP | TYPE_DATA).then_some(kind)
}

/// 数据报文头（16 字节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataHeader {
    /// 对端给这条会话分配的索引：对端据此找到会话。
    pub receiver: u32,
    /// 发送计数，同时是 AEAD 的 nonce。
    pub counter: u64,
}

impl DataHeader {
    pub fn write(&self, out: &mut [u8], mask: [u8; TYPE_LEN]) {
        put_type(out, TYPE_DATA, mask);
        out[4..8].copy_from_slice(&self.receiver.to_le_bytes());
        out[8..16].copy_from_slice(&self.counter.to_le_bytes());
    }

    /// 只解头部，不验类型（调用方已经用 [`get_type`] 判过了）。
    pub fn read(buf: &[u8]) -> Option<Self> {
        if buf.len() < DATA_HEADER_LEN {
            return None;
        }
        let receiver = u32::from_le_bytes(buf[4..8].try_into().ok()?);
        let counter = u64::from_le_bytes(buf[8..16].try_into().ok()?);
        Some(Self { receiver, counter })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_is_not_plaintext_but_round_trips() {
        let mask = type_mask("home");
        let mut buf = [0u8; 16];
        put_type(&mut buf, TYPE_DATA, mask);
        // 明文里不该出现 04 00 00 00
        assert_ne!(&buf[0..4], &TYPE_DATA.to_le_bytes());
        assert_eq!(get_type(&buf, mask), Some(TYPE_DATA));

        // 换个网络解不出来（说明掩码确实依赖 network_id）
        let other = type_mask("other");
        assert_eq!(get_type(&buf, other), None);
    }

    #[test]
    fn data_header_round_trip() {
        let mask = type_mask("home");
        let h = DataHeader {
            receiver: 0xdead_beef,
            counter: 0x0102_0304_0506_0708,
        };
        let mut buf = [0u8; DATA_HEADER_LEN + 4];
        h.write(&mut buf, mask);
        assert_eq!(get_type(&buf, mask), Some(TYPE_DATA));
        assert_eq!(DataHeader::read(&buf), Some(h));
    }

    #[test]
    fn short_buffer_is_rejected() {
        let mask = type_mask("home");
        assert_eq!(get_type(&[0u8; 3], mask), None);
        assert_eq!(DataHeader::read(&[0u8; 15]), None);
    }
}
