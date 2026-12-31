//! 数据面 v2：UDP + Noise_IKpsk2。
//!
//! 与旧数据面（QUIC + TLS 证书钉扎）的关系：**完全替换**，不共存。
//! 设计稿见 `docs/dataplane-v2-design.md`。
//!
//! M1 只做「LAN 直连」这一段：握手、会话、加解密、漫游。信令接入、TUN 接入、
//! 按需打洞、IPv6、混淆分别在 M2 / M3 / M5 / M6。

mod bad_path;
pub mod dir;
pub mod handshake;
pub mod header;
pub mod keys;
pub mod peer;
pub mod pump;
pub mod replay;
pub mod session;
#[cfg(target_os = "linux")]
mod udp;

/// AEAD 认证标签长度（ChaCha20-Poly1305）。
pub const TAG_LEN: usize = 16;

/// 单个 UDP 报文的最大长度。内层 MTU 1380 + 16 字节头 + 16 字节 tag，留足余量。
pub const MAX_PACKET: usize = 1600;

/// 内层隧道 MTU（v4）。IPv6 走 1280（见设计稿 §4.6）。
pub const TUNNEL_MTU_V4: usize = 1380;
pub const TUNNEL_MTU_V6: usize = 1280;

pub use keys::StaticKeys;
pub use peer::{Incoming, WireConfig, WirePeer};
pub use session::Session;
