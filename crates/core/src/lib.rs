//! qp2p-core — 打洞内核。
//!
//! 设计见仓库根目录 `DESIGN.md`。本 crate 不依赖任何前端：
//! CLI、Windows 桌面、Android 通过各自的外壳复用同一份实现。
//!
//! 当前进度：
//! - P1 纯逻辑：候选地址、STUN 编解码、时钟偏移、状态机、身份
//! - P2 端点与打洞：单 socket + 同 socket STUN + 角色化打洞
//! - P3 数据面：v2 是 UDP + Noise（`wire`，默认）；v1 是 QUIC 流复用
//!   （`engine` + `link`，只剩 `--dataplane v1` 对比测试在用）

pub mod candidate;
pub mod config;
pub mod engine;
pub mod identity;
pub mod link;
pub mod netwatch;
pub mod path;
pub mod peer;
pub mod route;
pub mod runner;
pub mod secret_file;
pub mod session;
pub mod signal;
pub mod socket;
pub mod stun;
pub mod stun_watch;
pub mod sudo;
pub mod tls;
pub mod upnp;
pub mod wire;

/// 信令与探针的协议版本，握手时交换。
///
/// 2 起数据面换成 UDP + Noise（`wire`），与 1 的 QUIC 数据面**不能互通**：
/// 两端都必须是 2（或都用 `--dataplane v1`）。升版本号就是为了让混跑的
/// 组合在第一句话就暴露，而不是连上之后才表现成「隧道不通」。
pub const PROTOCOL_VERSION: u16 = 2;

/// 默认 UDP 端口（QUIC 与 STUN 共用一个 socket）。
pub const DEFAULT_PORT: u16 = 51820;

/// 每个网络分配到的虚拟网段前缀长度。
pub const DEFAULT_NETWORK_PREFIX_LEN: u8 = 16;

pub use engine::Engine;
pub use peer::Role;
