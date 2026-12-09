//! Noise 握手：`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`。
//!
//! 选 IKpsk2 的理由：一次往返就完成，且 initiator 在第一条消息里就能确认
//! responder 的身份（配置里本来就有对端 X25519 公钥）；psk 位让「可选口令」
//! 不需要换模式——口令为空时用一个**公开派生**的 psk 顶上（见 [`default_psk`]），
//! 安全性等价于纯 IK，但协议形状只有一种，不会因为两端配置不一致而静默降级。
//!
//! mac1：在 Noise 消息外面再挂 16 字节 keyed-BLAKE2s，密钥由**接收方**公钥派生。
//! 不知道对端公钥的人算不出合法 mac1，于是 responder 在花 CPU 做 X25519 之前
//! 就能丢掉垃圾包，也不产生任何回包（不会被当反射放大器）。

use anyhow::{Context, Result};
use blake2::digest::{Digest, KeyInit, Mac};
use hkdf::Hkdf;
use sha2::Sha256;

use super::keys::StaticKeys;

/// mac1 的长度。
pub const MAC1_LEN: usize = super::header::MAC1_LEN;

/// mac1 密钥的域标签（与 WireGuard 的 `mac1----` 同形状，但不追求 wire 兼容）。
const MAC1_LABEL: &[u8] = b"mac1----";

/// Noise 参数串。
const NOISE_PARAMS: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";

/// psk 在 IKpsk2 里的位置（`-> e, es, s, ss, {psk}` 之前的那一步之后）。
const PSK_POSITION: u8 = 2;

/// `mac1` 的密钥：`BLAKE2s("mac1----" ‖ 接收方静态公钥)`。
pub fn mac1_key(static_public: &[u8; 32]) -> [u8; 32] {
    let mut h = blake2::Blake2s256::new();
    h.update(MAC1_LABEL);
    h.update(static_public);
    h.finalize().into()
}

/// 计算 mac1（取 16 字节）。`message` 是**不含 mac1** 的那段字节。
pub fn mac1_tag(key: &[u8; 32], message: &[u8]) -> [u8; MAC1_LEN] {
    let mut mac = <blake2::Blake2sMac256 as KeyInit>::new_from_slice(key)
        .expect("BLAKE2s 的 key 允许任意长度，32 字节一定可以");
    Mac::update(&mut mac, message);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; MAC1_LEN];
    out.copy_from_slice(&full[..MAC1_LEN]);
    out
}

/// 定长比较，避免按字节提前返回泄漏位置信息。
pub fn mac1_eq(a: &[u8; MAC1_LEN], b: &[u8]) -> bool {
    if b.len() != MAC1_LEN {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    diff == 0
}

/// 没设口令时用的 psk。
///
/// 输入只有 `network_id`（公开）与 responder 公钥（公开），所以它**不提供任何
/// 额外保密性**——作用是让 `IKpsk2` 这个模式在「没有口令」时也成立，而不是
/// 悄悄切换成另一个模式。有口令时走 Argon2id，见设计稿 §4.5（M6 落地）。
pub fn default_psk(network_id: &str, responder_public: &[u8; 32]) -> [u8; 32] {
    let mut ikm = Vec::with_capacity(network_id.len() + 32);
    ikm.extend_from_slice(network_id.as_bytes());
    ikm.extend_from_slice(responder_public);
    let hk = Hkdf::<Sha256>::new(Some(b"qp2p/psk/v2"), &ikm);
    let mut out = [0u8; 32];
    hk.expand(b"qp2p psk", &mut out)
        .expect("32 字节远小于 HKDF 的输出上限");
    out
}

/// Noise 的 prologue：把网络 id 绑进握手，跨网络的重放包在这里就失败。
pub fn prologue(network_id: &str) -> Vec<u8> {
    format!("qp2p/2|{network_id}").into_bytes()
}

/// 一次握手的包装。用完转成 [`snow::StatelessTransportState`]。
pub struct Handshake {
    state: snow::HandshakeState,
    initiator: bool,
}

impl Handshake {
    pub fn initiator(
        keys: &StaticKeys,
        remote_public: &[u8; 32],
        psk: &[u8; 32],
        prologue: &[u8],
    ) -> Result<Self> {
        let params: snow::params::NoiseParams = NOISE_PARAMS.parse().context("Noise 参数串")?;
        let builder = snow::Builder::new(params)
            .local_private_key(keys.secret())
            .context("装载本地 X25519 私钥")?
            .remote_public_key(remote_public)
            .context("装载对端 X25519 公钥")?
            .psk(PSK_POSITION, psk)
            .context("装载 psk")?
            .prologue(prologue)
            .context("装载 prologue")?;
        Ok(Self {
            state: builder.build_initiator().context("建立 initiator 握手")?,
            initiator: true,
        })
    }

    pub fn responder(keys: &StaticKeys, psk: &[u8; 32], prologue: &[u8]) -> Result<Self> {
        let params: snow::params::NoiseParams = NOISE_PARAMS.parse().context("Noise 参数串")?;
        let builder = snow::Builder::new(params)
            .local_private_key(keys.secret())
            .context("装载本地 X25519 私钥")?
            .psk(PSK_POSITION, psk)
            .context("装载 psk")?
            .prologue(prologue)
            .context("装载 prologue")?;
        Ok(Self {
            state: builder.build_responder().context("建立 responder 握手")?,
            initiator: false,
        })
    }

    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// 写一条握手消息，返回写入长度（不含 mac1）。
    pub fn write_message(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize> {
        self.state
            .write_message(payload, out)
            .context("Noise 写握手消息失败")
    }

    /// 读一条握手消息（不含 mac1），返回 payload 长度。
    pub fn read_message(&mut self, message: &[u8], payload: &mut [u8]) -> Result<usize> {
        self.state
            .read_message(message, payload)
            .context("Noise 读握手消息失败（口令不符或报文被改）")
    }

    /// 对端静态公钥。IK 的 responder 在收到第一条消息后就有值。
    pub fn remote_static(&self) -> Option<[u8; 32]> {
        let raw = self.state.get_remote_static()?;
        raw.try_into().ok()
    }

    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// 转成无状态传输模式：nonce 由我们自己按 64 位计数给，适合 UDP。
    pub fn into_transport(self) -> Result<snow::StatelessTransportState> {
        self.state
            .into_stateless_transport_mode()
            .context("转入无状态传输模式失败（握手尚未完成？）")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::keys::StaticKeys;

    /// 一次完整 IK 握手 + 双向传输。
    #[test]
    fn full_handshake_and_transport() {
        let a = StaticKeys::generate();
        let b = StaticKeys::generate();
        let pro = prologue("home");

        let psk_a = default_psk("home", b.public());
        let psk_b = default_psk("home", b.public());
        assert_eq!(psk_a, psk_b, "两端派生出的默认 psk 必须一致");

        let mut init = Handshake::initiator(&a, b.public(), &psk_a, &pro).expect("initiator");
        let mut resp = Handshake::responder(&b, &psk_b, &pro).expect("responder");

        let mut buf = [0u8; 256];
        let n = init.write_message(&[], &mut buf).expect("写 msg1");
        assert!(n > 32, "IK 第一条消息应含 e/es/s");

        let mut payload = [0u8; 256];
        resp.read_message(&buf[..n], &mut payload).expect("读 msg1");
        assert_eq!(
            resp.remote_static(),
            Some(*a.public()),
            "responder 认出发起方"
        );

        let n2 = resp.write_message(&[], &mut buf).expect("写 msg2");
        init.read_message(&buf[..n2], &mut payload)
            .expect("读 msg2");
        assert_eq!(init.remote_static(), Some(*b.public()));
        assert!(init.is_finished() && resp.is_finished());

        let tx = init.into_transport().expect("initiator 传输态");
        let rx = resp.into_transport().expect("responder 传输态");

        let plain = b"hello over noise";
        let mut ct = [0u8; 128];
        let clen = tx.write_message(7, plain, &mut ct).expect("加密");
        let mut out = [0u8; 128];
        let plen = rx.read_message(7, &ct[..clen], &mut out).expect("解密");
        assert_eq!(&out[..plen], plain);

        // 错的 nonce 必须解不开
        assert!(rx.read_message(8, &ct[..clen], &mut out).is_err());
    }

    /// IKpsk2 的 psk 是在**第二条**消息里混进去的（pattern: `-> e, es, s, ss`，
    /// `<- e, ee, se, psk`）。所以 responder 用错口令也能解开 msg1——口令不一致
    /// 要到 initiator 处理 msg2 时才暴露。这也意味着「msg1 的计算成本」防不住
    /// 不知道口令的人，只能靠 mac1（要先知道 responder 公钥）和限速来挡。
    #[test]
    fn wrong_psk_surfaces_on_the_second_message() {
        let a = StaticKeys::generate();
        let b = StaticKeys::generate();
        let pro = prologue("home");
        let psk_right = default_psk("home", b.public());
        let psk_wrong = default_psk("other", b.public());

        let mut init = Handshake::initiator(&a, b.public(), &psk_right, &pro).unwrap();
        let mut resp = Handshake::responder(&b, &psk_wrong, &pro).unwrap();
        let mut buf = [0u8; 256];
        let mut payload = [0u8; 256];

        let n = init.write_message(&[], &mut buf).unwrap();
        assert!(
            resp.read_message(&buf[..n], &mut payload).is_ok(),
            "msg1 还没混入 psk，responder 用错口令也应当能解开"
        );

        let n2 = resp.write_message(&[], &mut buf).unwrap();
        assert!(
            init.read_message(&buf[..n2], &mut payload).is_err(),
            "psk 不一致必须在 msg2 上暴露"
        );
    }

    #[test]
    fn mac1_is_keyed_by_receiver_public_key() {
        let b = StaticKeys::generate();
        let key = mac1_key(b.public());
        let msg = b"some init message";
        let tag = mac1_tag(&key, msg);
        assert!(mac1_eq(&tag, &tag));

        // 换了接收方（也就换了密钥），同样的消息得出不同 mac1
        let other = StaticKeys::generate();
        let tag2 = mac1_tag(&mac1_key(other.public()), msg);
        assert_ne!(tag, tag2);

        // 长度不对直接不通过
        assert!(!mac1_eq(&tag, &tag[..15]));
    }
}
