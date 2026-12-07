//! X25519 静态密钥（数据面身份）。
//!
//! 与 Ed25519 身份密钥分开：Ed25519 负责「这个 node_id 是谁」（签名、注册绑定），
//! X25519 负责「数据面跟谁握手」（Noise IK 的静态密钥）。
//!
//! 两者用一条绑定签名连起来，见 [`binding_message`]：注册时把 X25519 公钥连同
//! `ed_sig = Sign_ed(binding_message(...))` 一起上报，服务端验过才接受这对绑定。
//! 这样服务端（以及任何能看到注册回包的人）都无法把别人的 X25519 公钥塞给你。

use anyhow::{Context, Result};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

/// 绑定签名的域分隔符。改动它等于推翻所有已有绑定，必须与 `PROTOCOL_VERSION` 一起动。
const BINDING_LABEL: &[u8] = b"qp2p-x25519|";

/// 一个节点的数据面静态密钥对。
#[derive(Clone)]
pub struct StaticKeys {
    secret: [u8; 32],
    public: [u8; 32],
}

impl StaticKeys {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        Self::from_secret(secret.to_bytes())
    }

    pub fn from_secret(secret: [u8; 32]) -> Self {
        let sk = StaticSecret::from(secret);
        let public = PublicKey::from(&sk).to_bytes();
        Self { secret, public }
    }

    /// 从十六进制字符串读（配置文件里存的是 64 个 hex 字符）。
    pub fn from_hex(text: &str) -> Result<Self> {
        let bytes = hex::decode(text.trim()).context("X25519 私钥不是合法十六进制")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("X25519 私钥必须是 32 字节"))?;
        Ok(Self::from_secret(arr))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.secret)
    }

    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }
}

/// 需要被 Ed25519 签名的绑定内容。
///
/// 字段之间用 `|` 分隔并带域标签，避免「不同字段拼起来恰好相同」的歧义。
/// `node_id` 是十六进制小写字符串，与注册报文里的写法一致。
pub fn binding_message(node_id: &str, x25519_public: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BINDING_LABEL.len() + node_id.len() + 1 + 64);
    out.extend_from_slice(BINDING_LABEL);
    out.extend_from_slice(node_id.as_bytes());
    out.push(b'|');
    out.extend_from_slice(hex::encode(x25519_public).as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_round_trip() {
        let keys = StaticKeys::generate();
        let again = StaticKeys::from_hex(&keys.to_hex()).expect("hex 往返");
        assert_eq!(keys.public(), again.public());
        assert_eq!(keys.secret(), again.secret());
        // 公钥不能等于私钥（低级错误防线）
        assert_ne!(keys.public(), keys.secret());
    }

    #[test]
    fn binding_message_is_unambiguous() {
        let pub_a = [1u8; 32];
        let a = binding_message("ab", &pub_a);
        // 换个切分位置必须得到不同内容
        let b = binding_message("a", &pub_a);
        assert_ne!(a, b);
        assert!(a.starts_with(b"qp2p-x25519|ab|"));
    }
}
