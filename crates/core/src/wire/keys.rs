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

    /// 从数据目录读，没有就生成并写下去（权限 0600）。
    ///
    /// 私钥落盘的理由不是保密，而是**稳定**：重启就换密钥会让对端缓存的公钥失效，
    /// 两边要重新走一遍信令才能再握手；隧道也因此每次重启都断一次。
    pub fn load_or_create(dir: Option<&std::path::Path>) -> Result<Self> {
        let Some(dir) = dir else {
            return Ok(Self::generate());
        };
        std::fs::create_dir_all(dir)
            .map_err(|e| anyhow::anyhow!("创建数据目录失败 {}: {e}", dir.display()))?;
        let path = dir.join("x25519.key");
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(keys) = Self::from_hex(&text) {
                return Ok(keys);
            }
            // 内容坏了就当没有：这份密钥没有备份价值，重建即可
            let _ = std::fs::remove_file(&path);
        }
        let keys = Self::generate();
        write_secret(&path, &keys.to_hex())?;
        Ok(keys)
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

/// 私钥写盘：先建只有自己能读的空文件，再写内容。
///
/// Windows 上没有 `chmod`，靠的是用户目录本身的 ACL；Linux/Android 上 0600 是硬要求。
fn write_secret(path: &std::path::Path, hex: &str) -> Result<()> {
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(path)
            .map_err(|e| anyhow::anyhow!("写 X25519 私钥失败 {}: {e}", path.display()))?;
        use std::io::Write;
        file.write_all(hex.as_bytes())
            .map_err(|e| anyhow::anyhow!("写 X25519 私钥失败 {}: {e}", path.display()))?;
    }
    Ok(())
}

/// 用户口令 → 32 字节预共享密钥（Argon2id，19 MiB / 2 轮）。
/// 盐来自网络 ID：同一口令在不同网络得到不同密钥。只在启动或改配置时算一次。
pub fn psk_from_passphrase(passphrase: &str, network_id: &str) -> anyhow::Result<[u8; 32]> {
    if passphrase.chars().count() < 8 {
        anyhow::bail!("口令至少 8 个字符");
    }
    let params = argon2::Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("Argon2 参数: {e}"))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(
            passphrase.as_bytes(),
            format!("qp2p-psk|{network_id}").as_bytes(),
            &mut out,
        )
        .map_err(|e| anyhow::anyhow!("口令派生失败: {e}"))?;
    Ok(out)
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
    fn load_or_create_keeps_the_same_key() {
        let dir = std::env::temp_dir().join(format!(
            "qp2p-x25519-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let first = StaticKeys::load_or_create(Some(&dir)).expect("首次生成");
        let again = StaticKeys::load_or_create(Some(&dir)).expect("复用");
        assert_eq!(first.public(), again.public(), "重启后公钥必须不变");
        let _ = std::fs::remove_dir_all(&dir);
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
