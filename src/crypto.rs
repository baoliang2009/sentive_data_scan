//! 基于 AES-256-GCM 的敏感文件加解密模块。
//!
//! 封装格式：`MAGIC("DSENC1", 6B) || NONCE(12B) || CIPHERTEXT+TAG`。
//! 密钥由服务端统一生成并托管，客户端仅在收到加密/解密指令时短暂使用，不在本地落盘保存密钥。

use aes_gcm::aead::{rand_core::RngCore, Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

pub const ENCRYPTED_EXT: &str = "dsenc";
const MAGIC: &[u8; 6] = b"DSENC1";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

/// 生成一个随机 256-bit（32 字节）AES 密钥并返回 Base64 字符串。
pub fn generate_key_b64() -> String {
    let mut key = [0u8; KEY_LEN];
    OsRng.fill_bytes(&mut key);
    B64.encode(key)
}

/// 解析 Base64 编码的 32 字节 AES-256 密钥。
fn decode_key(key_b64: &str) -> Result<[u8; KEY_LEN]> {
    let bytes = B64
        .decode(key_b64.trim())
        .context("AES 密钥 Base64 解码失败")?;
    if bytes.len() != KEY_LEN {
        bail!(
            "AES 密钥长度无效：期望 {KEY_LEN} 字节，实际 {} 字节",
            bytes.len()
        );
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// 使用给定的 Base64 256-bit 密钥加密明文字节，输出 `DSENC1` 封装密文。
pub fn encrypt_bytes(plaintext: &[u8], key_b64: &str) -> Result<Vec<u8>> {
    let key = decode_key(key_b64)?;
    let cipher = Aes256Gcm::new_from_slice(&key).context("初始化 AES-256-GCM 失败")?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| anyhow::anyhow!("AES-256-GCM 加密失败"))?;

    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// 使用给定的 Base64 256-bit 密钥解密 `DSENC1` 封装密文。
pub fn decrypt_bytes(blob: &[u8], key_b64: &str) -> Result<Vec<u8>> {
    if blob.len() < MAGIC.len() + NONCE_LEN + 16 || &blob[..MAGIC.len()] != MAGIC {
        bail!("无效的加密文件格式或缺少 DSENC1 文件头");
    }
    let key = decode_key(key_b64)?;
    let cipher = Aes256Gcm::new_from_slice(&key).context("初始化 AES-256-GCM 失败")?;
    let nonce = Nonce::from_slice(&blob[MAGIC.len()..MAGIC.len() + NONCE_LEN]);
    let ciphertext = &blob[MAGIC.len() + NONCE_LEN..];
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| anyhow::anyhow!("解密失败：密钥不匹配或密文已被篡改"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_roundtrip_and_tamper_detection() {
        let key = generate_key_b64();
        let plain = b"sensitive-id: 11010519491231002X\n";
        let encrypted = encrypt_bytes(plain, &key).expect("encrypt");
        assert!(encrypted.starts_with(MAGIC));
        assert_ne!(&encrypted[MAGIC.len() + NONCE_LEN..], plain);

        let decrypted = decrypt_bytes(&encrypted, &key).expect("decrypt");
        assert_eq!(decrypted, plain);

        // 错误密钥应解密失败。
        let wrong_key = generate_key_b64();
        assert!(decrypt_bytes(&encrypted, &wrong_key).is_err());

        // 篡改密文应校验失败。
        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(decrypt_bytes(&tampered, &key).is_err());
    }
}
