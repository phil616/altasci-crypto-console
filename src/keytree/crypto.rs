//! Cryptographic operations only. The fixed indices and empty BIP-39
//! passphrase are part of the AltasCI protocol, not user preferences.
use age::pq;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bech32::{Bech32, Hrp};
use bip39::{Language, Mnemonic};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

const DEFAULT_SALT: &[u8] = b"AltasCI/HKDF-SHA256/default-salt/v1";
const DOMAIN_PREFIX: &[u8] = b"AltasCI/HKDF/v1/domain/";
const AGE_HRP: &str = "AGE-SECRET-KEY-PQ-";
pub(super) type Key = Zeroizing<[u8; 32]>;

pub(super) fn generate() -> Result<Mnemonic> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    getrandom::fill(entropy.as_mut()).context("系统随机数不可用")?;
    Mnemonic::from_entropy(&*entropy).map_err(|_| anyhow::anyhow!("无法生成 BIP-39 助记词"))
}

pub(super) fn recover(phrase: &str) -> Result<Mnemonic> {
    ensure!(
        phrase.len() <= 4096 && phrase.split_whitespace().count() == 24,
        "请提供恰好 24 个 BIP-39 英文助记词"
    );
    ensure!(
        phrase
            .split_whitespace()
            .all(|w| w.bytes().all(|b| b.is_ascii_lowercase())),
        "助记词仅接受小写英文单词"
    );
    Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|_| anyhow::anyhow!("BIP-39 单词或校验和错误"))
}

fn bip85_hex(seed: &[u8; 64], index: u32) -> Result<Key> {
    // HardenedKey hardens every component once, including the index.
    let key = bip32::HardenedKey::derive_from_path(seed, &[83_696_968, 128_169, 32, index])
        .map_err(|_| anyhow::anyhow!("BIP-32 派生失败，未变更索引"))?;
    let mut mac = Hmac::<Sha512>::new_from_slice(b"bip-entropy-from-k")
        .map_err(|_| anyhow::anyhow!("无法初始化 HMAC-SHA512"))?;
    mac.update(key.as_bytes());
    let mut digest = mac.finalize().into_bytes();
    let mut result = Key::default();
    result.copy_from_slice(&digest[..32]);
    digest.zeroize();
    Ok(result)
}

pub(super) fn roots(mnemonic: &Mnemonic) -> Result<(Key, Key)> {
    let seed = Zeroizing::new(mnemonic.to_seed_normalized(""));
    Ok((bip85_hex(&seed, 100)?, bip85_hex(&seed, 101)?))
}

pub(super) struct AgePair {
    pub private: Zeroizing<String>,
    pub public: String,
}

pub(super) fn age_pair(seed: &[u8; 32]) -> Result<AgePair> {
    let mut private = Zeroizing::new(bech32::encode_upper::<Bech32>(Hrp::parse(AGE_HRP)?, seed)?);
    let identity = parse_identity(&private)?;
    let public = format!("{}\n", identity.to_public());
    private.push('\n');
    Ok(AgePair { private, public })
}

pub(super) fn parse_identity(value: &str) -> Result<pq::Identity> {
    value
        .parse()
        .map_err(|_| anyhow::anyhow!("需要单个有效的 age 后量子私钥"))
}

/// The console's v1 age *child* extension uses the 32-byte identity seed as
/// HKDF input, never the UTF-8 private key, recipient or AES key.
pub(super) fn age_master(value: &str) -> Result<Key> {
    parse_identity(value)?;
    let (_, raw) = bech32::decode(value).map_err(|_| anyhow::anyhow!("age 私钥编码错误"))?;
    let raw = Zeroizing::new(raw);
    ensure!(raw.len() == 32, "age 私钥种子长度错误");
    let mut key = Key::default();
    key.copy_from_slice(&raw);
    Ok(key)
}

// A narrowly defined byte-literal decoder compatible with altasci-hkdf.sh.
// No evaluation, octal escapes, Unicode escapes or implicit concatenation.
fn python_bytes(value: &[u8], out: &mut [u8; 32]) -> Option<()> {
    let [b'b', quote @ (b'\'' | b'"'), body @ .., end] = value else {
        return None;
    };
    if quote != end {
        return None;
    }
    let mut bytes = body.iter().copied();
    for slot in out {
        *slot = match bytes.next()? {
            b'\\' => match bytes.next()? {
                b'x' => {
                    let pair = [bytes.next()?, bytes.next()?];
                    hex::decode_to_slice(pair, std::slice::from_mut(slot)).ok()?;
                    *slot
                }
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b @ (b'\\' | b'\'' | b'"') => b,
                _ => return None,
            },
            b if b.is_ascii() => b,
            _ => return None,
        };
    }
    bytes.next().is_none().then_some(())
}

pub(super) fn aes_master(value: &str) -> Result<Key> {
    ensure!(
        !value.contains(['\0', '\n', '\r']),
        "AES 主密钥应为单行文本"
    );
    let mut key = Key::default();
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    let ok = (raw.len() == 64 && hex::decode_to_slice(raw, key.as_mut()).is_ok())
        || (value.len() == 95
            && value.split(':').count() == 32
            && value.split(':').zip(key.iter_mut()).all(|(pair, byte)| {
                hex::decode_to_slice(pair, std::slice::from_mut(byte)).is_ok()
            }))
        || (value.len() == 44
            && value.ends_with('=')
            && STANDARD.decode_slice(value, key.as_mut()).ok() == Some(32))
        || python_bytes(value.as_bytes(), &mut key).is_some();
    ensure!(
        ok,
        "AES 主密钥应为精确 32 字节的 hex、0x、冒号 hex、标准 Base64 或 Python bytes"
    );
    Ok(key)
}

/// Domain and salt are byte strings. In particular, do not trim, perform
/// Unicode normalization, change case or interpret the domain as a path.
pub struct Derivation {
    info: Vec<u8>,
    salt: Vec<u8>,
}

impl Derivation {
    pub fn new(domain: &str, salt: &str) -> Result<Self> {
        ensure!(
            (1..=128).contains(&domain.len()) && !domain.bytes().any(|b| b.is_ascii_control()),
            "域应为 1 至 128 字节的 UTF-8 文本，不能含 ASCII 控制字符"
        );
        let salt = if salt.is_empty() {
            DEFAULT_SALT.to_vec()
        } else if let Some(hex) = salt.strip_prefix("hex:") {
            ensure!(
                (2..=512).contains(&hex.len()),
                "十六进制盐应为 1 至 256 字节"
            );
            hex::decode(hex).map_err(|_| anyhow::anyhow!("hex: 后应为偶数位十六进制字符"))?
        } else if let Some(text) = salt.strip_prefix("text:") {
            ensure!(
                (1..=256).contains(&text.len()) && !text.contains(['\0', '\r', '\n']),
                "文本盐应为 1 至 256 字节的单行文本"
            );
            text.as_bytes().to_vec()
        } else {
            bail!("盐请留空，或使用 hex:、text: 前缀")
        };
        Ok(Self {
            info: [DOMAIN_PREFIX, domain.as_bytes()].concat(),
            salt,
        })
    }

    pub(super) fn derive(&self, key: &[u8; 32], length: usize) -> Result<Key> {
        ensure!(
            matches!(length, 16 | 24 | 32),
            "密钥长度只能为 16、24、32 字节"
        );
        let mut derived = Key::default();
        Hkdf::<Sha256>::new(Some(&self.salt), key)
            .expand(&self.info, &mut derived[..length])
            .map_err(|_| anyhow::anyhow!("HKDF-SHA256 派生失败"))?;
        Ok(derived)
    }
}

pub(super) fn encode_key(raw: &[u8], format: &str) -> Result<Zeroizing<Vec<u8>>> {
    use std::fmt::Write;
    let bytes = match format {
        "hex" | "colon" => {
            let mut text = String::with_capacity(raw.len() * 3 + 1);
            for (i, byte) in raw.iter().enumerate() {
                if format == "colon" && i != 0 {
                    text.push(':');
                }
                write!(text, "{byte:02x}")?;
            }
            text.push('\n');
            text.into_bytes()
        }
        "base64" => STANDARD.encode(raw).into_bytes(),
        "raw" => raw.to_vec(),
        _ => bail!("AES 输出格式只能为 hex、colon、base64 或 raw"),
    };
    Ok(Zeroizing::new(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    // Public test vector from altasci-age-keygen/main_test.go. Never a real wallet.
    fn phrase() -> String {
        "abandon ".repeat(23) + "art"
    }

    #[test]
    fn sseed_and_go_age_known_answers() -> Result<()> {
        let mnemonic = recover(&format!("\n {}  ", phrase().replace(' ', " \t ")))?;
        let (aes, age) = roots(&mnemonic)?;
        assert_eq!(
            hex::encode(*aes),
            "209457ab973c56f3631158b3ab5e0382659ec87fef72357334d5cf1776db697f"
        );
        assert_eq!(
            hex::encode(*age),
            "464627a1871cf19bb0b6ea15dcc54151e8d9bbaccae14f4c94b5c0d9c68e9994"
        );
        let pair = age_pair(&age)?;
        assert_eq!(
            &*pair.private,
            "AGE-SECRET-KEY-PQ-1GERZ0GV8RNCEHV9KAG2AE32P285DNWAVETS57NY5KHQDN35WNX2Q8Y3UGD\n"
        );
        assert_eq!(age_master(pair.private.trim_end())?, age);
        assert!(pair.public.starts_with("age1pq1"));
        assert_eq!(
            hex::encode(Sha256::digest(pair.public.as_bytes())),
            "17353bfe258dc79cf88248c289e42a5ab00c442ca83eb4808e32bc0236831776"
        );
        Ok(())
    }

    #[test]
    fn random_mnemonic_round_trip_and_invalid_phrases() -> Result<()> {
        let one = generate()?;
        let two = generate()?;
        assert_eq!(one.word_count(), 24);
        assert!(one != two);
        assert!(recover(&one.to_string())? == one);
        for bad in [
            "".to_owned(),
            "abandon ".repeat(24),
            "abandon ".repeat(11) + "about",
            phrase().to_uppercase(),
            phrase().replace("art", "中文"),
            phrase().replace("art", "notaword"),
            phrase() + " extra",
        ] {
            assert!(recover(&bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn matches_toolkit_hkdf_all_formats() -> Result<()> {
        let bytes: Vec<u8> = (0..32).collect();
        let hex = hex::encode(&bytes);
        let python = bytes
            .iter()
            .map(|b| format!("\\x{b:02x}"))
            .collect::<String>();
        let colon = encode_key(&bytes, "colon")?;
        for key in [
            hex.clone(),
            format!("0X{}", hex.to_uppercase()),
            format!("0x{hex}"),
            std::str::from_utf8(&colon)?.trim_end().into(),
            STANDARD.encode(&bytes),
            format!("b'{python}'"),
            format!("b\"{python}\""),
        ] {
            let root = aes_master(&key)?;
            assert_eq!(&*root, bytes.as_slice());
            for (domain, salt, len, format, expected) in [
                (
                    "infra/altasci_db_core/admin",
                    "",
                    32,
                    "hex",
                    "03e089608e52302c81987976849f30fe1a60bb874fe902ac318a04b1399e2665\n",
                ),
                (
                    "storage/db-prod",
                    "hex:00ff10",
                    16,
                    "base64",
                    "TYGrOIGw9DfPWMlChK7I2Q==",
                ),
                (
                    "storage/db-prod",
                    "text:测试",
                    24,
                    "colon",
                    "10:5c:b7:39:ae:93:a6:26:7f:79:ca:86:7c:87:4c:46:f0:ae:4f:7c:ec:10:ea:b0\n",
                ),
            ] {
                let derived = Derivation::new(domain, salt)?.derive(&root, len)?;
                assert_eq!(*encode_key(&derived[..len], format)?, expected.as_bytes());
            }
        }
        Ok(())
    }

    #[test]
    fn strict_inputs_and_byte_limits() -> Result<()> {
        let key = [0u8; 32];
        let derive = |domain: &str, salt: &str| Derivation::new(domain, salt)?.derive(&key, 32);
        assert_eq!(derive("x", "text:测试")?, derive("x", "hex:e6b58be8af95")?);
        assert_eq!(
            derive("x", "")?,
            derive("x", "text:AltasCI/HKDF-SHA256/default-salt/v1")?
        );
        assert_ne!(derive("x", "")?, derive("x ", "")?);
        assert_ne!(derive("x", "")?, derive("X", "")?);
        assert!(derive(&"ab".repeat(64), &format!("hex:{}", "ff".repeat(256))).is_ok());
        assert!(derive("x", &format!("text:{}", "x".repeat(256))).is_ok());
        for bad in ["", "\0", "a\n", "a\tb", "a\u{7f}", &"中".repeat(43)] {
            assert!(derive(bad, "").is_err());
        }
        for bad in [
            "hex:",
            "hex:1",
            "hex:x1",
            "ff",
            "text:",
            "text:\r",
            "text:a\n",
            "text:\0",
            &format!("hex:{}", "FF".repeat(257)),
            &format!("text:{}", "中".repeat(86)),
        ] {
            assert!(derive("a", bad).is_err());
        }
        assert!(Derivation::new("domain", "")?.derive(&key, 33).is_err());
        for bad in [
            "00",
            "b'foo'",
            &"a".repeat(63),
            &"a".repeat(65),
            &("A".repeat(42) + "B="),
            &("b'".to_string() + &"a".repeat(31) + "\\z'"),
            &("b'".to_string() + &"a".repeat(32) + "x'"),
            &("b'".to_string() + &"a".repeat(31) + "\\x0z'"),
            &("b'".to_string() + &"a".repeat(31) + "\\0'"),
        ] {
            assert!(aes_master(bad).is_err());
        }
        assert!(age_master(&hex::encode(key)).is_err());
        assert!(age_master("AGE-SECRET-KEY-PQ-1INVALID").is_err());
        Ok(())
    }
}
