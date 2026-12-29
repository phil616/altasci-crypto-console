//! AltasCI operations share a transaction with the encrypted console. No
//! mnemonic, master key, or derived secret is included in command output.
mod crypto;
pub use crypto::Derivation;

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{engine::Output, vfs};

/// Trusted UI channel. Requests from an OpenSSL config or network peer
/// must never be presented as an AltasCI recovery prompt.
pub struct Dialogs<'a> {
    pub backup: &'a mut dyn FnMut(&str) -> Result<()>,
    pub read_secret: &'a mut dyn FnMut(&str) -> Result<Zeroizing<String>>,
}

pub const DEFAULT_ROOT: &str = "/altasci/main";
pub const AES_FILE: &str = "app-key.hex";
pub const AGE_FILE: &str = "age-keys/private.key";
pub const AGE_SCHEME: &str = "AltasCI/console/age-pqc-hkdf/v1";

const HELP: &str = r#"AltasCI 密钥树  ·  BIP-39 英文 24 词  ·  BIP-85 HEX 32 字节
  altasci new      [--root 目录] [--mnemonic-out 文件]
  altasci recover  [--root 目录] [--in 助记词文件]
  altasci aes      --domain 域 [--salt 盐] --out 文件
                   [--root 目录 | --key 文件或 -] [--length 16|24|32] [--format hex|base64|colon|raw]
  altasci age      --domain 域 [--salt 盐] --out 目录
                   [--root 目录 | --key 文件或 -]

双根目录默认为 /altasci/main，包含 app-key.hex 与 age-keys/{private.key,public.key}。
新建时交互确认已备份 24 词。仅显式指定 --mnemonic-out 才把助记词存入虚拟文件。
恢复时隐藏输入，或用 --in 读取保险库中的 wallet.txt。不要将助记词写进命令。
派生时 --key - 可隐藏输入单个 AES 主密钥或 age 后量子私钥。
域为 1 至 128 字节，盐留空使用协议默认值，或使用 text:文本、hex:十六进制。
AES 默认 32 字节 hex。age 子密钥使用控制台 v1 扩展，固定 32 字节。
所有路径均为虚拟路径，自动创建上级目录，禁止覆盖已有输出。
"#;

struct Options<'a>(BTreeMap<&'a str, &'a str>);

impl<'a> Options<'a> {
    fn parse(args: &'a [String], allowed: &[&str]) -> Result<Self> {
        let mut options = BTreeMap::new();
        for pair in args.chunks(2) {
            let [flag, value] = pair else {
                bail!("参数缺少值，请输入 altasci help 查看用法")
            };
            ensure!(
                allowed.contains(&flag.as_str()),
                "未知参数，请输入 altasci help 查看用法"
            );
            ensure!(
                options.insert(flag.as_str(), value.as_str()).is_none(),
                "重复参数 {flag}"
            );
        }
        Ok(Self(options))
    }

    fn get(&self, flag: &str) -> Option<&'a str> {
        self.0.get(flag).copied()
    }

    fn required(&self, flag: &str) -> Result<&'a str> {
        self.get(flag)
            .with_context(|| format!("请指定 {flag}，输入 altasci help 查看用法"))
    }
}

fn new_dir(db: &Connection, path: &str) -> Result<()> {
    vfs::mkdir(db, vfs::parent(path), true)?;
    vfs::mkdir(db, path, false)
}

fn write_new(db: &Connection, path: &str, data: &[u8]) -> Result<()> {
    vfs::mkdir(db, vfs::parent(path), true)?;
    vfs::write(db, path, data, false)
}

fn write_pair(db: &Connection, dir: &str, seed: &[u8; 32]) -> Result<String> {
    let pair = crypto::age_pair(seed)?;
    let private = vfs::resolve(dir, "private.key")?;
    let public = vfs::resolve(dir, "public.key")?;
    new_dir(db, dir)?;
    vfs::write(db, &private, pair.private.as_bytes(), false)?;
    vfs::write(db, &public, pair.public.as_bytes(), false)?;
    let digest = hex::encode(Sha256::digest(pair.public.as_bytes()));
    Ok(format!(
        "age  ·  ML-KEM-768 + X25519\n  {private}\n  {public}\n公钥文件 SHA-256  {digest}\n"
    ))
}

// sseed wallet.txt and app-key.hex contain metadata lines beginning with '#'.
fn read_text(db: &Connection, path: &str) -> Result<Zeroizing<Vec<u8>>> {
    // A user may have pasted the key into the path field by mistake.
    // Do not include the attempted value in a diagnostic or error chain.
    let bytes = vfs::read(db, path).map_err(|_| {
        anyhow::anyhow!(
            "无法读取助记词或密钥文件，请确认虚拟路径。如需手动输入主密钥，请使用 --key -"
        )
    })?;
    ensure!(bytes.len() <= 16 * 1024, "助记词或密钥文件超过 16 KiB");
    Ok(bytes)
}

fn data_lines(bytes: &[u8]) -> Result<impl Iterator<Item = &str>> {
    Ok(std::str::from_utf8(bytes)
        .context("需要 UTF-8 文本文件")?
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#')))
}

fn single_key(bytes: &[u8]) -> Result<&str> {
    let mut lines = data_lines(bytes)?;
    let line = lines.next().context("密钥文件为空")?;
    ensure!(lines.next().is_none(), "密钥文件只能包含一条密钥");
    Ok(line)
}

fn create_roots(
    db: &Connection,
    cwd: &str,
    opts: Options<'_>,
    generate: bool,
    dialogs: &mut Dialogs<'_>,
) -> Result<Output> {
    let dir = vfs::resolve(cwd, opts.get("--root").unwrap_or(DEFAULT_ROOT))?;
    new_dir(db, &dir)?;
    let mnemonic = if generate {
        crypto::generate()?
    } else if let Some(path) = opts.get("--in") {
        let bytes = read_text(db, &vfs::resolve(cwd, path)?)?;
        let mut words = Zeroizing::new(String::with_capacity(bytes.len()));
        for line in data_lines(&bytes)? {
            if !words.is_empty() {
                words.push(' ');
            }
            words.push_str(line);
        }
        crypto::recover(&words)?
    } else {
        let words =
            (dialogs.read_secret)("请输入 24 个小写英文 BIP-39 助记词，单词间以空格分隔  ")?;
        crypto::recover(&words)?
    };
    let (aes, age) = crypto::roots(&mnemonic)?;
    let aes_path = vfs::resolve(&dir, AES_FILE)?;
    vfs::write(db, &aes_path, &crypto::encode_key(&*aes, "hex")?, false)?;
    let pair = write_pair(db, &vfs::resolve(&dir, "age-keys")?, &age)?;
    let verb = if generate { "生成" } else { "恢复" };
    let mut info =
        format!("已{verb} AltasCI 双根密钥  ·  BIP-85 HEX 100 / 101\nAES-256  {aes_path}\n{pair}");
    if generate {
        let mut words = Zeroizing::new(mnemonic.to_string());
        if let Some(path) = opts.get("--mnemonic-out") {
            let path = vfs::resolve(cwd, path)?;
            words.push('\n');
            write_new(db, &path, words.as_bytes())?;
            info.push_str(&format!(
                "助记词已存入虚拟文件  {path}\n请另行离线备份，勿与保险库一同保管。\n"
            ));
        } else {
            // This is an out-of-band acknowledgement. Ordinary REPL output,
            // templates, redirection and logs can never capture these words.
            (dialogs.backup)(&words)?;
        }
    }
    Ok(Output::text(info))
}

fn derive(
    db: &Connection,
    cwd: &str,
    opts: Options<'_>,
    aes: bool,
    dialogs: &mut Dialogs<'_>,
) -> Result<Output> {
    let params = Derivation::new(opts.required("--domain")?, opts.get("--salt").unwrap_or(""))?;
    let out = vfs::resolve(cwd, opts.required("--out")?)?;
    ensure!(vfs::lookup(db, &out)?.is_none(), "目标已存在 {out}");
    ensure!(
        opts.get("--key").is_none() || opts.get("--root").is_none(),
        "--key 与 --root 只能选一个"
    );
    let length = match opts.get("--length").unwrap_or("32") {
        "16" => 16,
        "24" => 24,
        "32" => 32,
        _ => bail!("AES 长度只能为 16、24、32 字节"),
    };
    let format = opts.get("--format").unwrap_or("hex");
    ensure!(
        matches!(format, "hex" | "base64" | "colon" | "raw"),
        "AES 格式只能为 hex、base64、colon 或 raw"
    );
    let parse = if aes {
        crypto::aes_master
    } else {
        crypto::age_master
    };
    let key = if opts.get("--key") == Some("-") {
        let label = if aes {
            "请输入 AES-256 主密钥  "
        } else {
            "请输入 age 后量子私钥  "
        };
        let value = (dialogs.read_secret)(label)?;
        parse(&value)?
    } else {
        let path = if let Some(path) = opts.get("--key") {
            vfs::resolve(cwd, path)?
        } else {
            let root = vfs::resolve(cwd, opts.get("--root").unwrap_or(DEFAULT_ROOT))?;
            vfs::resolve(&root, if aes { AES_FILE } else { AGE_FILE })?
        };
        let bytes = read_text(db, &path)?;
        parse(single_key(&bytes)?)?
    };
    let secret = params.derive(&key, length)?;
    if aes {
        write_new(db, &out, &crypto::encode_key(&secret[..length], format)?)?;
        Ok(Output::text(format!(
            "已派生 AES-{}  ·  {format}  ·  {out}\n",
            length * 8
        )))
    } else {
        let pair = write_pair(db, &out, &secret)?;
        Ok(Output::text(format!(
            "已派生 age 子密钥  ·  控制台扩展 {AGE_SCHEME}\n{pair}"
        )))
    }
}

pub(crate) fn run(
    db: &Connection,
    cwd: &str,
    args: &[String],
    dialogs: &mut Dialogs<'_>,
) -> Result<Output> {
    let Some((command, args)) = args.split_first() else {
        return Ok(Output::text(HELP));
    };
    match command.as_str() {
        "help" | "--help" | "-h" if args.is_empty() => Ok(Output::text(HELP)),
        "new" | "recover" => {
            let generate = command == "new";
            let options = Options::parse(
                args,
                &["--root", if generate { "--mnemonic-out" } else { "--in" }],
            )?;
            create_roots(db, cwd, options, generate, dialogs)
        }
        "aes" | "age" => {
            let aes = command == "aes";
            let flags = [
                "--domain", "--salt", "--out", "--root", "--key", "--length", "--format",
            ];
            let options = Options::parse(args, if aes { &flags } else { &flags[..5] })?;
            derive(db, cwd, options, aes, dialogs)
        }
        _ => bail!("未知的 AltasCI 命令，输入 altasci help 查看用法"),
    }
}

/// The file-only subset needed for the recovery drill in the upstream
/// handbook. An authenticated decryption must finish before writing anything.
pub(crate) fn age_file(db: &Connection, cwd: &str, args: &[String]) -> Result<Output> {
    const USAGE: &str = "age -R 公钥文件 -o 密文文件 明文文件\nage -d -i 私钥文件 -o 明文文件 密文文件\n仅支持单个 age 后量子密钥和二进制 age 文件，路径均位于保险库内。\n";
    if args.is_empty() || matches!(args, [arg] if matches!(arg.as_str(), "--help" | "-h")) {
        return Ok(Output::text(USAGE));
    }
    let (decrypt, args) = match args[0].as_str() {
        "-d" | "--decrypt" => (true, &args[1..]),
        "-e" | "--encrypt" => (false, &args[1..]),
        _ => (false, args),
    };
    let (input, flags) = args.split_last().context(USAGE)?;
    let key_flag = if decrypt { "-i" } else { "-R" };
    let options = Options::parse(flags, &[key_flag, "-o"]).map_err(|_| anyhow::anyhow!(USAGE))?;
    let keyfile = vfs::resolve(cwd, options.required(key_flag)?)?;
    let out = vfs::resolve(cwd, options.required("-o")?)?;
    ensure!(vfs::lookup(db, &out)?.is_none(), "目标已存在 {out}");
    let key = read_text(db, &keyfile)?;
    let file = vfs::read(db, &vfs::resolve(cwd, input)?)?;
    let (result, action) = if decrypt {
        let identity = crypto::parse_identity(single_key(&key)?)?;
        let plaintext = age::decrypt(&identity, &file)
            .map_err(|_| anyhow::anyhow!("age 解密失败，请核对私钥和密文完整性"))?;
        (Zeroizing::new(plaintext), "解密")
    } else {
        let recipient = single_key(&key)?
            .parse::<age::pq::Recipient>()
            .map_err(|_| anyhow::anyhow!("需要单个有效的 age 后量子公钥"))?;
        let ciphertext =
            age::encrypt(&recipient, &file).map_err(|_| anyhow::anyhow!("age 加密失败"))?;
        (Zeroizing::new(ciphertext), "加密")
    };
    write_new(db, &out, &result)?;
    Ok(Output::text(format!("age 已{action}  {out}\n")))
}

pub(crate) fn age_public(db: &Connection, cwd: &str, args: &[String]) -> Result<Output> {
    ensure!(
        matches!(args, [flag, _] if flag == "-y"),
        "用法  age-keygen -y 私钥文件"
    );
    let key = read_text(db, &vfs::resolve(cwd, &args[1])?)?;
    let identity = crypto::parse_identity(single_key(&key)?)?;
    Ok(Output::text(format!("{}\n", identity.to_public())))
}
