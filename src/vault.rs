//! One authenticated envelope covers the entire SQLite image, including
//! filenames, free pages and templates. SQLite never opens the vault path.
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use memmap2::{Advice, MmapMut};
use rusqlite::{Connection, MAIN_DB, backup::Backup, serialize::Data};
use tempfile::NamedTempFile;
use zeroize::{Zeroize, Zeroizing};

use crate::vfs;

const MAGIC: &[u8; 8] = b"ASCVLT\x01\0";
const SALT_SIZE: usize = 16;
const HEADER_SIZE: usize = 8 + SALT_SIZE + 24;
const MAX_DB: usize = 64 * 1024 * 1024;
const MAX_DISK: usize = HEADER_SIZE + MAX_DB + 16;
pub const MIN_PASSWORD: usize = 10;

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).context("无法获取系统随机数")?;
    Ok(bytes)
}

struct Secret {
    salt: [u8; SALT_SIZE],
    key: MmapMut,
    locked: bool,
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Wipe before the anonymous mapping is released (and unlocked).
        self.key[..].zeroize();
    }
}

impl Secret {
    fn new(password: &str) -> Result<Self> {
        ensure!(
            password.chars().count() >= MIN_PASSWORD && !password.trim().is_empty(),
            "主密码至少需要 {MIN_PASSWORD} 个字符"
        );
        Self::derive(password, random()?)
    }

    fn derive(password: &str, salt: [u8; SALT_SIZE]) -> Result<Self> {
        ensure!(password.len() <= 4096, "密码过长");
        // Keep the long-lived database key off the general-purpose heap.
        // Don't inherit it in a fork, even briefly before the worker execs.
        let key = MmapMut::map_anon(32)?;
        key.advise(Advice::DontDump)?;
        key.advise(Advice::DontFork)?;
        let locked = key.lock().is_ok();
        let mut secret = Self { salt, key, locked };
        // RFC 9106, section 7.4, second recommended Argon2id profile.
        let params = Params::new(65536, 3, 4, Some(32))?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(
            password.as_bytes(),
            &salt,
            &mut secret.key,
        )?;
        Ok(secret)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new_from_slice(&self.key).expect("32-byte vault key")
    }

    fn seal(&self, db: &mut Connection) -> Result<Vec<u8>> {
        let nonce = XNonce::from(random::<24>()?);
        let mut header = [0; HEADER_SIZE];
        header[..8].copy_from_slice(MAGIC);
        header[8..24].copy_from_slice(&self.salt);
        header[24..].copy_from_slice(&nonce);
        let mut image = db.serialize(MAIN_DB)?;
        ensure!(image.len() <= MAX_DB, "保险库已达到 64 MiB 上限");
        let sealed = self.cipher().encrypt(
            &nonce,
            Payload {
                msg: &image,
                aad: &header,
            },
        );
        if let Data::Owned(bytes) = &mut image {
            bytes.zeroize();
        }
        let sealed = sealed.map_err(|_| anyhow!("保险库加密失败"))?;
        let mut out = Vec::with_capacity(HEADER_SIZE + sealed.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    fn open(password: &str, bytes: &[u8]) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        ensure!(
            (HEADER_SIZE + 16..=MAX_DISK).contains(&bytes.len()) && bytes.starts_with(MAGIC),
            "保险库格式无效或版本不受支持"
        );
        let (header, ciphertext) = bytes.split_at(HEADER_SIZE);
        let secret = Self::derive(password, header[8..24].try_into()?)?;
        let nonce = XNonce::try_from(&header[24..])?;
        let image = secret
            .cipher()
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| anyhow!("主密码错误或保险库已损坏"))?;
        Ok((secret, Zeroizing::new(image)))
    }
}

fn database() -> Result<Connection> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(
        "PRAGMA temp_store=MEMORY;
         PRAGMA journal_mode=MEMORY;
         PRAGMA secure_delete=ON;
         PRAGMA trusted_schema=OFF;
         PRAGMA max_page_count=16384;",
    )?;
    Ok(db)
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn lock(path: &Path) -> Result<File> {
    // Keep this empty lock file across atomic replacements, including while
    // the app is closed. Unlinking it would allow another inode to be locked.
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let lock = OpenOptions::new()
        .mode(0o600)
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(name)?;
    ensure!(lock.metadata()?.is_file(), "锁文件无效");
    lock.try_lock()
        .context("保险库已被其他会话打开，或当前磁盘不支持文件锁")?;
    Ok(lock)
}

fn read_envelope(path: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1,
        "需要独立的普通保险库文件"
    );
    ensure!(meta.len() <= MAX_DISK as u64, "保险库过大");
    let mut bytes = Vec::new();
    file.take(MAX_DISK as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub struct Vault {
    path: PathBuf,
    _lock: File,
    secret: Secret,
    db: Connection,
    // Detect replacement/deletion by e.g. a sync client between saves.
    identity: (u64, u64, i64, i64),
    sync_warning: bool,
}

fn identity(meta: &fs::Metadata) -> (u64, u64, i64, i64) {
    (meta.dev(), meta.ino(), meta.mtime(), meta.mtime_nsec())
}

impl Vault {
    pub fn create(path: &Path, password: &str) -> Result<Self> {
        ensure!(!path.try_exists()?, "保险库已存在，请选择解锁或更换路径");
        let secret = Secret::new(password)?;
        let lock = lock(path)?;
        let mut db = database()?;
        vfs::initialize(&db)?;
        let bytes = secret.seal(&mut db)?;
        let (identity, sync_warning) = Self::persist(path, &bytes, false)?;
        Ok(Self {
            path: path.to_owned(),
            _lock: lock,
            secret,
            db,
            identity,
            sync_warning,
        })
    }

    pub fn unlock(path: &Path, password: &str) -> Result<Self> {
        let meta = fs::symlink_metadata(path).context("找不到保险库")?;
        let lock = lock(path)?;
        let (secret, image) = Secret::open(password, &read_envelope(path)?)?;
        let mut db = database()?;
        db.deserialize_read_exact(MAIN_DB, image.as_slice(), image.len(), false)?;
        db.execute_batch("PRAGMA journal_mode=MEMORY; PRAGMA max_page_count=16384;")?;
        ensure!(
            db.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))? == "ok",
            "数据库完整性检查失败"
        );
        vfs::upgrade(&db)?;
        vfs::validate(&db)?;
        Ok(Self {
            path: path.to_owned(),
            _lock: lock,
            secret,
            db,
            identity: identity(&meta),
            sync_warning: false,
        })
    }

    fn persist(path: &Path, bytes: &[u8], replace: bool) -> Result<((u64, u64, i64, i64), bool)> {
        let directory = File::open(parent(path))?;
        let mut temp = NamedTempFile::new_in(parent(path))?;
        temp.write_all(bytes)?;
        temp.as_file().sync_all()?;
        let id = identity(&temp.as_file().metadata()?);
        if replace {
            temp.persist(path)?;
        } else {
            temp.persist_noclobber(path)?;
        }
        // The rename is the commit point. A failed directory fsync affects
        // crash durability but must never revert the in-memory state.
        Ok((id, directory.sync_all().is_err()))
    }

    fn replace(&mut self, bytes: &[u8]) -> Result<()> {
        let meta = fs::symlink_metadata(&self.path).context("保险库已被移走，未写入")?;
        ensure!(
            identity(&meta) == self.identity && meta.nlink() == 1,
            "保险库已在外部改动，已拒绝覆盖。请重新解锁"
        );
        (self.identity, self.sync_warning) = Self::persist(&self.path, bytes, true)?;
        Ok(())
    }

    pub fn change_password(&mut self, old: &str, new: &str) -> Result<()> {
        let _ = Secret::open(old, &read_envelope(&self.path)?)?;
        let next = Secret::new(new)?;
        let encrypted = next.seal(&mut self.db)?;
        self.replace(&encrypted)?;
        self.secret = next;
        Ok(())
    }

    pub fn key_locked(&self) -> bool {
        self.secret.locked
    }
    pub fn sync_warning(&self) -> bool {
        self.sync_warning
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn db(&self) -> &Connection {
        &self.db
    }

    /// Stage changes in a second in-memory SQLite connection. OpenSSL can
    /// create, rename and update several files in one invocation. Errors,
    /// cancellation and failed disk writes discard the entire operation.
    pub(crate) fn edit<T>(&mut self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.edit_checked(|_, db| f(db), || Ok(()))
    }

    pub(crate) fn edit_checked<T>(
        &mut self,
        f: impl FnOnce(&Connection, &Connection) -> Result<T>,
        before_commit: impl FnOnce() -> Result<()>,
    ) -> Result<T> {
        let mut next = database()?;
        Backup::new(&self.db, &mut next)?.run_to_completion(256, Duration::ZERO, None)?;
        let before = next.total_changes();
        let result = f(&self.db, &next)?;
        if next.total_changes() != before {
            let encrypted = self.secret.seal(&mut next)?;
            before_commit()?;
            self.replace(&encrypted)?;
            self.db = next;
        }
        Ok(result)
    }
}
