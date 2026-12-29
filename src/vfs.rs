//! A POSIX-like tree. Only normalized absolute UTF-8 paths enter SQLite.
//! No function here resolves an operating system path.
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::io;
use zeroize::Zeroizing;

pub const MAX_FILE: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub directory: bool,
    pub size: usize,
    pub modified: i64,
    /// openssl rehash creates read-only links to sibling certificate files.
    pub link: Option<String>,
    pub(crate) inode: i64,
}

impl Entry {
    pub fn name(&self) -> &str {
        name(&self.path)
    }

    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            inode: row.get(0)?,
            path: row.get(1)?,
            directory: row.get(2)?,
            size: row.get::<_, u32>(3)? as usize,
            modified: row.get(4)?,
            link: row.get(5)?,
        })
    }
}

pub fn name(path: &str) -> &str {
    if path == "/" {
        "/"
    } else {
        path.rsplit('/').next().unwrap_or(path)
    }
}

pub fn parent(path: &str) -> &str {
    path.rsplit_once('/')
        .map(|(dir, _)| dir)
        .filter(|dir| !dir.is_empty())
        .unwrap_or("/")
}

pub fn within(path: &str, dir: &str) -> bool {
    dir == "/" || path == dir || path.strip_prefix(dir).is_some_and(|s| s.starts_with('/'))
}

pub fn resolve(cwd: &str, input: &str) -> Result<String> {
    ensure!(!input.is_empty(), "路径不能为空");
    ensure!(
        !input.chars().any(char::is_control),
        "路径中不能包含控制字符"
    );
    let base = if input.starts_with('/') { "" } else { cwd };
    let mut parts = Vec::new();
    for part in base.split('/').chain(input.split('/')) {
        match part {
            "" | "." => (),
            ".." => {
                parts.pop();
            }
            s => {
                ensure!(s.len() <= 255, "文件名过长");
                parts.push(s);
            }
        }
    }
    let path = format!("/{}", parts.join("/"));
    ensure!(
        path.len() <= 4096 && parts.len() <= 128,
        "虚拟路径过长或层级过深"
    );
    Ok(path)
}

pub(crate) fn initialize(db: &Connection) -> Result<()> {
    db.execute_batch(
        "PRAGMA user_version=2;
         CREATE TABLE nodes (
            path TEXT PRIMARY KEY NOT NULL,
            data BLOB CHECK (length(data) <= 16777216),
            link TEXT CHECK (link IS NULL OR (data IS NOT NULL AND length(data)=0)),
            modified INTEGER NOT NULL DEFAULT (unixepoch())
         ) STRICT;
         CREATE VIEW entries AS
            SELECT rowid AS inode, path, data IS NULL AS directory,
                   coalesce(length(data), 0) AS size, modified, link FROM nodes;
         CREATE TABLE templates (name TEXT PRIMARY KEY NOT NULL, body TEXT NOT NULL) STRICT;
         INSERT INTO nodes(path) VALUES ('/'),('/certs'),('/keys'),('/requests'),
             ('/etc'),('/etc/ssl'),('/etc/ssl/certs'),('/etc/ssl/ca'),('/etc/ssl/ca/newcerts');",
    )?;
    write(db, "/etc/ssl/ca/index.txt", b"", false)?;
    write(db, "/etc/ssl/ca/serial", b"1000\n", false)?;
    write(
        db,
        "/etc/ssl/openssl.cnf",
        include_bytes!("../native/openssl.cnf"),
        false,
    )?;
    Ok(())
}

pub(crate) fn upgrade(db: &Connection) -> Result<()> {
    let version = db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?;
    ensure!(matches!(version, 1 | 2), "不支持的数据库版本");
    if version == 1 {
        db.execute_batch(
            "ALTER TABLE nodes ADD COLUMN link TEXT
                CHECK (link IS NULL OR (data IS NOT NULL AND length(data)=0));
            DROP VIEW entries;
            CREATE VIEW entries AS
                SELECT rowid AS inode, path, data IS NULL AS directory,
                       coalesce(length(data), 0) AS size, modified, link FROM nodes;
            PRAGMA user_version=2;",
        )?;
    }
    Ok(())
}

fn link_path(path: &str, target: &str) -> Result<String> {
    ensure!(
        !target.contains('/') && !matches!(target, "." | ".." | ""),
        "链接只能指向同一虚拟目录下的文件"
    );
    let dest = resolve(parent(path), target)?;
    ensure!(dest != path, "链接不能指向自身");
    Ok(dest)
}

pub(crate) fn validate(db: &Connection) -> Result<()> {
    let entries = tree(db)?;
    ensure!(entries.len() <= MAX_ENTRIES, "虚拟文件数量超限");
    let mut dirs = std::collections::HashSet::new();
    for entry in &entries {
        ensure!(
            entry.path == resolve("/", &entry.path)? && entry.size <= MAX_FILE,
            "虚拟文件元数据损坏"
        );
        if entry.path != "/" {
            ensure!(dirs.contains(parent(&entry.path)), "虚拟目录结构损坏");
        }
        if entry.directory {
            dirs.insert(entry.path.as_str());
        }
        if let Some(target) = &entry.link {
            link_path(&entry.path, target)?;
        }
    }
    ensure!(dirs.contains("/"), "根目录不存在");
    Ok(())
}

pub(crate) fn tree(db: &Connection) -> Result<Vec<Entry>> {
    let mut query = db.prepare("SELECT * FROM entries ORDER BY path")?;
    Ok(query
        .query_map([], Entry::from_row)?
        .collect::<rusqlite::Result<_>>()?)
}

/// Evaluate the result of the whole pipeline, including provider-generated
/// output names. A move that preserves the same file does not lose its data.
pub(crate) fn destructive_changes(old: &Connection, staged: &Connection) -> Result<Vec<String>> {
    let mut files =
        old.prepare("SELECT rowid,path,data,link FROM nodes WHERE data IS NOT NULL ORDER BY path")?;
    let mut rows = files.query([])?;
    let mut retained = staged.prepare(
        "SELECT EXISTS (SELECT 1 FROM nodes WHERE (rowid=?1 OR path=?2) AND data=?3 AND link IS ?4)"
    )?;
    let mut changed = Vec::new();
    while let Some(row) = rows.next()? {
        let path: &str = row.get_ref(1)?.as_str()?;
        let same: bool = retained.query_row(
            params![
                row.get::<_, i64>(0)?,
                path,
                row.get_ref(2)?,
                row.get_ref(3)?
            ],
            |row| row.get(0),
        )?;
        if !same {
            changed.push(path.to_owned());
        }
    }
    Ok(changed)
}

pub(crate) fn children(db: &Connection, dir: &str) -> Result<Vec<Entry>> {
    require_dir(db, dir)?;
    let mut result: Vec<_> = tree(db)?
        .into_iter()
        .filter(|e| e.path != "/" && parent(&e.path) == dir)
        .collect();
    result.sort_by_key(|e| !e.directory);
    Ok(result)
}

pub(crate) fn lookup(db: &Connection, path: &str) -> Result<Option<Entry>> {
    Ok(db
        .query_row(
            "SELECT * FROM entries WHERE path=?1",
            [path],
            Entry::from_row,
        )
        .optional()?)
}

pub(crate) fn stat(db: &Connection, path: &str) -> Result<Entry> {
    lookup(db, path)?
        .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))
        .with_context(|| format!("找不到 {path}"))
}

pub(crate) fn follow(db: &Connection, entry: Entry) -> Result<Entry> {
    let Some(target) = &entry.link else {
        return Ok(entry);
    };
    let file = stat(db, &link_path(&entry.path, target)?)?;
    if file.link.is_some() || file.directory {
        return Err(io::Error::from_raw_os_error(libc::ELOOP)).context("链接目标必须是普通文件");
    }
    Ok(file)
}

pub(crate) fn link(db: &Connection, path: &str, target: &str) -> Result<()> {
    let source = stat(db, &link_path(path, target)?)?;
    ensure!(
        source.link.is_none() && !source.directory,
        "链接目标必须是普通文件"
    );
    if lookup(db, path)?.is_some() {
        return Err(exists(path));
    }
    can_add(db, path)?;
    db.execute(
        "INSERT INTO nodes(path,data,link) VALUES (?1,X'',?2)",
        params![path, target],
    )?;
    Ok(())
}

fn require_dir(db: &Connection, path: &str) -> Result<()> {
    if !stat(db, path)?.directory {
        return Err(io::Error::from_raw_os_error(libc::ENOTDIR))
            .context(format!("不是目录 {path}"));
    }
    Ok(())
}

fn can_add(db: &Connection, path: &str) -> Result<()> {
    require_dir(db, parent(path))?;
    ensure!(
        db.query_row("SELECT count(*) FROM nodes", [], |r| r.get::<_, u32>(0))?
            < MAX_ENTRIES as u32,
        "虚拟文件数量已达到 {MAX_ENTRIES} 项"
    );
    Ok(())
}

fn exists(path: &str) -> anyhow::Error {
    anyhow::Error::from(io::Error::from_raw_os_error(libc::EEXIST))
        .context(format!("路径已存在 {path}"))
}

pub(crate) fn mkdir(db: &Connection, path: &str, recursive: bool) -> Result<()> {
    if let Some(entry) = lookup(db, path)? {
        if recursive && entry.directory {
            return Ok(());
        }
        return Err(exists(path));
    }
    if recursive {
        mkdir(db, parent(path), true)?;
    }
    can_add(db, path)?;
    db.execute("INSERT INTO nodes(path) VALUES (?1)", [path])?;
    Ok(())
}

pub(crate) fn read(db: &Connection, path: &str) -> Result<Zeroizing<Vec<u8>>> {
    let file = follow(db, stat(db, path)?)?;
    if file.directory {
        return Err(io::Error::from_raw_os_error(libc::EISDIR)).context(format!("{path} 是目录"));
    }
    Ok(Zeroizing::new(db.query_row(
        "SELECT data FROM nodes WHERE path=?1",
        [file.path],
        |r| r.get(0),
    )?))
}

pub(crate) fn write(db: &Connection, path: &str, data: &[u8], replace: bool) -> Result<()> {
    ensure!(data.len() <= MAX_FILE, "单个文件不能超过 16 MiB");
    match lookup(db, path)? {
        Some(e) if e.directory => {
            return Err(io::Error::from_raw_os_error(libc::EISDIR))
                .context(format!("{path} 是目录"));
        }
        Some(_) if !replace => return Err(exists(path)),
        Some(e) if e.link.is_some() => {
            return Err(io::Error::from_raw_os_error(libc::EROFS))
                .context("虚拟链接仅可读取，请编辑原文件");
        }
        Some(_) => (),
        None => can_add(db, path)?,
    }
    db.execute(
        "INSERT INTO nodes(path,data) VALUES (?1,?2)
        ON CONFLICT(path) DO UPDATE SET data=excluded.data, modified=unixepoch()",
        params![path, data],
    )?;
    Ok(())
}

pub(crate) fn remove(db: &Connection, path: &str, recursive: bool) -> Result<()> {
    ensure!(path != "/", "无法删除根目录");
    let entry = stat(db, path)?;
    if entry.directory && !recursive {
        return Err(io::Error::from_raw_os_error(libc::EISDIR))
            .context(format!("{path} 是目录，请使用 rmdir 或 rm -r"));
    }
    db.execute(
        "DELETE FROM nodes WHERE path=?1 OR substr(path,1,length(?1)+1)=?1||'/'",
        [path],
    )?;
    Ok(())
}

pub(crate) fn rename(db: &Connection, from: &str, to: &str, overwrite: bool) -> Result<()> {
    ensure!(from != "/" && to != "/", "无法移动根目录");
    let source = stat(db, from)?;
    if from == to {
        return Ok(());
    }
    ensure!(!within(to, from), "不能将目录移入自身");
    require_dir(db, parent(to))?;
    if let Some(destination) = lookup(db, to)? {
        if !overwrite || destination.directory || source.directory {
            return Err(exists(to));
        }
        remove(db, to, false)?;
    }
    if source.directory {
        for entry in tree(db)?.into_iter().filter(|e| within(&e.path, from)) {
            resolve("/", &format!("{}{}", to, &entry.path[from.len()..]))?;
        }
    }
    db.execute(
        "UPDATE nodes SET path=?2||substr(path,length(?1)+1), modified=unixepoch()
        WHERE path=?1 OR substr(path,1,length(?1)+1)=?1||'/'",
        [from, to],
    )?;
    Ok(())
}
