use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use rusqlite::Connection;
use unicode_width::UnicodeWidthStr;
use zeroize::Zeroizing;

use crate::{
    engine::{self, Control, Output},
    keytree,
    syntax::{self, Stage},
    templates::{self, Template},
    vault::Vault,
    vfs::{self, Entry, MAX_FILE},
};

const COMMANDS: &[(&str, &str)] = &[
    (
        "openssl <命令> [参数]",
        "内置 OpenSSL · 输入 openssl help 查看全部命令",
    ),
    (
        "altasci new | recover | aes | age",
        "双根密钥与子密钥 · 输入 altasci help 查看用法",
    ),
    (
        "age -R | age -d -i  ·  age-keygen -y",
        "后量子文件加解密和公钥提取",
    ),
    ("pwd  cd  ls [-l]  tree  stat  readlink", "浏览虚拟文件系统"),
    ("mkdir [-p]  touch  cp  mv", "创建、复制和移动"),
    ("rm [-r]  rmdir", "删除文件或目录"),
    ("cat  echo [-n]  head  tail", "读写文本，支持 <、>、>> 和 |"),
    ("grep  wc  xxd  cmp", "检查文本和二进制文件"),
    ("sha256sum  base64 [-d]", "使用内置 OpenSSL"),
    ("template list | show 名称", "查看内置和自定义模板"),
    (
        "template save 名称 '命令'",
        "新建或更新模板，使用 {{变量}} 占位",
    ),
    ("template run 名称 键=值 ...", "填入模板变量并执行"),
    ("template rm 名称", "删除自定义模板"),
    ("clear  lock  exit", "清屏、锁定和退出"),
];

const EXAMPLES: &str = r#"
示例
  openssl genpkey -algorithm ML-DSA-65 -out /keys/server.key
  template run csr key=/keys/server.key csr=/requests/server.csr country=CN state=Beijing locality=Beijing org=MyOrg common_name=www.example.com
  openssl req -in /requests/server.csr -verify -noout -subject
  echo -n hello | openssl dgst -sha256
所有路径都在保险库内。请通过导入或导出访问本机文件。
"#;

fn help() -> String {
    // Keep the description column aligned in both the desktop and a terminal.
    let column = COMMANDS
        .iter()
        .map(|(cmd, _)| cmd.width())
        .max()
        .unwrap_or(0)
        + 2;
    let mut out = String::new();
    for &(cmd, description) in COMMANDS {
        out.push_str(cmd);
        out.extend(std::iter::repeat_n(' ', column - cmd.width()));
        out.push_str(description);
        out.push('\n');
    }
    out.push_str(EXAMPLES);
    out
}

pub struct Console {
    vault: Vault,
    cwd: String,
    worker: PathBuf,
}

impl Console {
    pub fn new(vault: Vault) -> Self {
        Self {
            vault,
            cwd: "/".into(),
            worker: PathBuf::from("/proc/self/exe"),
        }
    }

    /// For integration tests hosted by the Rust test harness.
    pub fn with_worker(mut self, binary: &Path) -> Self {
        self.worker = binary.to_owned();
        self
    }

    pub fn cwd(&self) -> &str {
        &self.cwd
    }
    pub fn path(&self) -> &Path {
        self.vault.path()
    }
    pub fn key_locked(&self) -> bool {
        self.vault.key_locked()
    }
    pub fn sync_warning(&self) -> bool {
        self.vault.sync_warning()
    }
    pub fn entries(&self) -> Result<Vec<Entry>> {
        vfs::tree(self.vault.db())
    }
    pub fn templates(&self) -> Result<Vec<Template>> {
        templates::list(self.vault.db())
    }
    pub fn change_password(&mut self, old: &str, new: &str) -> Result<()> {
        self.vault.change_password(old, new)
    }

    pub fn save_template(&mut self, name: &str, body: &str) -> Result<()> {
        self.vault.edit(|db| templates::save(db, name, body))
    }

    pub fn remove_template(&mut self, name: &str) -> Result<()> {
        self.vault.edit(|db| templates::delete(db, name))
    }

    pub fn read_file(&self, path: &str) -> Result<Zeroizing<Vec<u8>>> {
        vfs::read(self.vault.db(), &vfs::resolve(&self.cwd, path)?)
    }

    pub fn write_file(&mut self, path: &str, data: &[u8], replace: bool) -> Result<()> {
        let path = vfs::resolve(&self.cwd, path)?;
        self.vault.edit(|db| vfs::write(db, &path, data, replace))
    }

    // These two methods are deliberately not commands. A template, redirect
    // or OpenSSL config cannot turn a virtual path into a host operation.
    pub fn import_file(&mut self, local: &Path, virtual_path: &str) -> Result<()> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(local)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() <= MAX_FILE as u64,
            "只能导入不超过 16 MiB 的普通文件"
        );
        let mut data = Zeroizing::new(Vec::new());
        file.take(MAX_FILE as u64 + 1).read_to_end(&mut data)?;
        self.write_file(virtual_path, &data, false)
    }

    pub fn export_file(&self, virtual_path: &str, local: &Path) -> Result<()> {
        let data = self.read_file(virtual_path)?;
        let mut file = OpenOptions::new()
            .write(true)
            .mode(0o600)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(local)
            .context("无法新建导出文件，已有文件不会被覆盖")?;
        if let Err(err) = file.write_all(&data).and_then(|_| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(local);
            return Err(err.into());
        }
        Ok(())
    }

    pub fn run(&mut self, line: &str, control: &mut Control<'_>) -> Result<Output> {
        self.run_with_keys(line, control, None)
    }

    /// Interactive UIs should provide a separate, trusted channel for
    /// mnemonic backup and recovery. An error discards all staged files.
    pub fn run_with_keys(
        &mut self,
        line: &str,
        control: &mut Control<'_>,
        dialogs: Option<keytree::Dialogs<'_>>,
    ) -> Result<Output> {
        control.check()?;
        let mut stages = syntax::parse(line)?;
        if stages[0].args[0] == "template" {
            ensure!(
                stages.len() == 1 && stages[0].input.is_none() && stages[0].output.is_none(),
                "请将重定向和管道写入模板正文"
            );
            let cmd = &stages[0].args;
            let arg = cmd.get(1).map(String::as_str).unwrap_or("list");
            let builtins = self.templates()?;
            let find = |name: &str| {
                builtins
                    .iter()
                    .find(|t| t.name == name)
                    .ok_or_else(|| anyhow::anyhow!("模板不存在 {name}"))
            };
            match arg {
                "list" if cmd.len() <= 2 => {
                    return Ok(Output::text(
                        builtins
                            .iter()
                            .map(|t| {
                                format!("{}  {}\n", if t.builtin { "内置" } else { "自定" }, t.name)
                            })
                            .collect::<String>(),
                    ));
                }
                "show" if cmd.len() == 3 => {
                    return Ok(Output::text(format!("{}\n", find(&cmd[2])?.body)));
                }
                "save" if cmd.len() == 4 => {
                    self.save_template(&cmd[2], &cmd[3])?;
                    return Ok(Output::text("模板已保存\n"));
                }
                "rm" if cmd.len() == 3 => {
                    self.remove_template(&cmd[2])?;
                    return Ok(Output::text("模板已删除\n"));
                }
                "run" if cmd.len() >= 3 => {
                    let template = find(&cmd[2])?;
                    let mut values = BTreeMap::new();
                    for pair in &cmd[3..] {
                        let (name, value) = pair.split_once('=').context("变量格式应为 名称=值")?;
                        ensure!(
                            values.insert(name.to_owned(), value.to_owned()).is_none(),
                            "重复的变量 {name}"
                        );
                    }
                    stages = templates::render(&template.body, &values)?;
                }
                _ => bail!(
                    "用法  template list | show 名称 | save 名称 '命令' | run 名称 键=值 … | rm 名称"
                ),
            }
        }
        if stages[0].args[0] == "cd" {
            let stage = &stages[0];
            ensure!(
                stages.len() == 1
                    && stage.args.len() <= 2
                    && stage.input.is_none()
                    && stage.output.is_none(),
                "用法  cd [目录]"
            );
            let next = vfs::resolve(&self.cwd, stage.args.get(1).map_or("/", String::as_str))?;
            ensure!(
                vfs::stat(self.vault.db(), &next)?.directory,
                "不是目录 {next}"
            );
            self.cwd = next;
            return Ok(Output::default());
        }

        let cancel = control.cancel.clone();
        let pipeline = |original: &Connection, db: &Connection| -> Result<Output> {
            if stages[0].args[0] == "age" {
                let stage = &stages[0];
                ensure!(
                    stages.len() == 1 && stage.input.is_none() && stage.output.is_none(),
                    "age 需单独执行，请使用 -o 指定输出文件"
                );
                return keytree::age_file(db, &self.cwd, &stage.args[1..]);
            }
            if stages[0].args[0] == "altasci" {
                let stage = &stages[0];
                ensure!(
                    stages.len() == 1 && stage.input.is_none() && stage.output.is_none(),
                    "altasci 需单独执行，请使用 --in、--key 或 --out 指定虚拟路径"
                );
                if let Some(mut ui) = dialogs {
                    return keytree::run(db, &self.cwd, &stage.args[1..], &mut ui);
                }
                let mut ui = keytree::Dialogs {
                    backup: &mut |_| {
                        bail!("请指定 --mnemonic-out 虚拟文件，或使用支持助记词备份的交互界面")
                    },
                    read_secret: &mut |label| (control.prompt)(label, true),
                };
                return keytree::run(db, &self.cwd, &stage.args[1..], &mut ui);
            }
            let before = db.total_changes();
            let mut bytes = None;
            let mut messages = String::new();
            for Stage {
                args,
                input,
                output,
            } in stages
            {
                control.check()?;
                if let Some(path) = input {
                    bytes = Some(vfs::read(db, &vfs::resolve(&self.cwd, &path)?)?);
                }
                let stdin = bytes.as_ref().map(|b| b.as_slice());
                let result = match args[0].as_str() {
                    "openssl" => {
                        engine::run(&self.worker, db, &self.cwd, &args[1..], stdin, control)?
                    }
                    "sha256sum" | "base64" => {
                        let mut opts = if args[0] == "base64" {
                            vec!["base64".to_owned()]
                        } else {
                            vec!["dgst".into(), "-sha256".into(), "-r".into()]
                        };
                        opts.extend_from_slice(&args[1..]);
                        engine::run(&self.worker, db, &self.cwd, &opts, stdin, control)?
                    }
                    name => builtin(db, &self.cwd, name, &args[1..], stdin)?,
                };
                control.check()?;
                messages.push_str(&result.stderr);
                ensure!(messages.len() <= MAX_FILE, "错误输出超过上限");
                let mut data = result.stdout;
                if let Some((path, append)) = output {
                    let path = vfs::resolve(&self.cwd, &path)?;
                    if append && vfs::lookup(db, &path)?.is_some() {
                        let mut old = vfs::read(db, &path)?;
                        old.extend_from_slice(&data);
                        data = old;
                    }
                    vfs::write(db, &path, &data, true)?;
                    data = Zeroizing::new(Vec::new());
                }
                ensure!(data.len() <= MAX_FILE, "输出超过上限");
                bytes = Some(data);
            }
            if db.total_changes() != before
                && let Some(review) = control.review.as_mut()
            {
                let changed = vfs::destructive_changes(original, db)?;
                if !changed.is_empty() {
                    review(&changed)?;
                }
            }
            control.check()?;
            Ok(Output {
                stdout: bytes.unwrap_or_default(),
                stderr: messages,
            })
        };
        self.vault.edit_checked(pipeline, || {
            ensure!(
                !cancel.load(std::sync::atomic::Ordering::Relaxed),
                "已取消命令"
            );
            Ok(())
        })
    }
}

fn builtin(
    db: &Connection,
    cwd: &str,
    cmd: &str,
    args: &[String],
    input: Option<&[u8]>,
) -> Result<Output> {
    let path = |s: &str| vfs::resolve(cwd, s);
    let file = |s: &str| -> Result<Zeroizing<Vec<u8>>> {
        if s == "-" {
            Ok(Zeroizing::new(input.unwrap_or_default().to_vec()))
        } else {
            vfs::read(db, &path(s)?)
        }
    };
    let single = |params: &[String]| -> Result<Zeroizing<Vec<u8>>> {
        ensure!(params.len() <= 1, "用法  {cmd} [文件]");
        file(params.first().map_or("-", String::as_str))
    };
    let mut text = String::new();
    match cmd {
        "help" | "?" => text = help(),
        "pwd" if args.is_empty() => text = format!("{cwd}\n"),
        "readlink" if args.len() == 1 => {
            let target = vfs::stat(db, &path(&args[0])?)?
                .link
                .context("不是虚拟链接")?;
            text = format!("{target}\n");
        }
        "echo" => {
            let no_newline = args.first().is_some_and(|s| s == "-n");
            text = args[usize::from(no_newline)..].join(" ");
            if !no_newline {
                text.push('\n');
            }
        }
        "ls" | "tree" | "stat" => {
            let long = cmd == "stat"
                || args
                    .first()
                    .is_some_and(|s| matches!(s.as_str(), "-l" | "-la" | "-al"));
            let args = if long && cmd != "stat" {
                &args[1..]
            } else {
                args
            };
            ensure!(args.len() <= 1, "用法  {cmd} [路径]");
            let root = path(args.first().map_or(".", String::as_str))?;
            let entry = vfs::stat(db, &root)?;
            let entries = if !entry.directory || cmd == "stat" {
                vec![entry]
            } else if cmd == "tree" {
                let mut subtree: Vec<_> = vfs::tree(db)?
                    .into_iter()
                    .filter(|e| vfs::within(&e.path, &root))
                    .collect();
                // Compare components, so /main/keys precedes /main-2 even
                // though '-' sorts before '/' in SQLite's byte ordering.
                subtree.sort_unstable_by(|a, b| a.path.split('/').cmp(b.path.split('/')));
                subtree
            } else {
                vfs::children(db, &root)?
            };
            for e in entries {
                if long {
                    text.push_str(&format!(
                        "{} {:>9}  {}  ",
                        if e.directory {
                            "d"
                        } else if e.link.is_some() {
                            "l"
                        } else {
                            "-"
                        },
                        e.size,
                        e.modified
                    ));
                }
                if cmd == "tree" {
                    let depth = e.path[root.len()..]
                        .split('/')
                        .filter(|s| !s.is_empty())
                        .count();
                    text.push_str(&"  ".repeat(depth));
                }
                text.push_str(if cmd == "stat" || (cmd == "tree" && e.path == root) {
                    &e.path
                } else {
                    e.name()
                });
                if e.directory && e.path != "/" {
                    text.push('/');
                }
                if let Some(target) = e.link {
                    text.push_str(&format!(" -> {target}"));
                }
                text.push('\n');
            }
        }
        "mkdir" | "touch" | "rm" | "rmdir" => {
            let flag = matches!(
                (cmd, args.first().map(String::as_str)),
                ("mkdir", Some("-p")) | ("rm", Some("-r" | "-R"))
            );
            let args = &args[usize::from(flag)..];
            ensure!(!args.is_empty(), "用法  {cmd} 路径 …");
            for arg in args {
                let p = path(arg)?;
                match cmd {
                    "mkdir" => vfs::mkdir(db, &p, flag)?,
                    "touch" => {
                        if vfs::lookup(db, &p)?.is_none() {
                            vfs::write(db, &p, &[], false)?;
                        } else {
                            db.execute(
                                "UPDATE nodes SET modified=unixepoch() WHERE path=?1",
                                [&p],
                            )?;
                        }
                    }
                    _ => {
                        ensure!(!vfs::within(cwd, &p), "不能删除当前目录或其上级目录");
                        if cmd == "rmdir" {
                            ensure!(vfs::children(db, &p)?.is_empty(), "目录非空");
                        }
                        vfs::remove(db, &p, flag || cmd == "rmdir")?;
                    }
                }
            }
        }
        "cp" | "mv" | "cmp" if args.len() == 2 => {
            let src = path(&args[0])?;
            let mut dest = path(&args[1])?;
            if cmd != "cmp" && vfs::lookup(db, &dest)?.is_some_and(|e| e.directory) {
                dest = vfs::resolve(&dest, vfs::name(&src))?;
            }
            match cmd {
                "cp" => vfs::write(db, &dest, &vfs::read(db, &src)?, false)?,
                "mv" => {
                    ensure!(!vfs::within(cwd, &src), "不能移动当前目录或其上级目录");
                    vfs::rename(db, &src, &dest, false)?;
                }
                _ => {
                    ensure!(
                        vfs::read(db, &src)? == vfs::read(db, &dest)?,
                        "文件内容不同"
                    );
                    text.push_str("文件内容相同\n");
                }
            }
        }
        "cat" => {
            let mut output = Output::default();
            if args.is_empty() {
                output.stdout.extend_from_slice(input.unwrap_or_default());
            }
            for arg in args {
                let data = file(arg)?;
                ensure!(output.stdout.len() + data.len() <= MAX_FILE, "输出超过上限");
                output.stdout.extend_from_slice(&data);
            }
            return Ok(output);
        }
        "head" | "tail" => {
            let (n, args) = if args.first().is_some_and(|s| s == "-n") {
                (
                    args.get(1).context("请指定行数")?.parse::<usize>()?,
                    &args[2..],
                )
            } else {
                (10, args)
            };
            let data = single(args)?;
            let lines = || data.split_inclusive(|b| *b == b'\n');
            let skip = if cmd == "tail" {
                lines().count().saturating_sub(n)
            } else {
                0
            };
            let mut output = Output::default();
            for line in lines().skip(skip).take(n) {
                output.stdout.extend_from_slice(line);
            }
            return Ok(output);
        }
        "grep" if !args.is_empty() => {
            let data = single(&args[1..])?;
            for line in std::str::from_utf8(&data)?
                .lines()
                .filter(|s| s.contains(&args[0]))
            {
                text.push_str(line);
                text.push('\n');
            }
        }
        "wc" => {
            let data = single(args)?;
            let lines = data.iter().filter(|b| **b == b'\n').count();
            let words = data
                .split(|b| b.is_ascii_whitespace())
                .filter(|v| !v.is_empty())
                .count();
            text = format!("{lines} {words} {}\n", data.len());
        }
        "xxd" => {
            let data = single(args)?;
            for (index, chunk) in data.chunks(16).enumerate() {
                ensure!(text.len() < MAX_FILE, "十六进制输出过大");
                text.push_str(&format!("{:08x}  ", index * 16));
                for b in chunk {
                    text.push_str(&format!("{b:02x} "));
                }
                text.push_str(&"   ".repeat(16 - chunk.len()));
                text.push(' ');
                for b in chunk {
                    text.push(if b.is_ascii_graphic() {
                        *b as char
                    } else {
                        '.'
                    });
                }
                text.push('\n');
            }
        }
        "age-keygen" => return keytree::age_public(db, cwd, args),
        "age" | "altasci" | "cd" | "template" | "exit" | "lock" | "clear" => {
            bail!("{cmd} 只能单独执行")
        }
        _ => bail!("未知命令或参数有误 {cmd}，输入 help 查看用法"),
    }
    Ok(Output::text(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_aligns_descriptions_by_display_width() {
        let text = help();
        let mut column = None;
        for (line, &(command, description)) in text.lines().zip(COMMANDS) {
            let prefix = line.strip_suffix(description).unwrap();
            assert_eq!(prefix.trim_end(), command);
            assert!(prefix.ends_with("  "));
            assert_eq!(prefix.width(), *column.get_or_insert(prefix.width()));
        }
    }
}
