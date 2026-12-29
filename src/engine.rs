//! IPC broker for one isolated invocation of the statically linked openssl app.
//! A worker can request virtual names and receive anonymous file descriptors.
//! Neither its environment, argv nor its current directory carries vault data.
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, IoSlice, Read, Seek, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{fs::FileExt, net::UnixStream, process::ExitStatusExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use nix::sys::{
    memfd::{MFdFlags, memfd_create},
    socket::{ControlMessage, MsgFlags, sendmsg},
};
use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::vfs::{self, MAX_FILE};

unsafe extern "C" {
    fn ac_worker() -> libc::c_int;
}

/// Only called in a fresh instance entered through the private worker switch.
pub fn worker() -> ! {
    // SAFETY: the process is single-threaded and has not initialized the GUI.
    // ac_worker sets up its own sandbox and validates the wire protocol.
    let code = unsafe { ac_worker() };
    std::process::exit(code)
}

type Approval<'a> = dyn FnMut(&str) -> Result<()> + 'a;
type Review<'a> = dyn FnMut(&[String]) -> Result<()> + 'a;
type Reader<'a> = dyn FnMut(&str, bool) -> Result<Zeroizing<String>> + 'a;
pub struct Control<'a> {
    pub cancel: Arc<AtomicBool>,
    /// None disables both hostname resolution and network sockets.
    pub network: Option<&'a mut Approval<'a>>,
    /// Interactive sessions can veto destructive changes to existing files.
    pub review: Option<&'a mut Review<'a>>,
    pub prompt: &'a mut Reader<'a>,
}

impl Control<'_> {
    pub(crate) fn check(&self) -> Result<()> {
        ensure!(!self.cancel.load(Ordering::Relaxed), "已取消命令");
        Ok(())
    }
}

#[derive(Default)]
pub struct Output {
    pub stdout: Zeroizing<Vec<u8>>,
    pub stderr: String,
}

impl Output {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            stdout: Zeroizing::new(text.into().into_bytes()),
            ..Self::default()
        }
    }
}

fn anonymous(data: &[u8]) -> Result<File> {
    let mut file: File = memfd_create("altasci", MFdFlags::MFD_CLOEXEC)?.into();
    file.write_all(data)?;
    file.rewind()?;
    Ok(file)
}

fn contents(file: &File) -> Result<Zeroizing<Vec<u8>>> {
    let len = file.metadata()?.len();
    ensure!(len <= MAX_FILE as u64, "OpenSSL 输出超过 16 MiB");
    let mut bytes = Zeroizing::new(vec![0; len as usize]);
    file.read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}

fn reopen(file: &File, flags: i32) -> Result<File> {
    // This path is generated from a live, broker-owned memfd, never user input.
    // A new description is needed for independent file positions.
    let access = flags & libc::O_ACCMODE;
    Ok(OpenOptions::new()
        .read(access != libc::O_WRONLY)
        .write(access != libc::O_RDONLY)
        .append(flags & libc::O_APPEND != 0)
        .truncate(flags & libc::O_TRUNC != 0)
        .open(format!("/proc/self/fd/{}", file.as_raw_fd()))?)
}

fn pass_fd(socket: &UnixStream, file: &File) -> Result<()> {
    let fds = [file.as_raw_fd()];
    let n = sendmsg::<()>(
        socket.as_raw_fd(),
        &[IoSlice::new(&[1])],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )?;
    ensure!(n == 1, "文件通道已关闭");
    Ok(())
}

// Matches native/worker.c. Only the parent interprets virtual paths.
// Both sides are compiled into the same native executable.
const INPUT: i32 = 0;
const OPEN: i32 = 1;
const STAT: i32 = 2;
const RENAME: i32 = 3;
const UNLINK: i32 = 4;
const LIST: i32 = 5;
const PROMPT: i32 = 6;
const LINK: i32 = 7;
const RESOLVE: i32 = 8;
const TCP: i32 = 9;
const UDP: i32 = 10;
const READLINK: i32 = 11;

fn resolve_host(host: &str, family: i32) -> Result<String> {
    use std::net::ToSocketAddrs;
    if host.is_empty() {
        return Ok(String::new());
    }
    ensure!(
        host.len() <= 255 && !host.chars().any(char::is_control),
        "主机名无效"
    );
    let addresses: Vec<_> = (host, 0)
        .to_socket_addrs()
        .context("无法解析主机名")?
        .filter(|addr| match family {
            libc::AF_INET => addr.is_ipv4(),
            libc::AF_INET6 => addr.is_ipv6(),
            _ => true,
        })
        .take(32)
        .map(|addr| addr.ip().to_string())
        .collect();
    ensure!(!addresses.is_empty(), "未找到匹配的 IP 地址");
    Ok(addresses.join("\n"))
}

fn network_socket(family: i32, op: i32) -> Result<File> {
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};
    let family = match family {
        libc::AF_INET => AddressFamily::Inet,
        libc::AF_INET6 => AddressFamily::Inet6,
        _ => bail!("仅支持 IPv4 或 IPv6"),
    };
    let protocol = if op == TCP {
        SockType::Stream
    } else {
        SockType::Datagram
    };
    Ok(File::from(socket(
        family,
        protocol,
        SockFlag::SOCK_CLOEXEC,
        None,
    )?))
}

#[derive(Default)]
struct Reply {
    errno: i32,
    mode: i32,
    size: i64,
    modified: i64,
    inode: i64,
    fd: Option<File>,
}

impl Reply {
    fn descriptor(fd: File) -> Self {
        Self {
            fd: Some(fd),
            ..Self::default()
        }
    }

    fn send(&self, socket: &mut UnixStream) -> Result<()> {
        let mut header = [0; 32];
        header[..4].copy_from_slice(&self.errno.to_ne_bytes());
        header[4..8].copy_from_slice(&self.mode.to_ne_bytes());
        header[8..16].copy_from_slice(&self.size.to_ne_bytes());
        header[16..24].copy_from_slice(&self.modified.to_ne_bytes());
        header[24..].copy_from_slice(&self.inode.to_ne_bytes());
        socket.write_all(&header)?;
        if let Some(file) = &self.fd {
            pass_fd(socket, file)?;
        }
        Ok(())
    }
}

struct Broker<'a> {
    db: &'a Connection,
    cwd: &'a str,
    // Writable memfds live until all opens, renames and unlinks complete.
    writes: BTreeMap<String, File>,
}

impl Broker<'_> {
    fn check_output_budget(&self) -> Result<()> {
        let mut total = 0;
        for file in self.writes.values() {
            total += file.metadata()?.len();
            ensure!(
                total <= 64 * 1024 * 1024,
                "本次命令的虚拟文件输出超过 64 MiB"
            );
        }
        Ok(())
    }

    fn open(&mut self, mut path: String, flags: i32) -> Result<Reply> {
        if path == "/dev/null" {
            return Ok(Reply::descriptor(anonymous(&[])?));
        }
        let create = flags & libc::O_CREAT != 0;
        let write = flags & libc::O_ACCMODE != libc::O_RDONLY;
        if let Some(entry) = vfs::lookup(self.db, &path)? {
            if entry.directory {
                return Err(io::Error::from_raw_os_error(libc::EISDIR).into());
            }
            if create && flags & libc::O_EXCL != 0 {
                return Err(io::Error::from_raw_os_error(libc::EEXIST).into());
            }
            if entry.link.is_some() {
                if write || flags & libc::O_NOFOLLOW != 0 {
                    return Err(io::Error::from_raw_os_error(libc::ELOOP).into());
                }
                path = vfs::follow(self.db, entry)?.path;
            }
        } else if create && write {
            vfs::write(self.db, &path, &[], false)?;
        } else {
            return Err(io::Error::from_raw_os_error(libc::ENOENT).into());
        }
        if let Some(file) = self.writes.get(&path) {
            return Ok(Reply::descriptor(reopen(file, flags)?));
        }
        let file = if write && flags & libc::O_TRUNC != 0 {
            anonymous(&[])?
        } else {
            anonymous(&vfs::read(self.db, &path)?)?
        };
        let fd = reopen(&file, flags)?;
        if write {
            ensure!(self.writes.len() < 256, "单次命令输出文件过多");
            self.writes.insert(path, file);
        }
        Ok(Reply::descriptor(fd))
    }

    fn handle(&mut self, op: i32, flags: i32, a: &str, b: &str) -> Result<Reply> {
        let path = vfs::resolve(self.cwd, a)?;
        match op {
            OPEN => self.open(path, flags),
            STAT => {
                let mut entry = vfs::stat(self.db, &path)?;
                if flags & libc::AT_SYMLINK_NOFOLLOW == 0 {
                    entry = vfs::follow(self.db, entry)?;
                }
                let size = match self.writes.get(&entry.path) {
                    Some(file) => file.metadata()?.len() as i64,
                    None => entry.link.as_ref().map_or(entry.size, String::len) as i64,
                };
                Ok(Reply {
                    mode: if entry.directory {
                        0o40700
                    } else if entry.link.is_some() {
                        0o120400
                    } else {
                        0o100600
                    },
                    size,
                    modified: entry.modified,
                    inode: entry.inode,
                    ..Reply::default()
                })
            }
            RENAME => {
                let target = vfs::resolve(self.cwd, b)?;
                ensure!(
                    !vfs::stat(self.db, &path)?.directory,
                    "OpenSSL 只能重命名文件"
                );
                vfs::rename(self.db, &path, &target, true)?;
                if path != target {
                    self.writes.remove(&target);
                    if let Some(file) = self.writes.remove(&path) {
                        self.writes.insert(target, file);
                    }
                }
                Ok(Reply::default())
            }
            UNLINK => {
                vfs::remove(self.db, &path, false)?;
                self.writes.remove(&path);
                Ok(Reply::default())
            }
            LIST => {
                let mut list = String::new();
                for entry in vfs::children(self.db, &path)? {
                    list.push_str(entry.name());
                    list.push('\n');
                }
                Ok(Reply::descriptor(anonymous(list.as_bytes())?))
            }
            LINK => {
                let target = vfs::resolve(self.cwd, b)?;
                vfs::link(self.db, &target, a)?;
                Ok(Reply::default())
            }
            READLINK => {
                let target = vfs::stat(self.db, &path)?
                    .link
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
                Ok(Reply::descriptor(anonymous(target.as_bytes())?))
            }
            _ => bail!("未知文件操作"),
        }
    }

    fn finish(self) -> Result<()> {
        self.check_output_budget()?;
        for (path, file) in self.writes {
            vfs::write(self.db, &path, &contents(&file)?, true)?;
        }
        Ok(())
    }
}

struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        // Also runs on a cancelled prompt, timeout and protocol errors.
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

// The socket timeout is a cancellation polling interval. An interrupted or
// partially delivered request must be resumed, never parsed as a new frame.
struct RequestReader<'a> {
    socket: &'a UnixStream,
    start: Instant,
    cancel: Arc<AtomicBool>,
}

impl Read for RequestReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            self.check()?;
            match self.socket.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }
}

impl RequestReader<'_> {
    fn check(&self) -> io::Result<()> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other("已取消命令"));
        }
        if self.start.elapsed() >= Duration::from_secs(300) {
            return Err(io::Error::other("OpenSSL 运行超时"));
        }
        Ok(())
    }

    fn text(&mut self, len: i32) -> Result<String> {
        ensure!((0..=4096).contains(&len), "虚拟路径过长");
        let mut buf = vec![0; len as usize];
        self.read_exact(&mut buf)?;
        Ok(String::from_utf8(buf)?)
    }
}

pub(crate) fn run(
    binary: &Path,
    db: &Connection,
    cwd: &str,
    args: &[String],
    input: Option<&[u8]>,
    control: &mut Control<'_>,
) -> Result<Output> {
    let mut argv = Zeroizing::new(Vec::new());
    let help = ["help".to_owned()];
    let args = if args.is_empty() { &help[..] } else { args };
    ensure!(args.len() <= 1024, "OpenSSL 参数过多");
    for arg in args {
        ensure!(!arg.as_bytes().contains(&0), "参数不能包含 NUL");
        ensure!(
            !arg.starts_with("fd:")
                && !(arg.starts_with('-')
                    && arg
                        .split_once('=')
                        .is_some_and(|(_, value)| value.starts_with("fd:"))),
            "请用 file:虚拟路径 或 stdin 提供口令"
        );
        argv.extend_from_slice(arg.as_bytes());
        argv.push(0);
    }
    ensure!(argv.len() <= 65536, "OpenSSL 参数过长");
    let password_stdin = args.windows(2).any(|pair| {
        matches!(
            pair[0].as_str(),
            "-passin" | "-passout" | "-pass" | "-password"
        ) && pair[1] == "stdin"
    }) || args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "-passin=stdin" | "-passout=stdin" | "-pass=stdin" | "-password=stdin"
        )
    });
    let mut files = Broker {
        db,
        cwd,
        writes: BTreeMap::new(),
    };
    let stdout = anonymous(&[])?;
    let stderr = anonymous(&[])?;
    let (mut socket, client) = UnixStream::pair()?;
    socket.set_read_timeout(Some(Duration::from_millis(80)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    let child = Command::new(binary)
        .arg("--internal-openssl")
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::from(OwnedFd::from(client)))
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()
        .context("无法启动内置 OpenSSL")?;
    let mut child = Worker(child);
    let reader_socket = socket.try_clone()?;
    let mut requests = RequestReader {
        socket: &reader_socket,
        start: Instant::now(),
        cancel: control.cancel.clone(),
    };
    let mut ready = false;
    let mut authorized = false;
    let mut prompt_offset = 0;
    let mut fatal = None;
    loop {
        let mut buf = [0u8; 16];
        if requests.read(&mut buf[..1])? == 0 {
            break;
        }
        requests.read_exact(&mut buf[1..])?;
        let int = |i| i32::from_ne_bytes(buf[i..i + 4].try_into().unwrap());
        let (op, flags) = (int(0), int(4));
        let a = requests.text(int(8))?;
        let b = requests.text(int(12))?;
        match op {
            INPUT if !ready => {
                Reply {
                    mode: input.is_some() as i32,
                    size: argv.len() as i64,
                    ..Reply::descriptor(anonymous(input.unwrap_or_default())?)
                }
                .send(&mut socket)?;
                socket.write_all(&argv)?;
                ready = true;
            }
            PROMPT if ready => {
                let errors = contents(&stderr)?;
                // Successive req prompts do not necessarily end in newlines.
                let question = String::from_utf8_lossy(&errors[prompt_offset.min(errors.len())..]);
                prompt_offset = errors.len();
                let question = question.lines().last().unwrap_or("OpenSSL");
                let question = if question.is_empty() || question == "OpenSSL" {
                    if password_stdin {
                        "OpenSSL 操作口令  "
                    } else {
                        "OpenSSL 输入  "
                    }
                } else {
                    question
                };
                let answer = (control.prompt)(question, flags & 1 != 0 || password_stdin)?;
                let capacity = (flags >> 1).clamp(0, 8190) as usize;
                ensure!(answer.len() <= capacity, "本次输入最多可用 {capacity} 字节");
                ensure!(!answer.contains(['\0', '\r', '\n']), "输入无效");
                Reply {
                    size: answer.len() as i64,
                    ..Reply::default()
                }
                .send(&mut socket)?;
                socket.write_all(answer.as_bytes())?;
            }
            RESOLVE | TCP | UDP if ready => {
                if !authorized {
                    let approve = control
                        .network
                        .as_mut()
                        .context("当前为离线模式，未授权 OpenSSL 网络访问")?;
                    let host = if a.is_empty() {
                        "本机或未指定地址"
                    } else {
                        &a
                    };
                    approve(&format!("{host}  {b}"))?;
                    authorized = true;
                }
                control.check()?;
                if op == RESOLVE {
                    let addresses = resolve_host(&a, flags)?;
                    Reply {
                        size: addresses.len() as i64,
                        ..Reply::default()
                    }
                    .send(&mut socket)?;
                    socket.write_all(addresses.as_bytes())?;
                } else {
                    let reply = network_socket(flags, op)
                        .map(Reply::descriptor)
                        .unwrap_or_else(|_| Reply {
                            errno: libc::EAFNOSUPPORT,
                            ..Reply::default()
                        });
                    reply.send(&mut socket)?;
                }
            }
            OPEN | STAT | RENAME | UNLINK | LIST | LINK | READLINK if ready => {
                if op == OPEN && flags & libc::O_ACCMODE != libc::O_RDONLY {
                    files.check_output_budget()?;
                }
                let reply = files.handle(op, flags, &a, &b).unwrap_or_else(|err| {
                    let errno = err
                        .downcast_ref::<io::Error>()
                        .and_then(io::Error::raw_os_error);
                    if errno.is_none() {
                        fatal = Some(err);
                    }
                    Reply {
                        errno: errno.unwrap_or(libc::EIO),
                        ..Reply::default()
                    }
                });
                reply.send(&mut socket)?;
            }
            _ => bail!("OpenSSL 通道状态无效"),
        }
    }
    let status = loop {
        if let Some(status) = child.0.try_wait()? {
            break status;
        }
        requests.check()?;
        std::thread::sleep(Duration::from_millis(1));
    };
    control.check()?;
    if let Some(error) = fatal {
        return Err(error);
    }
    let stdout = contents(&stdout)?;
    let stderr = String::from_utf8_lossy(&contents(&stderr)?).into_owned();
    if !status.success() {
        if status.code() == Some(126) {
            bail!("无法初始化 Linux 沙箱，请检查 seccomp 及系统资源限制");
        }
        if status.signal() == Some(libc::SIGXFSZ) {
            bail!("单个输出超过 16 MiB，已撤销更改");
        }
        let detail = if stderr.is_empty() {
            String::from_utf8_lossy(&stdout)
        } else {
            stderr.into()
        };
        return Err(anyhow!("OpenSSL {status}\n{}", detail.trim_end()));
    }
    ensure!(ready, "OpenSSL 工作进程未就绪");
    files.finish()?;
    Ok(Output { stdout, stderr })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_survives_poll_intervals_and_stops_on_cancel() -> Result<()> {
        let (mut writer, reader) = UnixStream::pair()?;
        reader.set_read_timeout(Some(Duration::from_millis(10)))?;
        let mut requests = RequestReader {
            socket: &reader,
            start: Instant::now(),
            cancel: Arc::default(),
        };
        writer.write_all(b"/keys")?;
        let parts = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(70));
            writer.write_all(b"/one")?;
            Ok::<_, io::Error>(writer)
        });
        assert_eq!(requests.text(9)?, "/keys/one");
        let _open = parts.join().unwrap()?;
        requests.cancel.store(true, Ordering::Relaxed);
        assert!(requests.text(1).unwrap_err().to_string().contains("取消"));
        requests.cancel.store(false, Ordering::Relaxed);
        requests.start = Instant::now() - Duration::from_secs(301);
        assert!(requests.text(1).unwrap_err().to_string().contains("超时"));
        Ok(())
    }
}
