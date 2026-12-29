use std::{
    env, fs,
    io::{self, IsTerminal, Write},
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

use altasci::{
    console::Console,
    engine::{self, Control},
    vault::Vault,
};
use anyhow::{Context, Result, bail, ensure};
use zeroize::Zeroizing;

#[cfg(feature = "desktop")]
mod desktop;

const USAGE: &str = concat!(env!("CARGO_PKG_DESCRIPTION"), "
  桌面应用    altasci [--vault PATH]
  终端 REPL   altasci --repl [--create] [--vault PATH] [--allow-network]
  导入文件    altasci --vault PATH --import 本机文件 虚拟路径
  导出文件    altasci --vault PATH --export 虚拟路径 本机文件
  许可说明    altasci --license

终端交互时隐藏密码。管道模式先读取一行主密码，新建时需重复一次。
网络默认关闭。交互模式按次询问，--allow-network 为本次终端会话授权。
输入 help 查看内置命令，输入 openssl help 查看全部 OpenSSL 子命令。\n输入 altasci help 查看双根密钥与按域派生用法。");

fn default_path() -> Result<PathBuf> {
    let data = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .context("未指定数据目录，请使用 --vault PATH")?;
    let folder = data.join("altasci");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&folder)?;
    Ok(folder.join("default.ascvault"))
}

fn answer(prompt: &str, mask: bool) -> Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        if mask {
            return Ok(Zeroizing::new(rpassword::prompt_password(prompt)?));
        }
        eprint!("{prompt}");
        io::stderr().flush()?;
    }
    let mut s = Zeroizing::new(String::new());
    ensure!(io::stdin().read_line(&mut s)? > 0, "输入已结束");
    while s.ends_with(['\n', '\r']) {
        s.pop();
    }
    Ok(s)
}

fn backup_words(words: &str) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "非交互模式请使用 altasci new --mnemonic-out 虚拟文件，助记词不会写入标准输出"
    );
    let mut tty = io::stderr().lock();
    writeln!(
        tty,
        "\n请按序离线备份以下 24 词。掌握助记词即可恢复两把根密钥。请留意终端回滚记录。"
    )?;
    for (i, word) in words.split_ascii_whitespace().enumerate() {
        write!(tty, "{:2}  {word:<10}", i + 1)?;
        if i % 4 == 3 {
            writeln!(tty)?;
        }
    }
    tty.flush()?;
    drop(tty);
    ensure!(
        answer("备份完成后输入 yes 保存双根，其他输入取消  ", false)?.as_str() == "yes",
        "已取消生成，未写入密钥"
    );
    Ok(())
}

fn repl(mut console: Console, network: bool) -> Result<()> {
    let tty = io::stdin().is_terminal();
    if tty {
        eprintln!(
            "{}  ·  输入 help 查看命令，lock 锁定并退出",
            altasci::APP_NAME
        );
    }
    loop {
        if tty {
            eprint!("{} ❯ ", console.cwd());
            io::stderr().flush()?;
        }
        let mut line = Zeroizing::new(String::new());
        if io::stdin().read_line(&mut line)? == 0 {
            break;
        }
        while line.ends_with("\\\n") || line.ends_with("\\\r\n") {
            if tty {
                eprint!("... ");
            }
            ensure!(io::stdin().read_line(&mut line)? > 0, "续行未完成");
        }
        match line.trim() {
            "" => continue,
            "exit" | "lock" | "quit" => break,
            "clear" => {
                if tty {
                    eprint!("\x1b[2J\x1b[H");
                }
                continue;
            }
            _ => (),
        }
        let mut approve = |endpoint: &str| {
            if network {
                return Ok(());
            }
            ensure!(
                tty,
                "管道模式未授权网络访问。需要时可显式指定 --allow-network"
            );
            let confirm = answer(
                &format!("允许本次 OpenSSL 命令访问网络（首次请求 {endpoint}）？输入 allow 继续  "),
                false,
            )?;
            ensure!(confirm.as_str() == "allow", "未授权联网");
            Ok(())
        };
        let mut review = |files: &[String]| {
            eprintln!("将覆盖或删除以下 {} 个虚拟文件", files.len());
            for path in files {
                eprintln!("  {path}");
            }
            ensure!(
                answer("输入 yes 确认，其他输入撤销  ", false)?.as_str() == "yes",
                "已撤销更改"
            );
            Ok(())
        };
        let mut control = Control {
            network: Some(&mut approve),
            review: if tty { Some(&mut review) } else { None },
            cancel: Arc::new(AtomicBool::new(false)),
            prompt: &mut |q, masked| answer(&format!("OpenSSL · {q}"), masked),
        };
        let dialogs = altasci::keytree::Dialogs {
            backup: &mut backup_words,
            read_secret: &mut |q| answer(&format!("AltasCI · {q}"), true),
        };
        match console.run_with_keys(line.trim(), &mut control, Some(dialogs)) {
            Ok(output) => {
                io::stdout().write_all(&output.stdout)?;
                io::stdout().flush()?;
                eprint!("{}", output.stderr);
                if console.sync_warning() {
                    eprintln!("目录同步失败，请检查磁盘状态");
                }
            }
            Err(err) if tty => eprintln!("{err:#}"),
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|s| s == "--internal-openssl") {
        engine::worker();
    }
    // SAFETY: no pointer arguments. Keep secrets out of ordinary core dumps.
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } == 0,
        "无法关闭进程转储"
    );
    let (mut cli, mut create, mut path, mut transfer) = (false, false, None, None);
    let mut network = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                println!("{USAGE}");
                return Ok(());
            }
            Some("--license") => {
                io::stdout().lock().write_all(
                    concat!(
                        env!("CARGO_PKG_NAME"),
                        " ",
                        env!("CARGO_PKG_VERSION"),
                        "  ",
                        env!("CARGO_PKG_LICENSE"),
                        "\n\n",
                        include_str!("../LICENSE"),
                        "\n",
                        include_str!(concat!(env!("OUT_DIR"), "/THIRD-PARTY.txt")),
                    )
                    .as_bytes(),
                )?;
                return Ok(());
            }
            Some("--version" | "-V") => {
                println!(
                    "{} {}  ·  {}  ·  {}",
                    altasci::APP_NAME,
                    env!("CARGO_PKG_VERSION"),
                    altasci::OPENSSL_LABEL,
                    if cfg!(feature = "desktop") {
                        "GPUI + REPL"
                    } else {
                        "REPL"
                    }
                );
                return Ok(());
            }
            Some("--repl") => cli = true,
            Some("--allow-network") => network = true,
            Some("--create") => create = true,
            Some("--vault") => path = Some(PathBuf::from(args.next().context(USAGE)?)),
            Some("--import" | "--export") => {
                ensure!(transfer.is_none(), "{USAGE}");
                transfer = Some((
                    arg == "--import",
                    args.next().context(USAGE)?,
                    args.next().context(USAGE)?,
                ));
            }
            _ => bail!("{USAGE}"),
        }
    }
    ensure!((!network || cli) && (!cli || transfer.is_none()), "{USAGE}");
    let path = match path {
        Some(p) => p,
        None => default_path()?,
    };
    if !cli && transfer.is_none() {
        ensure!(!create, "{USAGE}");
        #[cfg(feature = "desktop")]
        {
            ensure!(
                ["DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"]
                    .iter()
                    .any(|name| env::var_os(name).is_some_and(|value| !value.is_empty())),
                "未检测到图形显示服务。请从桌面启动，或添加 --repl 进入终端模式"
            );
            return desktop::launch(path);
        }
        #[cfg(not(feature = "desktop"))]
        bail!("此构建仅支持终端，请添加 --repl 参数");
    }
    ensure!(!create || cli && transfer.is_none(), "{USAGE}");
    let password = answer("主密码  ", true)?;
    let vault = if create {
        ensure!(password == answer("确认主密码  ", true)?, "两次密码不一致");
        Vault::create(&path, &password)?
    } else {
        Vault::unlock(&path, &password)?
    };
    drop(password);
    if !vault.key_locked() {
        eprintln!("系统未允许锁定主密钥内存页，请使用加密交换区。");
    }
    let mut console = Console::new(vault);
    match transfer {
        Some((true, local, dest)) => console.import_file(
            &PathBuf::from(local),
            dest.to_str().context("虚拟路径需为 UTF-8")?,
        ),
        Some((false, src, local)) => console.export_file(
            src.to_str().context("虚拟路径需为 UTF-8")?,
            &PathBuf::from(local),
        ),
        None => repl(console, network),
    }
}
