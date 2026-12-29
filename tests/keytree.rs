//! Exercise commands through real encrypted vault transactions. All known
//! answers use the deliberately insecure public upstream test mnemonic.
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use altasci::{
    console::Console,
    engine::{Control, Output},
    vault::Vault,
};
use anyhow::{Result, bail, ensure};
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};
use zeroize::Zeroizing;

const BINARY: &str = env!("CARGO_BIN_EXE_altasci");
const PASSWORD: &str = "test-only vault password";
const AES_ROOT: &str = "209457ab973c56f3631158b3ab5e0382659ec87fef72357334d5cf1776db697f";
const FILES: [&str; 3] = ["app-key.hex", "age-keys/private.key", "age-keys/public.key"];

fn public_words() -> String {
    "abandon ".repeat(23) + "art"
}

fn setup() -> Result<(TempDir, Console)> {
    let dir = tempdir()?;
    let vault = Vault::create(&dir.path().join("test.ascvault"), PASSWORD)?;
    Ok((dir, Console::new(vault).with_worker(Path::new(BINARY))))
}

fn with_input(c: &mut Console, command: &str, secret: Option<&str>) -> Result<String> {
    let mut pending = secret;
    let Output { stdout, stderr } = c.run(
        command,
        &mut Control {
            review: None,
            network: None,
            cancel: Arc::default(),
            prompt: &mut |_, masked| {
                assert!(masked);
                Ok(Zeroizing::new(
                    pending.take().expect("unexpected input").to_owned(),
                ))
            },
        },
    )?;
    ensure!(pending.is_none(), "missing secret prompt");
    ensure!(stderr.is_empty());
    Ok(std::str::from_utf8(&stdout)?.into())
}

fn run(c: &mut Console, line: &str) -> Result<String> {
    with_input(c, line, None)
}

fn generate(
    c: &mut Console,
    cancel: Arc<AtomicBool>,
    mut backup: impl FnMut(&str) -> Result<()>,
) -> Result<Output> {
    c.run_with_keys(
        "altasci new",
        &mut Control {
            review: None,
            network: None,
            cancel,
            prompt: &mut |_, _| bail!("unexpected prompt"),
        },
        Some(altasci::keytree::Dialogs {
            backup: &mut backup,
            read_secret: &mut |_| bail!("unexpected secret prompt"),
        }),
    )
}

#[test]
fn confirmed_backup_recovers_both_roots_after_reopen_without_saving_words() -> Result<()> {
    let (dir, mut c) = setup()?;
    let path = c.path().to_owned();
    let initial = fs::read(&path)?;
    let mut words = Zeroizing::new(String::new());
    let result = generate(&mut c, Arc::default(), |phrase| {
        ensure!(phrase.split_ascii_whitespace().count() == 24);
        ensure!(
            fs::read(&path)? == initial,
            "committed before acknowledgement"
        );
        words.push_str(phrase);
        Ok(())
    })?;
    let status = std::str::from_utf8(&result.stdout)?;
    assert!(status.contains("SHA-256"));
    assert!(!status.contains(words.as_str()) && result.stderr.is_empty());
    let roots: Vec<_> = c
        .entries()?
        .into_iter()
        .filter(|e| e.path.starts_with("/altasci/") && !e.directory)
        .collect();
    assert_eq!(roots.len(), 3);
    let disk = fs::read(&path)?;
    assert_ne!(initial, disk);
    for entry in &roots {
        let data = c.read_file(&entry.path)?;
        for marker in [entry.path.as_bytes(), words.as_bytes(), data.as_slice()] {
            assert!(!disk.windows(marker.len()).any(|w| w == marker));
        }
        assert!(!data.windows(words.len()).any(|w| w == words.as_bytes()));
        assert!(
            !result
                .stdout
                .windows(data.len())
                .any(|w| w == data.as_slice())
        );
    }
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    drop(c);
    let mut c = Console::new(Vault::unlock(&path, PASSWORD)?);
    let recovery = with_input(&mut c, "altasci recover --root /recovered", Some(&words))?;
    assert!(!recovery.contains(words.as_str()));
    for file in FILES {
        assert!(
            c.read_file(&format!("/altasci/main/{file}"))?
                == c.read_file(&format!("/recovered/{file}"))?
        );
    }
    Ok(())
}

#[test]
fn interrupted_generation_and_collisions_are_atomic() -> Result<()> {
    let (_dir, mut c) = setup()?;
    let original = fs::read(c.path())?;
    assert!(generate(&mut c, Arc::default(), |_| bail!("dismissed")).is_err());
    let cancel = Arc::new(AtomicBool::new(false));
    assert!(
        generate(&mut c, cancel.clone(), |_| {
            cancel.store(true, Ordering::Relaxed);
            Ok(())
        })
        .is_err()
    );
    for line in [
        "altasci new", // Library has no confirmation handler.
        "altasci new --mnemonic-out /etc/ssl/openssl.cnf",
        "altasci new --mnemonic-out /altasci/main/age-keys/private.key",
        "altasci new --root /keys --mnemonic-out /backup",
        "altasci new --root /one --root /two",
        "altasci new --mnemonic-out /backup | cat",
        "altasci new > /backup",
        "echo no | altasci recover",
        "altasci recover < /etc/ssl/openssl.cnf",
        "altasci recover --in /missing",
        "altasci recover --mnemonic-out /bad",
    ] {
        assert!(run(&mut c, line).is_err(), "{line}");
        assert_eq!(fs::read(c.path())?, original);
    }
    for phrase in [
        "abandon ".repeat(24),
        public_words().to_uppercase(),
        "bad-sentinel ".repeat(24),
    ] {
        let error = with_input(&mut c, "altasci recover", Some(&phrase)).unwrap_err();
        assert!(!error.to_string().contains("bad-sentinel"));
        assert_eq!(fs::read(c.path())?, original);
    }
    assert!(!c.entries()?.iter().any(|e| e.path.starts_with("/altasci")));
    run(&mut c, "altasci new --mnemonic-out /backups/wallet.txt")?;
    let saved = fs::read(c.path())?;
    assert!(generate(&mut c, Arc::default(), |_| panic!("already exists")).is_err());
    assert_eq!(saved, fs::read(c.path())?);
    Ok(())
}

#[test]
fn sseed_comment_files_subtrees_and_hidden_master_input() -> Result<()> {
    let (_dir, mut c) = setup()?;
    c.write_file(
        "/wallet.txt",
        format!(
            "# BIP-39 Mnemonic File\r\n\r\n{}\r\n# end\r\n",
            public_words().replace(' ', "\r\n")
        )
        .as_bytes(),
        false,
    )?;
    c.write_file(
        "/app-key.hex",
        format!("# Index: 100\n# Scheme: bip85-standard-v1\n{AES_ROOT}\n").as_bytes(),
        false,
    )?;
    run(&mut c, "altasci recover --in wallet.txt")?;
    run(
        &mut c,
        "altasci recover --in wallet.txt --root /altasci/main-2",
    )?;
    assert_eq!(
        c.read_file("/altasci/main/app-key.hex")?.as_slice(),
        format!("{AES_ROOT}\n").as_bytes()
    );
    let tree = run(&mut c, "tree /altasci")?;
    assert_eq!(
        tree,
        "/altasci/\n  main/\n    age-keys/\n      private.key\n      public.key\n    app-key.hex\n  main-2/\n    age-keys/\n      private.key\n      public.key\n    app-key.hex\n"
    );
    run(&mut c, "cd /keys")?;
    for (name, source) in [
        ("default", ""),
        ("other", "--root /altasci/main-2"),
        ("sseed", "--key /app-key.hex"),
        ("prompt", "--key -"),
    ] {
        let command =
            format!("altasci aes {source} --domain backup/Q4 --salt text:测试 --out {name}.key");
        let log = with_input(&mut c, &command, (name == "prompt").then_some(AES_ROOT))?;
        assert!(!log.contains(AES_ROOT));
        assert_eq!(
            c.read_file(&format!("{name}.key"))?.as_slice(),
            b"2f6437a4463622dbc69d0cd167c7b3aa749f10ed2944db87ae8fbdcd7e91a8b5\n"
        );
    }
    let private = c.read_file("/altasci/main/age-keys/private.key")?;
    let log = with_input(
        &mut c,
        "altasci age --key - --domain backup/Q4 --salt text:测试 --out children/pq",
        Some(std::str::from_utf8(&private)?.trim_end()),
    )?;
    assert!(!log.contains("AGE-SECRET-KEY"));
    assert!(log.contains("4be1a48a89f6ac127bc1a6371c74b421a11ac1cbc25973a6e7e85348abff0b66"));
    let child = c.read_file("children/pq/private.key")?;
    assert_eq!(
        hex::encode(Sha256::digest(&*child)),
        "8837415cc3d37036e1d7c66282756c4ec92439dc905ae07115724ce17c1d6f43"
    );
    assert_ne!(&*private, &*child);
    Ok(())
}

#[test]
fn age_domain_separation_template_encryption_and_tamper_handling() -> Result<()> {
    let (_dir, mut c) = setup()?;
    run(&mut c, "altasci new --mnemonic-out /tmp/wallet")?;
    run(&mut c, "altasci recover --in /tmp/wallet --root /copy")?;
    c.save_template(
        "derive-age",
        "altasci age --root /copy --domain {{domain}} --salt {{salt}} --out {{out}}",
    )?;
    run(
        &mut c,
        "template run derive-age 'domain=a | cat' salt=text:测试 out=/second",
    )?;
    run(
        &mut c,
        "altasci age --domain 'a | cat' --salt hex:e6b58be8af95 --out /first",
    )?;
    run(
        &mut c,
        "altasci age --domain 'A | cat' --salt text:测试 --out /other",
    )?;
    run(
        &mut c,
        "altasci age --domain 'a | cat' --salt text:测试2 --out /rotated",
    )?;
    for name in ["private.key", "public.key"] {
        let data = c.read_file(&format!("/first/{name}"))?;
        assert!(data == c.read_file(&format!("/second/{name}"))?);
        for changed in ["/other", "/rotated", "/copy/age-keys"] {
            assert!(data != c.read_file(&format!("{changed}/{name}"))?);
        }
    }
    run(&mut c, "age-keygen -y /first/private.key > /expected.pub")?;
    run(&mut c, "cmp /expected.pub /second/public.key")?;
    c.write_file("/message", &vec![0xab; 131_073], false)?;
    run(
        &mut c,
        "template run age-pq-encrypt age_public=/first/public.key age_file=/ct message=/message",
    )?;
    let mut ciphertext = c.read_file("/ct")?;
    assert!(
        ciphertext
            .windows(b"-> mlkem768x25519 ".len())
            .any(|s| s == b"-> mlkem768x25519 ")
    );
    run(
        &mut c,
        "template run age-pq-decrypt age_private=/second/private.key plaintext=/out age_file=/ct",
    )?;
    run(&mut c, "cmp /message /out")?;
    *ciphertext.last_mut().unwrap() ^= 1;
    c.write_file("/bad", &ciphertext, false)?;
    let before = fs::read(c.path())?;
    for line in [
        "age -d -i /first/private.key -o /scratch/out /bad",
        "age -d -i /other/private.key -o /scratch/out /ct",
        "age -d -i /first/private.key -o /out /ct",
        "age -R /first/private.key -o /scratch/out /message",
        "age -R /first/public.key -o /ct /message",
        "age -R /first/public.key -o /scratch/out /message > /bad",
        "age-keygen -y /first/public.key",
        "altasci age --domain x --out /first",
    ] {
        assert!(run(&mut c, line).is_err(), "{line}");
        assert_eq!(fs::read(c.path())?, before);
    }
    assert!(!c.entries()?.iter().any(|e| e.path.starts_with("/scratch")));
    Ok(())
}

#[test]
fn rejects_ambiguous_keys_and_malformed_derivations_without_writes() -> Result<()> {
    let (_dir, mut c) = setup()?;
    run(&mut c, "altasci new --mnemonic-out /tmp/wallet")?;
    c.write_file(
        "/ambiguous",
        format!("{AES_ROOT}\n{AES_ROOT}\n").as_bytes(),
        false,
    )?;
    let before = fs::read(c.path())?;
    let message = run(
        &mut c,
        &format!("altasci aes --key {AES_ROOT} --domain x --out /out"),
    )
    .unwrap_err();
    assert!(!format!("{message:#}").contains(AES_ROOT));
    for line in [
        "altasci aes --domain x --key /ambiguous --out /out",
        "altasci aes --domain x --key /etc/passwd --out /out",
        "altasci aes --domain x --key /altasci/main/age-keys/private.key --out /out",
        "altasci age --domain x --key /altasci/main/app-key.hex --out /out",
        "altasci age --domain x --length 32 --out /out",
        "altasci age --domain x --format raw --out /out",
        "altasci aes --domain x --length 64 --out /out",
        "altasci aes --domain x --format bad --out /out",
        "altasci aes --domain x --salt hex:a --out /out",
        "altasci aes --domain x --key - --root /tmp --out /out",
        "altasci aes --domain x --domain y --out /out",
        "altasci aes --domain x --out /altasci/main/app-key.hex",
        "altasci aes --domain x",
        "altasci aes --out /out",
        "altasci aes --out /out --domain ''",
        "altasci age --domain x --out /out --extra y",
        "altasci aes --domain x --out /out | cat",
    ] {
        assert!(run(&mut c, line).is_err(), "{line}");
        assert_eq!(before, fs::read(c.path())?);
    }
    Ok(())
}

#[test]
fn redirected_terminal_never_prints_new_secrets_or_commits_without_backup() -> Result<()> {
    let (_dir, c) = setup()?;
    let path = c.path().to_owned();
    drop(c);
    let invoke = |input: &str| -> Result<std::process::Output> {
        let mut child = Command::new(BINARY)
            .arg("--repl")
            .arg("--vault")
            .arg(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        writeln!(child.stdin.take().unwrap(), "{PASSWORD}\n{input}")?;
        Ok(child.wait_with_output()?)
    };
    let before = fs::read(&path)?;
    let failed = invoke("altasci new")?;
    assert!(!failed.status.success());
    assert!(failed.stdout.is_empty());
    assert!(std::str::from_utf8(&failed.stderr)?.contains("--mnemonic-out"));
    assert_eq!(fs::read(&path)?, before);
    let ok = invoke(
        "altasci new --mnemonic-out /wallet.txt\naltasci recover --root /copy --in /wallet.txt\ncmp /copy/app-key.hex /altasci/main/app-key.hex\ncmp /copy/age-keys/private.key /altasci/main/age-keys/private.key",
    )?;
    assert!(ok.status.success());
    let console = Console::new(Vault::unlock(&path, PASSWORD)?);
    for file in [
        "/wallet.txt",
        "/copy/app-key.hex",
        "/copy/age-keys/private.key",
    ] {
        let bytes = console.read_file(file)?;
        let secret = std::str::from_utf8(&bytes)?.trim_end();
        assert!(!std::str::from_utf8(&ok.stdout)?.contains(secret));
        assert!(!std::str::from_utf8(&ok.stderr)?.contains(secret));
    }
    Ok(())
}
