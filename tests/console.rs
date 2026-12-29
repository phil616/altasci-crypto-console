use altasci::{
    console::Console,
    engine::{Control, Output},
    vault::Vault,
    vfs,
};
use anyhow::{Context, Result, bail};
use std::{
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tempfile::{TempDir, tempdir};
use zeroize::Zeroizing;

const PASS: &str = "correct horse battery 测试";
const BINARY: &str = env!("CARGO_BIN_EXE_altasci");

fn session(vault: Vault) -> Console {
    Console::new(vault).with_worker(Path::new(BINARY))
}

fn setup() -> Result<(TempDir, Console)> {
    let dir = tempdir()?;
    let vault = Vault::create(&dir.path().join("test.ascvault"), PASS)?;
    Ok((dir, session(vault)))
}

fn invoke(c: &mut Console, line: &str) -> Result<Output> {
    c.run(
        line,
        &mut Control {
            review: None,
            network: None,
            cancel: Arc::default(),
            prompt: &mut |s, _| bail!("unexpected prompt {s}"),
        },
    )
    .with_context(|| line.to_owned())
}

fn text(c: &mut Console, line: &str) -> Result<String> {
    let result = invoke(c, line)?;
    Ok(format!(
        "{}{}",
        std::str::from_utf8(&result.stdout)?,
        result.stderr
    ))
}

#[test]
fn desktop_and_command_line_share_the_product_name() -> Result<()> {
    let desktop = include_str!("../native/io.altasci.CryptoConsole.desktop");
    for key in ["Name", "Name[zh_CN]"] {
        let expected = format!("{key}={}", altasci::APP_NAME);
        assert!(desktop.lines().any(|line| line == expected));
    }
    for arg in ["--help", "--version"] {
        let output = Command::new(BINARY).arg(arg).output()?;
        assert!(output.status.success());
        assert!(std::str::from_utf8(&output.stdout)?.starts_with(altasci::APP_NAME));
    }
    let output = Command::new(BINARY).arg("--license").env_clear().output()?;
    assert!(output.status.success());
    let notices = std::str::from_utf8(&output.stdout)?;
    assert!(notices.contains(env!("CARGO_PKG_LICENSE")));
    assert!(notices.contains(include_str!("../LICENSE")));
    for license in [
        include_str!("../docs/OpenSSL-LICENSE.txt"),
        include_str!("../docs/Lucide-LICENSE.txt"),
        include_str!("../docs/Sarasa-LICENSE.txt"),
    ] {
        assert!(notices.contains(license));
    }
    Ok(())
}

#[test]
fn whole_database_authentication_locking_and_rotation() -> Result<()> {
    let (dir, mut c) = setup()?;
    let path = c.path().to_owned();
    assert!(Vault::unlock(&path, PASS).is_err());
    assert!(Vault::create(&path, PASS).is_err());
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    let original = fs::read(&path)?;
    invoke(
        &mut c,
        "echo 'DISTINCT-TEXT-MARKER' > /keys/VERY-PRIVATE-NAME",
    )?;
    c.save_template("personal-template-unique", "cat {{some_secret_variable}}")?;
    invoke(
        &mut c,
        "openssl genpkey -algorithm ML-DSA-65 -out /keys/unique-private.key",
    )?;
    let first = fs::read(&path)?;
    assert_ne!(&original[24..48], &first[24..48]);
    for needle in [
        "SQLite format 3",
        "DISTINCT-TEXT-MARKER",
        "VERY-PRIVATE-NAME",
        PASS,
        "BEGIN PRIVATE KEY",
        "unique-private.key",
        "personal-template-unique",
        "some_secret_variable",
    ] {
        assert!(!first.windows(needle.len()).any(|s| s == needle.as_bytes()));
    }
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    assert_eq!(
        fs::metadata(dir.path().join("test.ascvault.lock"))?.len(),
        0
    );
    assert!(c.change_password("no", "another-long-passphrase").is_err());
    assert!(c.change_password(PASS, "short").is_err());
    assert_eq!(fs::read(&path)?, first);
    let new = "the-new-master-password";
    c.change_password(PASS, new)?;
    let second = fs::read(&path)?;
    assert_ne!(&first[8..24], &second[8..24]);
    drop(c);
    assert!(Vault::unlock(&path, PASS).is_err());
    let mut c = session(Vault::unlock(&path, new)?);
    assert_eq!(
        text(
            &mut c,
            "template run personal-template-unique some_secret_variable=/keys/VERY-PRIVATE-NAME"
        )?,
        "DISTINCT-TEXT-MARKER\n"
    );
    assert!(
        text(
            &mut c,
            "openssl pkey -in /keys/unique-private.key -check -noout"
        )?
        .contains("valid")
    );
    drop(c);
    for offset in [0, 9, 28, 50, second.len() - 1] {
        let mut damaged = second.clone();
        damaged[offset] ^= 1;
        fs::write(&path, damaged)?;
        assert!(Vault::unlock(&path, new).is_err(), "tamper at {offset}");
    }
    fs::write(&path, &second[..45])?;
    assert!(Vault::unlock(&path, new).is_err());
    assert!(Vault::create(&dir.path().join("short"), "123").is_err());
    Ok(())
}

#[test]
fn transaction_failure_never_replaces_live_files() -> Result<()> {
    let (dir, mut c) = setup()?;
    let path = c.path().to_owned();
    invoke(&mut c, "echo keep > one")?;
    let before = fs::read(&path)?;
    for command in [
        "openssl rand -out one 128 | cat missing",
        "openssl req -new -key missing -out one -subj /CN=foo",
        "echo a > /unavailable/path",
        "rm one missing",
        "mkdir /tmp /tmp",
    ] {
        assert!(invoke(&mut c, command).is_err(), "{command}");
        assert_eq!(&*c.read_file("one")?, b"keep\n");
        assert_eq!(fs::read(&path)?, before);
    }
    assert!(c.entries()?.iter().all(|e| e.path != "/tmp"));
    let moved = dir.path().join("previous.ascvault");
    fs::rename(&path, &moved)?;
    fs::write(&path, b"someone else's file")?;
    assert!(invoke(&mut c, "echo destroy > one").is_err());
    assert_eq!(&*c.read_file("one")?, b"keep\n");
    assert_eq!(fs::read(&path)?, b"someone else's file");
    assert_eq!(fs::read(moved)?, before);
    Ok(())
}

#[test]
fn file_operations_binary_redirection_and_unicode() -> Result<()> {
    let (_dir, mut c) = setup()?;
    assert_eq!(vfs::resolve("/keys", "../../../certs/./a")?, "/certs/a");
    assert!(vfs::resolve("/", "a\nb").is_err());
    assert!(vfs::resolve("/", &"a".repeat(256)).is_err());
    for line in [
        "mkdir -p '子 目录/abc%_1' '子 目录/abcxx1'",
        "cd '子 目录/abc%_1'",
        "echo first > 'a b.txt'",
        "echo second >> 'a b.txt'",
        "cp 'a b.txt' ../abcxx1",
        "cd ..",
        "mv abc%_1 renamed",
    ] {
        invoke(&mut c, line)?;
    }
    assert_eq!(text(&mut c, "pwd")?, "/子 目录\n");
    assert_eq!(
        text(&mut c, "cat 'renamed/a b.txt' | tail -n 1")?,
        "second\n"
    );
    assert_eq!(text(&mut c, "head -n 1 < 'abcxx1/a b.txt'")?, "first\n");
    assert_eq!(text(&mut c, "grep first 'renamed/a b.txt'")?, "first\n");
    assert!(invoke(&mut c, "rm -r /").is_err());
    assert!(invoke(&mut c, "rm -r ..").is_err());
    assert!(invoke(&mut c, "rmdir abcxx1").is_err());
    assert!(invoke(&mut c, "mv renamed renamed/new").is_err());
    invoke(&mut c, "rm -r renamed")?;
    assert_eq!(text(&mut c, "wc 'abcxx1/a b.txt'")?, "2 2 13\n");
    invoke(&mut c, "openssl rand 8192 > data.bin")?;
    invoke(&mut c, "cat data.bin | base64 | base64 -d > recovered.bin")?;
    invoke(&mut c, "cmp data.bin recovered.bin")?;
    assert_eq!(c.read_file("data.bin")?.len(), 8192);
    assert_eq!(
        text(&mut c, "echo -n hello | openssl dgst -sha256")?.trim(),
        "SHA2-256(stdin)= 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    Ok(())
}

#[test]
fn no_host_file_or_shell_fallback_and_explicit_transfers() -> Result<()> {
    let (dir, mut c) = setup()?;
    let host = dir.path().join("host-only.bin");
    let bytes = [0xff, 0, 1, 2, 0x32, 0x0a];
    fs::write(&host, bytes)?;
    let name = host.display();
    for line in [
        format!("cat {name}"),
        format!("openssl dgst {name}"),
        format!("openssl rand -out {name} 128"),
        "openssl dgst /etc/passwd".into(),
        "openssl dgst /proc/self/environ".into(),
        "openssl dgst /proc/self/fd/3".into(),
        "openssl req -new -config /etc/passwd".into(),
        "openssl pkey -in file:///etc/passwd".into(),
        "openssl pkey -passin fd:3 -in missing".into(),
        "openssl pkey -passin=fd:3 -in missing".into(),
        "openssl list -providers -provider /tmp/invalid.so".into(),
        "sh -c 'pwd'".into(),
        "echo hi ; ls".into(),
        "export /keys/a /tmp/a".into(),
    ] {
        assert!(invoke(&mut c, &line).is_err(), "unexpected success: {line}");
    }
    assert_eq!(fs::read(&host)?, bytes);
    invoke(&mut c, &format!("mkdir -p {}", dir.path().display()))?;
    invoke(&mut c, &format!("openssl rand -out {name} 128"))?;
    assert_eq!(c.read_file(&name.to_string())?.len(), 128);
    assert_eq!(fs::read(&host)?, bytes);
    c.import_file(&host, "/certs/data.der")?;
    assert_eq!(&*c.read_file("/certs/data.der")?, &bytes);
    assert!(c.import_file(&host, "/certs/data.der").is_err());
    let dest = dir.path().join("export.der");
    c.export_file("/certs/data.der", &dest)?;
    assert_eq!(fs::read(&dest)?, bytes);
    assert_eq!(fs::metadata(&dest)?.permissions().mode() & 0o777, 0o600);
    assert!(c.export_file("/certs/data.der", &dest).is_err());
    let link = dir.path().join("redirect");
    symlink(&dest, &link)?;
    assert!(c.import_file(&link, "/should-fail").is_err());
    assert!(c.export_file("/certs/data.der", &link).is_err());
    assert_eq!(fs::read(&dest)?, bytes);
    Ok(())
}

#[test]
fn templates_csr_x509_pkcs12_and_provider_help() -> Result<()> {
    let (_dir, mut c) = setup()?;
    assert!(text(&mut c, "openssl version")?.starts_with(&format!("{} ", altasci::OPENSSL_LABEL)));
    assert!(text(&mut c, "openssl help")?.contains("s_client"));
    assert!(text(&mut c, "openssl list -providers -provider legacy")?.contains("legacy"));
    invoke(&mut c, "cd /certs")?;
    invoke(
        &mut c,
        "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out server.key",
    )?;
    invoke(
        &mut c,
        "template run csr key=server.key csr=server.csr country=CN state=Beijing locality=Beijing 'org=My Org' common_name=www.example.com",
    )?;
    let csr = text(&mut c, "openssl req -in server.csr -verify -noout -subject")?;
    assert!(
        csr.contains("verify OK") && csr.contains("O=My Org") && csr.contains("CN=www.example.com"),
        "{csr}"
    );
    invoke(
        &mut c,
        "template save mycsr 'openssl req -new -key server.key -out {{out}} -subj \"/C={{C}}/ST={{ST}}/L={{L}}/O={{O}}/CN={{CN}}\"'",
    )?;
    invoke(
        &mut c,
        "template run mycsr C=CN ST=Beijing L=Beijing 'O=My/Org + Friends' CN=www.example.com 'out=a > b.csr'",
    )?;
    let csr = text(
        &mut c,
        "openssl req -in 'a > b.csr' -noout -verify -subject",
    )?;
    assert!(csr.contains("My/Org") && csr.contains("verify OK"), "{csr}");
    assert!(invoke(&mut c, "template run mycsr C=US").is_err());
    assert!(invoke(&mut c, "template run mycsr C=US C=CN").is_err());
    assert!(c.save_template("csr", "cat x").is_err());
    c.remove_template("mycsr")?;
    invoke(
        &mut c,
        "template run self-signed key=server.key cert=server.pem days=10 country=CN org=Test common_name=www.example.com",
    )?;
    assert!(text(&mut c, "openssl verify -CAfile server.pem server.pem")?.contains("OK"));
    invoke(
        &mut c,
        "openssl x509 -in server.pem -outform DER -out server.der",
    )?;
    assert!(
        text(
            &mut c,
            "openssl x509 -inform DER -in server.der -noout -subject"
        )?
        .contains("CN=www.example.com")
    );
    let mut prompts = 0;
    for line in [
        "openssl pkcs12 -export -inkey server.key -in server.pem -out server.p12",
        "openssl pkcs12 -in server.p12 -info -noout",
    ] {
        let result = c.run(
            line,
            &mut Control {
                review: None,
                network: None,
                cancel: Arc::default(),
                prompt: &mut |_, masked| {
                    assert!(masked);
                    prompts += 1;
                    Ok(Zeroizing::new("interactive-test-pass".to_owned()))
                },
            },
        )?;
        assert!(!result.stderr.contains("interactive-test-pass"));
    }
    assert_eq!(prompts, 3);
    assert!(!c.read_file("server.p12")?.is_empty());
    Ok(())
}

#[test]
fn post_quantum_signature_and_encapsulation_round_trips() -> Result<()> {
    let (_dir, mut c) = setup()?;
    let algorithms = text(&mut c, "openssl list -signature-algorithms")?;
    let kems = text(&mut c, "openssl list -kem-algorithms")?;
    assert!(text(&mut c, "openssl list -tls-groups")?.contains("X25519MLKEM768"));
    invoke(&mut c, "echo -n 'signed data' > message")?;
    let mut variants = vec![
        "ML-DSA-44".to_owned(),
        "ML-DSA-65".to_owned(),
        "ML-DSA-87".to_owned(),
    ];
    for hash in ["SHA2", "SHAKE"] {
        for bits in [128, 192, 256] {
            for tuning in ["s", "f"] {
                variants.push(format!("SLH-DSA-{hash}-{bits}{tuning}"));
            }
        }
    }
    for alg in &variants {
        assert!(algorithms.contains(alg));
        invoke(
            &mut c,
            &format!("openssl genpkey -algorithm {alg} -out sign.key"),
        )?;
        invoke(&mut c, "openssl pkey -in sign.key -pubout -out public.pem")?;
        invoke(
            &mut c,
            "template run sign sign_key=sign.key message=message signature=sig",
        )?;
        assert!(
            text(
                &mut c,
                "template run verify public=public.pem message=message signature=sig"
            )?
            .contains("Successfully")
        );
    }
    for alg in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        assert!(kems.contains(alg));
        invoke(
            &mut c,
            &format!("openssl genpkey -algorithm {alg} -out kem.key"),
        )?;
        invoke(&mut c, "template run public-key key=kem.key public=pub.pem")?;
        invoke(
            &mut c,
            "template run encapsulate public=pub.pem ciphertext=ct secret=secret.a",
        )?;
        invoke(
            &mut c,
            "template run decapsulate kem_key=kem.key ciphertext=ct recovered=secret.b",
        )?;
        assert!(c.read_file("secret.a")?.len() >= 32);
        invoke(&mut c, "cmp secret.a secret.b")?;
    }
    Ok(())
}

#[test]
fn cancellation_restores_previous_data() -> Result<()> {
    let (_dir, mut c) = setup()?;
    invoke(&mut c, "echo original > existing")?;
    let cancel = Arc::new(AtomicBool::new(false));
    let interrupt = cancel.clone();
    let guard = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(220));
        interrupt.store(true, Ordering::Relaxed);
    });
    let result = c.run(
        "openssl speed -seconds 10 sha256 > existing",
        &mut Control {
            review: None,
            network: None,
            cancel,
            prompt: &mut |_, _| bail!("unexpected prompt"),
        },
    );
    guard.join().unwrap();
    assert!(result.is_err());
    assert_eq!(&*c.read_file("existing")?, b"original\n");
    invoke(&mut c, "openssl version")?;
    Ok(())
}

#[test]
fn command_line_binary_works_without_path_or_external_openssl() -> Result<()> {
    let dir = tempdir()?;
    let vault = dir.path().join("cli.ascvault");
    let mut child = Command::new(BINARY)
        .args(["--repl", "--create", "--vault"])
        .arg(&vault)
        .env_clear()
        .env("PATH", "/no-executables")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(format!("{PASS}\n{PASS}\nopenssl version\nopenssl genpkey -algorithm ML-DSA-65 -out server.key\nopenssl req -new -key server.key -out server.csr \\\n -subj \"/C=CN/ST=Beijing/L=Beijing/O=MyOrg/CN=www.example.com\"\nopenssl req -in server.csr -noout -subject -verify\nlock\n").as_bytes())?;
    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("CN=www.example.com"));
    assert!(stdout.contains("verify OK"));
    let c = session(Vault::unlock(&vault, PASS)?);
    assert!(
        c.read_file("/server.key")?
            .starts_with(b"-----BEGIN PRIVATE KEY")
    );
    Ok(())
}

// The servers in this test only listen on an ephemeral loopback TCP port.
#[test]
fn network_is_off_by_default_and_tls13_pqc_handshakes_work() -> Result<()> {
    for group in [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "curveSM2MLKEM768",
        "MLKEM512",
        "MLKEM768",
        "MLKEM1024",
    ] {
        tls_handshake(group).with_context(|| format!("TLS group {group}"))?;
    }
    Ok(())
}

fn tls_handshake(group: &'static str) -> Result<()> {
    use std::{net::TcpListener, sync::mpsc};
    let (_server_dir, mut server) = setup()?;
    let (_client_dir, mut client) = setup()?;
    let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
    let client_cmd = format!(
        "openssl s_client -4 -connect 127.0.0.1:{port} -servername localhost -CAfile server.pem -verify_return_error -verify_hostname localhost -groups {group} -tls1_3 -brief"
    );
    invoke(
        &mut server,
        "openssl req -x509 -newkey EC -pkeyopt ec_paramgen_curve:prime256v1 -noenc -keyout server.key -out server.pem -subj /CN=localhost -addext subjectAltName=DNS:localhost",
    )?;
    client.write_file("server.pem", &server.read_file("server.pem")?, false)?;
    let refused = invoke(&mut client, &client_cmd)
        .err()
        .context("network enabled by default")?;
    assert!(format!("{refused:#}").contains("离线模式"));
    let mut denials = 0;
    let blocked = client.run(
        "openssl s_client -connect host.invalid:443",
        &mut Control {
            review: None,
            cancel: Arc::default(),
            network: Some(&mut |host| {
                assert!(host.contains("host.invalid"));
                denials += 1;
                bail!("no approval")
            }),
            prompt: &mut |_, _| bail!("unexpected prompt"),
        },
    );
    assert!(blocked.is_err());
    assert_eq!(denials, 1);

    let cancel = Arc::new(AtomicBool::new(false));
    let (stop, deadline) = mpsc::channel();
    let guard = cancel.clone();
    let watchdog = std::thread::spawn(move || {
        if deadline.recv_timeout(Duration::from_secs(15)).is_err() {
            guard.store(true, Ordering::Relaxed);
        }
    });
    let server_cancel = cancel.clone();
    let (ready, start) = mpsc::channel();
    let listening = std::thread::spawn(move || -> Result<Output> {
        server.run(&format!("openssl s_server -cert server.pem -key server.key -accept 127.0.0.1:{port} -tls1_3 -groups {group} -www -naccept 1"), &mut Control { review: None,
            cancel: server_cancel,
            network: Some(&mut |host| { assert!(host.contains("127.0.0.1")); ready.send(())?; Ok(()) }),
            prompt: &mut |_,_| bail!("unexpected prompt"),
        })
    });
    start.recv_timeout(Duration::from_secs(5))?;
    let mut result = None;
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(50));
        let mut approvals = 0;
        let output = client.run(
            &client_cmd,
            &mut Control {
                review: None,
                cancel: cancel.clone(),
                network: Some(&mut |host| {
                    assert!(host.contains("127.0.0.1"));
                    approvals += 1;
                    Ok(())
                }),
                prompt: &mut |_, _| bail!("unexpected prompt"),
            },
        );
        assert_eq!(approvals, 1);
        if let Err(err) = &output
            && format!("{err:#}").to_lowercase().contains("refused")
        {
            continue;
        }
        result = Some(output);
        break;
    }
    let response = result.context("server not ready")??;
    let summary = format!(
        "{}{}",
        String::from_utf8_lossy(&response.stdout),
        response.stderr
    );
    assert!(
        summary.contains("TLSv1.3")
            && summary.contains(group)
            && summary.contains("Verification: OK"),
        "{summary}"
    );
    listening.join().unwrap()?;
    stop.send(())?;
    watchdog.join().unwrap();
    Ok(())
}

#[test]
fn staged_changes_are_reviewed_once_and_can_be_rejected() -> Result<()> {
    let (_dir, mut c) = setup()?;
    invoke(&mut c, "echo original > /keys/item")?;
    invoke(&mut c, "echo old > /keys/other")?;
    invoke(
        &mut c,
        "template save change 'openssl rand -out /keys/item 32 | echo new > /keys/other'",
    )?;
    let disk = fs::read(c.path())?;
    let mut reviews = Vec::new();
    for command in ["template run change", "rm -r /keys"] {
        let denied = c.run(
            command,
            &mut Control {
                network: None,
                cancel: Arc::default(),
                review: Some(&mut |files| {
                    reviews.push(files.to_owned());
                    bail!("declined")
                }),
                prompt: &mut |_, _| bail!("unexpected prompt"),
            },
        );
        assert!(denied.is_err());
        assert_eq!(c.read_file("/keys/item")?.as_slice(), b"original\n");
        assert_eq!(fs::read(c.path())?, disk);
    }
    assert_eq!(reviews.len(), 2);
    for files in reviews {
        assert_eq!(files, ["/keys/item", "/keys/other"]);
    }
    for command in [
        "mv /keys/item /keys/renamed",
        "echo original > /keys/renamed",
        "echo new > /keys/created",
    ] {
        c.run(
            command,
            &mut Control {
                network: None,
                cancel: Arc::default(),
                review: Some(&mut |_| bail!("unnecessary review")),
                prompt: &mut |_, _| bail!("unexpected prompt"),
            },
        )?;
    }
    let mut allowed = false;
    c.run(
        "echo new > /keys/renamed",
        &mut Control {
            network: None,
            cancel: Arc::default(),
            review: Some(&mut |paths| {
                assert_eq!(paths, ["/keys/renamed"]);
                allowed = true;
                Ok(())
            }),
            prompt: &mut |_, _| bail!("unexpected prompt"),
        },
    )?;
    assert!(allowed);
    assert_eq!(c.read_file("/keys/renamed")?.as_slice(), b"new\n");
    Ok(())
}

#[test]
fn local_ca_and_virtual_hash_links_survive_lock_and_track_changes() -> Result<()> {
    let (_dir, mut c) = setup()?;
    let mut prompts = 0;
    for cmd in [
        "template run ca-cert algorithm=ML-DSA-65 ca_key=/keys/ca.key ca_cert=/certs/ca.pem days=730 country=CN org=MyOrg 'ca_name=MyOrg Lab CA'",
        "template run keygen algorithm=ML-DSA-65 key=/keys/server.key",
        "template run csr key=/keys/server.key csr=/requests/server.csr country=CN state=Beijing locality=Beijing org=MyOrg common_name=www.example.com",
        "template run issue csr=/requests/server.csr ca_cert=/certs/ca.pem ca_key=/keys/ca.key cert=/certs/server.pem days=90",
    ] {
        c.run(
            cmd,
            &mut Control {
                network: None,
                review: None,
                cancel: Arc::default(),
                prompt: &mut |question, masked| {
                    assert!(
                        masked && question.to_lowercase().contains("pass phrase"),
                        "{question}"
                    );
                    prompts += 1;
                    Ok(Zeroizing::new("ca-test-passphrase".to_owned()))
                },
            },
        )?;
    }
    assert_eq!(prompts, 3);
    assert!(
        text(
            &mut c,
            "template run verify-cert ca_cert=/certs/ca.pem cert=/certs/server.pem"
        )?
        .contains("OK")
    );
    assert!(text(&mut c, "template run inspect cert=/certs/server.pem")?.contains("CA:FALSE"));
    assert!(text(&mut c, "openssl x509 -in /certs/ca.pem -noout -text")?.contains("CA:TRUE"));
    assert!(text(&mut c, "head -n 1 /keys/ca.key")?.contains("BEGIN ENCRYPTED PRIVATE KEY"));
    invoke(&mut c, "openssl rehash /certs")?;
    let vault = c.path().to_owned();
    drop(c);
    let mut c = session(Vault::unlock(&vault, PASS)?);
    invoke(&mut c, "openssl rehash /certs")?;
    let links: Vec<_> = c
        .entries()?
        .into_iter()
        .filter(|e| e.link.is_some())
        .collect();
    assert_eq!(links.len(), 2);
    let path = &links
        .iter()
        .find(|e| e.link.as_deref() == Some("ca.pem"))
        .context("missing link")?
        .path;
    assert_eq!(text(&mut c, &format!("readlink {path}"))?, "ca.pem\n");
    invoke(&mut c, &format!("cmp {path} /certs/ca.pem"))?;
    assert!(invoke(&mut c, &format!("echo not-allowed > {path}")).is_err());
    assert!(invoke(&mut c, &format!("openssl rand -out {path} 4")).is_err());
    assert!(text(&mut c, "openssl verify -CApath /certs /certs/server.pem")?.contains("OK"));
    assert!(c.read_file("/etc/ssl/ca/index.txt")?.starts_with(b"V\t"));
    for cmd in [
        "template run revoke cert=/certs/server.pem ca_cert=/certs/ca.pem ca_key=/keys/ca.key",
        "template run gen-crl crl=/certs/ca.crl ca_cert=/certs/ca.pem ca_key=/keys/ca.key",
    ] {
        c.run(
            cmd,
            &mut Control {
                network: None,
                review: None,
                cancel: Arc::default(),
                prompt: &mut |_, masked| {
                    assert!(masked);
                    Ok(Zeroizing::new("ca-test-passphrase".to_owned()))
                },
            },
        )?;
    }
    assert!(c.read_file("/etc/ssl/ca/index.txt")?.starts_with(b"R\t"));
    let revoked = invoke(
        &mut c,
        "template run verify-crl cert=/certs/server.pem ca_cert=/certs/ca.pem crl=/certs/ca.crl",
    )
    .err()
    .context("revocation was not detected")?;
    assert!(format!("{revoked:#}").contains("certificate revoked"));
    invoke(&mut c, "rm /certs/ca.pem")?;
    assert!(c.read_file(path).is_err());
    assert!(invoke(&mut c, "openssl verify -CApath /certs /certs/server.pem").is_err());
    invoke(&mut c, "openssl rehash /certs")?;
    assert!(!c.entries()?.iter().any(|e| &e.path == path));
    Ok(())
}

#[test]
fn interactive_dn_prompts_and_piped_binary_input() -> Result<()> {
    let (_dir, mut c) = setup()?;
    invoke(&mut c, "openssl genpkey -algorithm ED25519 -out /keys/k")?;
    let mut input = [
        ("Country code", "CN"),
        ("State or province", "Beijing"),
        ("Locality", "Beijing"),
        ("Organization", "Example Org"),
        ("Organizational unit", "Lab"),
        ("Common name", "www.example.com"),
        ("Email", ""),
    ]
    .into_iter();
    c.run(
        "openssl req -new -key /keys/k -out /requests/r",
        &mut Control {
            network: None,
            review: None,
            cancel: Arc::default(),
            prompt: &mut |question, masked| {
                let (label, answer) = input.next().context("too many DN prompts")?;
                assert!(!masked && question.starts_with(label), "{question:?}");
                Ok(Zeroizing::new(answer.to_owned()))
            },
        },
    )?;
    assert!(input.next().is_none());
    let csr = text(&mut c, "template run verify-csr csr=/requests/r")?;
    assert!(csr.contains("CN=www.example.com") && csr.contains("verify OK"));
    invoke(&mut c, "openssl rand 7777 > /random")?;
    invoke(
        &mut c,
        "openssl base64 < /random | openssl base64 -d > /copy",
    )?;
    invoke(&mut c, "cmp /random /copy")?;
    Ok(())
}

#[test]
fn encrypted_mldsa_key_stdin_and_cms_roundtrip() -> Result<()> {
    let (_dir, mut c) = setup()?;
    let secret = "sample-operation-pass";
    let mut count = 0;
    for command in [
        "openssl genpkey -algorithm ML-DSA-65 -out /keys/k.pem -aes-256-cbc -pass stdin",
        "openssl pkey -in /keys/k.pem -passin stdin -check -noout",
        "openssl rand -out message.bin 768",
        "openssl req -new -x509 -key /keys/k.pem -out /certs/x.pem -subj /CN=lab",
        "openssl cms -sign -binary -in message.bin -signer /certs/x.pem -inkey /keys/k.pem -nodetach -outform DER -out msg.der",
        "openssl cms -verify -inform DER -in msg.der -binary -CAfile /certs/x.pem -out message2.bin",
        "cmp message.bin message2.bin",
    ] {
        let result = c.run(
            command,
            &mut Control {
                network: None,
                review: None,
                cancel: Arc::default(),
                prompt: &mut |_, masked| {
                    assert!(masked, "{command}");
                    count += 1;
                    Ok(Zeroizing::new(secret.to_owned()))
                },
            },
        )?;
        assert!(!result.stderr.contains(secret));
        assert!(!String::from_utf8_lossy(&result.stdout).contains(secret));
    }
    assert_eq!(count, 4);
    let saved = fs::read(c.path())?;
    assert!(
        invoke(
            &mut c,
            "openssl pkey -in /keys/k.pem -passin pass:incorrect -out decrypted.pem"
        )
        .is_err()
    );
    assert!(c.read_file("decrypted.pem").is_err());
    assert_eq!(fs::read(c.path())?, saved);
    Ok(())
}

#[test]
fn oversized_outputs_and_import_cannot_replace_files() -> Result<()> {
    let (dir, mut c) = setup()?;
    let oversized = dir.path().join("large");
    fs::File::create(&oversized)?.set_len(vfs::MAX_FILE as u64 + 1)?;
    invoke(&mut c, "echo keep > /unchanged")?;
    let saved = fs::read(c.path())?;
    assert!(c.import_file(&oversized, "/large").is_err());
    for cmd in [
        "openssl rand -out /unchanged 16777217",
        "openssl rand 16777217 > /unchanged",
    ] {
        assert!(invoke(&mut c, cmd).is_err(), "{cmd}");
        assert_eq!(c.read_file("/unchanged")?.as_slice(), b"keep\n");
        assert_eq!(fs::read(c.path())?, saved);
    }
    Ok(())
}
