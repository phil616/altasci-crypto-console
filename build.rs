use std::{env, path::PathBuf, process::Command};

fn main() {
    let target = env::var("TARGET").unwrap();
    assert!(
        (target == "x86_64-unknown-linux-gnu" || target == "aarch64-unknown-linux-gnu")
            && env::var("HOST").unwrap() == target,
        "The native OpenSSL sandbox requires a native x86_64 or aarch64 Linux/glibc build"
    );
    for path in ["native/build.sh", "native/worker.c", "native/redirect.txt"] {
        println!("cargo:rerun-if-changed={path}");
    }
    println!("cargo:rerun-if-env-changed=ALTASCI_OPENSSL_TARBALL");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    // The release packager also collects notices from the locked Cargo graph.
    println!("cargo:rerun-if-env-changed=ALTASCI_NOTICES");
    let notices = out.join("THIRD-PARTY.txt");
    if let Some(file) = env::var_os("ALTASCI_NOTICES") {
        let file = PathBuf::from(file);
        println!("cargo:rerun-if-changed={}", file.display());
        std::fs::copy(file, notices).expect("copy release notices");
    } else {
        std::fs::write(
            notices,
            concat!(
                "OpenSSL\n",
                include_str!("docs/OpenSSL-LICENSE.txt"),
                "\nLucide\n",
                include_str!("docs/Lucide-LICENSE.txt"),
                "\nSarasa Gothic\n",
                include_str!("docs/Sarasa-LICENSE.txt"),
            ),
        )
        .expect("write bundled notices");
    }
    // Share the verified OpenSSL build between Cargo profiles and feature sets.
    let cache = out
        .ancestors()
        .find(|p| p.ends_with("build"))
        .and_then(|p| p.ancestors().nth(2))
        .expect("Cargo build directory")
        .join("native");
    let status = Command::new("bash")
        .arg("native/build.sh")
        .arg(&cache)
        .arg(&out)
        .status()
        .expect("could not start native/build.sh");
    assert!(status.success(), "building the embedded OpenSSL CLI failed");
    // GPUI requests -lxkbcommon-x11. Runtime-only distributions ship the
    // versioned ABI without the development symlink. Keep this hint local.
    if env::var_os("CARGO_FEATURE_DESKTOP").is_some() {
        std::fs::write(
            out.join("libxkbcommon-x11.so"),
            "INPUT ( libxkbcommon-x11.so.0 )\n",
        )
        .expect("write linker script");
    }
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=altasci_ssl");
}
