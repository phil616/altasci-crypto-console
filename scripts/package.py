#!/usr/bin/env python3
"""Build the standalone Linux executable and its matching Debian package."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
APP_ID = "io.altasci.CryptoConsole"
DIST = ROOT / "dist"


def command(*args):
    return subprocess.check_output(args, text=True, cwd=ROOT).strip()


def copy(path, destination, mode=0o644):
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, destination)
    destination.chmod(mode)


def notice_files(package):
    root = Path(package["manifest_path"]).parent
    prefixes = ("license", "licence", "notice", "copyright", "copying", "unlicense")
    files = {
        f for f in root.iterdir() if f.name.lower().startswith(prefixes) and f.is_file()
    }
    if name := package["license_file"]:
        files.add(root / name)
    return sorted(files)


def notices(packages, dest, title):
    """Include the actual notice texts supplied by dependency packages."""
    license_texts = {}
    references = {}
    for package in packages:
        if not package["source"]:
            continue
        names = notice_files(package)
        if package["repository"] and names:
            references[package["repository"], package["license"]] = names
    with dest.open("w", encoding="utf-8") as out:
        out.write(f"{title} — third party notices\n\n")
        out.write("OpenSSL 4.1.1  https://openssl-library.org/  Apache-2.0\n")
        out.write("Copyright 1995-2026 The OpenSSL Project Authors.\n")
        out.write(
            "The CLI is linked statically. Its entry point and file/network calls are redirected by the AltasCI adapter.\n"
        )
        out.write("SQLite (bundled)  https://sqlite.org/  public domain\n")
        out.write("Lucide icons  https://lucide.dev/  see license below.\n")
        out.write(
            "Sarasa Gothic 1.0.44  https://github.com/be5invis/Sarasa-Gothic/releases/tag/v1.0.44\n"
            "Includes Sarasa Mono SC Regular and the AltasCI UI SC Regular and SemiBold "
            "subsets of Sarasa UI SC. All three fonts are distributed under SIL OFL 1.1.\n"
        )
        for file in ["OpenSSL-LICENSE.txt", "Lucide-LICENSE.txt", "Sarasa-LICENSE.txt"]:
            out.write((ROOT / "docs" / file).read_text(encoding="utf-8") + "\n")
        out.write("\nCargo packages for this platform, including build dependencies\n")
        out.write(
            "Source archives are available at https://crates.io/crates/NAME/VERSION/download\n"
        )
        for p in sorted(packages, key=lambda p: (p["name"], p["version"])):
            if not p["source"]:
                continue
            out.write(
                f"\n{p['name']} {p['version']}  {p['license'] or p['license_file']}\n"
            )
            if p["repository"]:
                out.write(p["repository"] + "\n")
            if p["authors"]:
                out.write(", ".join(p["authors"]) + "\n")
            files = notice_files(p) or references.get(
                (p["repository"], p["license"]), []
            )
            texts = [
                f.read_text(encoding="utf-8", errors="replace").strip() for f in files
            ]
            if not texts and p["license"] == "MIT":
                mit = next(
                    text
                    for text in license_texts
                    if "Permission is hereby granted, free of charge" in text
                    and "THE SOFTWARE IS PROVIDED" in text
                    and len(text) < 1500
                )
                texts = [
                    mit[mit.index("Permission is hereby granted, free of charge") :]
                ]
            for text in texts:
                id_ = license_texts.setdefault(text, len(license_texts) + 1)
                out.write(f"  Notice {id_}\n")
        for text, id_ in license_texts.items():
            out.write(f"\n--- Notice {id_} ---\n{text}\n")
    dest.chmod(0o644)


def debian(work, package, version, title, binary):
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    libc_symbols = re.findall(r"GLIBC_(\d+)\.(\d+)", command("objdump", "-T", binary))
    major, minor = max((int(a), int(b)) for a, b in libc_symbols)
    deb = work / "deb"
    dest = deb / "usr/share/doc" / package
    copy(binary, deb / "usr/bin/altasci", 0o755)
    copy(ROOT / "README.md", dest / "README.md")
    for doc in (ROOT / "docs").glob("*.md"):
        copy(doc, dest / "docs" / doc.name)
    for doc in (ROOT / "docs").glob("*-LICENSE.txt"):
        copy(doc, dest / "docs" / doc.name)
    copy(ROOT / "LICENSE", dest / "LICENSE")
    copyright_file = dest / "copyright"
    copyright_file.write_bytes(subprocess.check_output([binary, "--license"]))
    copyright_file.chmod(0o644)
    copy(
        ROOT / f"native/{APP_ID}.desktop",
        deb / "usr/share/applications" / f"{APP_ID}.desktop",
    )
    copy(
        ROOT / f"native/{APP_ID}.svg",
        deb / "usr/share/icons/hicolor/scalable/apps" / f"{APP_ID}.svg",
    )
    (deb / "DEBIAN").mkdir()
    installed = sum(
        (p.stat().st_size + 1023) // 1024 for p in deb.rglob("*") if p.is_file()
    )
    control = f"""Package: {package}
Version: {version}
Architecture: {arch}
Section: devel
Priority: optional
Maintainer: {title}
Installed-Size: {installed}
Depends: libc6 (>= {major}.{minor}), libgcc-s1, libxcb1, libxkbcommon0, libxkbcommon-x11-0, libvulkan1
Recommends: mesa-vulkan-drivers | vulkan-icd, xdg-desktop-portal
Description: {title}
 GPUI desktop and terminal REPL with a linked OpenSSL CLI, SQLite vault
 with certificate templates, AltasCI root recovery and deterministic
 AES and post-quantum age keys.
"""
    (deb / "DEBIAN/control").write_text(control, encoding="utf-8")
    for path in [deb, *deb.rglob("*")]:
        if path.is_dir():
            path.chmod(0o755)
    (deb / "DEBIAN/control").chmod(0o644)
    out = work / f"{package}_{version}_{arch}.deb"
    subprocess.run(
        ["dpkg-deb", "--build", "--root-owner-group", "-Zxz", "-z5", deb, out],
        check=True,
    )
    return out


def package_flags():
    # Keep compiler diagnostics and panic locations in distributable binaries
    # independent of the builder's home and Cargo cache paths.
    flags = os.environ.get("CARGO_ENCODED_RUSTFLAGS")
    if flags is None:
        flags = "\x1f".join(os.environ.get("RUSTFLAGS", "").split())
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    remap = [
        f"--remap-path-prefix={Path.home()}=/build",
        f"--remap-path-prefix={ROOT}=/src/altasci",
        f"--remap-path-prefix={cargo_home}=/cargo",
    ]
    os.environ["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(filter(None, [flags, *remap]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", help="require vMAJOR.MINOR.PATCH matching Cargo.toml")
    parser.add_argument("--test", action="store_true", help="run release tests first")
    args = parser.parse_args()
    os.chdir(ROOT)
    package = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))[
        "package"
    ]
    version = package["version"]
    if args.tag is not None and (
        not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.tag)
        or args.tag != f"v{version}"
    ):
        parser.error(f"Expected tag v{version}, received {args.tag!r}")
    if not shutil.which("dpkg-deb"):
        parser.error("dpkg-deb is required to create the Debian package")

    package_flags()
    target = command("rustc", "-vV").split("host: ")[1].splitlines()[0]
    meta = json.loads(
        command(
            "cargo",
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--filter-platform",
            target,
        )
    )
    build = Path(meta["target_directory"])
    build.mkdir(parents=True, exist_ok=True)
    manifest = build / "THIRD-PARTY.txt"
    notices(meta["packages"], manifest, package["description"])
    os.environ["ALTASCI_NOTICES"] = str(manifest)
    if args.test:
        subprocess.run(["cargo", "test", "--release", "--locked"], check=True)
    subprocess.run(
        ["cargo", "build", "--release", "--locked", "--bin", "altasci"], check=True
    )
    binary = build / "release/altasci"
    dynamic = command("readelf", "-d", binary)
    if any(name in dynamic for name in ("libssl.so", "libcrypto.so", "libsqlite3.so")):
        raise RuntimeError("The requested static libraries were not embedded")
    if not command(binary, "--version").startswith(
        f"{package['description']} {version} "
    ):
        raise RuntimeError("Binary and package versions do not match")
    if manifest.read_bytes() not in subprocess.check_output([binary, "--license"]):
        raise RuntimeError("Third-party notices are missing from the binary")

    # Stage both files on the destination filesystem. An existing desktop
    # session can continue using the old executable until it exits.
    DIST.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".altasci-build-", dir=DIST) as tmp:
        work = Path(tmp)
        exe = work / "altasci"
        copy(binary, exe, 0o755)
        deb = debian(work, package["name"], version, package["description"], exe)
        deb.chmod(0o644)
        for path in (exe, deb):
            with path.open("rb") as file:
                digest = hashlib.file_digest(file, "sha256").hexdigest()
            path.replace(DIST / path.name)
            print(f"{digest}  {path.name}")


if __name__ == "__main__":
    main()
