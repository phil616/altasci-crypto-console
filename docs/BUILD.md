# 构建与发版

## 本地构建

使用原生 Linux 和 glibc。构建脚本支持 x86-64 和 AArch64，当前 GitHub Release 只提供 x86-64。项目依赖 Linux 的进程隔离机制，不能直接交叉编译为 Windows 程序。

安装 [rustup](https://rustup.rs/) 后，在仓库根目录执行下列命令。`rust-toolchain.toml` 固定 Rust 工具链版本，`Cargo.lock` 固定 Rust 依赖。以下包名适用于 Ubuntu 24.04。

```sh
sudo apt-get update
sudo apt-get install -y build-essential binutils pkg-config perl curl ca-certificates util-linux \
  libxcb1-dev libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev \
  libfontconfig-dev libfreetype-dev libvulkan1 mesa-vulkan-drivers
cargo build --release --locked
./target/release/altasci
```

首次构建会下载 Rust 依赖及 OpenSSL 4.1.1 源码。`native/build.sh` 在解压前核对 SHA-256，再静态链接 OpenSSL 命令行程序和加密库。桌面字体已包含在源码中，详见[字体说明](FONTS.md)。内存有限时可设置 `CARGO_BUILD_JOBS=2`。

- **离线构建** 已缓存 Rust 依赖时，使用 `ALTASCI_OPENSSL_TARBALL=/path/to/openssl-4.1.1.tar.gz cargo build --release --locked --offline`。
- **纯终端构建** 运行 `cargo build --release --locked --no-default-features --target-dir target/cli`，得到 `target/cli/release/altasci`。此版本不含 GPUI 和字体。

## 测试和打包

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --no-default-features
sudo apt-get install -y python3 dpkg desktop-file-utils
python3 scripts/package.py --test
```

打包需要 Python 3.11 及以上版本和 `dpkg-deb`。`--test` 会先运行桌面版的 Rust 测试，包括命令行、虚拟文件系统和密钥树集成测试。打包程序从锁定的依赖中收集许可声明，检查 OpenSSL 和 SQLite 的链接方式，最后输出两个文件并打印 SHA-256。

| 文件 | 用途 |
| --- | --- |
| `dist/altasci` | 单文件桌面程序，含 `--repl` 入口，下载后需赋予执行权限 |
| `dist/altasci-crypto-console_<版本>_<架构>.deb` | 同一程序、桌面入口、图标、文档和许可 |

`./dist/altasci --license` 可查看项目和第三方许可。Debian 包同时安装 `/usr/share/doc/altasci-crypto-console/copyright`。发布前请勿提交 `dist/`、`target/`、本机保险库或导出的密钥。

## GitHub Release

推送 `v主版本.次版本.修订号` 标签会触发 `.github/workflows/release.yml`。先更新 `Cargo.toml` 的 `package.version`，运行 `cargo check` 更新 `Cargo.lock`，将二者和准备发布的代码一起提交并推送。标签必须与该提交的版本一致，例如 `0.2.3` 对应 `v0.2.3`。

在要发布的提交上运行以下命令。首次发布前请确认 GitHub Actions 已启用，`origin` 指向目标仓库，并限制发布标签的创建和修改权限。

```sh
git status --short
git tag -a v0.2.3 -m "AltasCI密码学操作台 v0.2.3"
git push origin refs/tags/v0.2.3
```

构建任务只读仓库，在 Ubuntu 24.04 上完成格式检查、测试、打包并解开安装包比对程序。发布任务使用自动提供的 `GITHUB_TOKEN`，只申请 `contents: write`，无需配置个人令牌。它会检查远端标签和已有 Release，创建草稿，核对两个附件的名称、状态和 SHA-256，再公开发布。校验值列在发布说明中，GitHub 另外提供该标签的源码下载。

构建失败时先查看 Actions 日志。若尚未创建草稿且只是临时故障，可重新运行失败的任务。若已存在同名草稿，工作流会停止。先核对标签指向和附件，再决定补齐并发布草稿或清理草稿后重试。已经公开的版本有误时请修复代码并发布新版本，保留原标签和附件。
