# AltasCI密码学操作台

`altasci-crypto-console` 是面向 Linux 的本地密码学工作台。图形界面与终端 REPL 共用同一个加密保险库，可以运行内置 OpenSSL、使用命令模板、管理证书和私钥，以及从 24 词助记词恢复 AltasCI 密钥树。

**这是软件模拟的 HSM 控制台。** 解锁后可以读取和导出私钥。请分别备份保险库、主密码和助记词，助记词不能解锁保险库。

## 安装

在本仓库的 **Releases** 页面下载 Linux x86-64 版本。桌面需要 X11 或 Wayland 和 Vulkan 驱动，预编译版本需要 glibc 2.39 或更高版本。

- **Debian / Ubuntu** 下载 `.deb`，用软件安装器打开，安装后从应用菜单启动或运行 `altasci`。
- **单文件版** 下载 `altasci`，运行 `chmod +x altasci` 和 `./altasci`。程序已内置 OpenSSL、SQLite 和中文字体。

下载后可用 `sha256sum 文件名` 对照发布说明中的校验值。

## 第一次使用

创建保险库后，在中间的控制台依次执行以下命令。文件保存在保险库的虚拟目录中。选中文件并点击「导出」才会写到宿主目录。

```text
openssl version
openssl genpkey -algorithm ML-DSA-65 -out /keys/server.key
openssl req -new -key /keys/server.key -out /requests/server.csr -subj "/C=CN/O=MyOrg/CN=www.example.com"
openssl req -in /requests/server.csr -noout -verify -subject
```

右侧的「创建 CSR」模板可生成同类命令。要在终端中使用已有保险库，请先锁定桌面会话，再运行 `altasci --repl --vault ./lab.ascvault`，将路径换成自己的保险库文件。

## 文档

[使用指南](docs/USAGE.md) · [AltasCI 密钥树](docs/ALTASCI.md) · [安全边界](docs/SECURITY.md) · [构建与发版](docs/BUILD.md) · [字体](docs/FONTS.md)

## 许可

项目采用 [GNU AGPL v3.0](LICENSE)（`AGPL-3.0-only`）。第三方组件和字体保留各自的许可。运行 `altasci --license` 可查看发行版附带的许可全文。
