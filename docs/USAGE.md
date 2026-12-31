# 使用指南

## 创建或打开保险库

1. 首次启动时点击「浏览」，进入目标目录，输入新文件名（例如 `lab.ascvault`）并点击「选择位置」。也可以直接填写路径。如果当前显示的是解锁页，先点「创建新保险库」。输入两次主密码，点击「创建并打开保险库」。主密码至少 10 个字符，建议用密码管理器生成长且唯一的密码。丢失密码无法恢复。
2. 「工作区」左侧是虚拟文件树，中间是控制台，右侧是命令模板。点击「生成密钥」示例，查看命令后按 Enter。
3. 在「创建 CSR」中填写私钥路径、输出路径和 C、ST、L、O、CN。点击「填入控制台」，检查实际参数，再按 Enter。表单中的文件夹图标可填入文件树选中的路径。
4. 输入 `openssl req -in /requests/server.csr -verify -noout -subject`。出现 `verify OK` 表示证书请求的自签名验证通过。
5. 在左侧选择文件后点击「导出」。导出按原始字节写入本机，拒绝覆盖已有文件。未加独立口令的私钥导出后就是明文。需要外带密钥时，可先用 `openssl pkey -in /keys/server.key -aes-256-cbc -out /keys/protected.pem` 加密，再导出 `protected.pem`。

已有保险库可点「浏览」，双击 `.ascvault` 文件，输入主密码后解锁。从新建页选中已有文件也会切换到解锁。按 Esc 可取消选择并保留原路径。

默认保险库在 `$XDG_DATA_HOME/altasci/default.ascvault`，未设置时使用 `~/.local/share/altasci/default.ascvault`。主密码可通过顶栏钥匙图标修改。更换密码后，旧备份仍用原密码打开。备份前请锁定保险库，再复制 `.ascvault` 文件。

## 控制台

除「终端和导入导出」外，以下命令均在操作台中运行。示例使用虚拟路径，建议在临时保险库中操作。

窗口中每次执行一条命令。点击灯泡可以重新查看示例。控制台支持引号、反斜杠续行、管道 `|`、输入重定向 `<`、覆盖 `>` 和追加 `>>`。同一条管道内有任一阶段失败，整条管道的虚拟文件修改都会回滚。桌面和交互终端会在命令替换或删除已有文件前列出受影响的路径。

| 桌面按键或动作 | 功能 |
| --- | --- |
| Enter，Shift+Enter | 执行、换行 |
| Tab，Shift+Tab | 在输入末尾补全或轮换命令、常用算法、模板名称、虚拟路径 |
| ↑，↓ | 在单行命令中回看历史，敏感参数会尽量从历史中排除 |
| Ctrl+K，Ctrl+L | 聚焦输入框、清屏 |
| Esc | 取消输入、取消执行或退出候选轮换 |
| Ctrl+Shift+L | 立即锁定，桌面空闲 15 分钟也会自动锁定 |
| 双击目录、双击文件 | 切换当前目录、将路径插入命令框 |

```text
help
openssl help
openssl version -a
openssl list -providers
openssl list -signature-algorithms
openssl list -kem-algorithms
openssl list -tls-groups
mkdir -p /demo/messages
cd /demo
echo -n "hello" > messages/hello.txt
cat messages/hello.txt | openssl dgst -sha256
openssl rand 32 > random.bin
xxd random.bin
tree /
```

内置命令还包括 `pwd`、`ls -l`、`stat`、`readlink`、`touch`、`cp`、`mv`、`rm -r`、`rmdir`、`head -n`、`tail -n`、`grep`（字面量匹配）、`wc`、`cmp`、`base64 -d`、`sha256sum`、`clear`、`lock` 和 `exit`。这些命令在应用内执行。没有宿主 shell、命令替换、通配符、环境变量展开或任意外部程序执行。

## AltasCI 密钥树

点击顶栏的「AltasCI 密钥树」可以生成双根密钥、用 24 个英文助记词恢复，或按域派生 AES 和 age 后量子密钥。**保险库主密码与这 24 个词分别保管**。助记词可以恢复两个根密钥，无法解锁保险库。

在一个单独的新保险库中按顺序执行以下命令可以完成一次生成、派生和 age 文件加解密。第一条命令需要先离线备份助记词并确认。结果位于虚拟目录中。

```text
altasci new
altasci aes --domain infra/altasci_db_core/admin --out /altasci/main/children/aes.key
altasci age --domain infra/altasci_backup/archives --salt text:2026 --out /altasci/main/children/age
tree /altasci/main
echo -n 'round trip' > /message.txt
age -R /altasci/main/children/age/public.key -o /message.age /message.txt
age -d -i /altasci/main/children/age/private.key -o /decrypted.txt /message.age
cmp /message.txt /decrypted.txt
```

恢复时执行 `altasci recover --root /altasci/recovered`，等出现 AltasCI 保密输入提示再输入 24 词。也可以先导入 sseed 的 `wallet.txt`，再用 `altasci recover --root /altasci/recovered --in /wallet.txt`。目标目录须为新目录。

AES 根和 age 根使用上游规定的 BIP-85 索引 100 和 101。AES 子密钥兼容 `altasci-hkdf.sh`。**age 按域派生是控制台 v1 扩展**。请在登记参数时记录该版本。输入 `altasci help` 查看命令，完整的输入格式、兼容范围、恢复演练与测试向量见[密钥树手册](ALTASCI.md)。

## 创建 CSR 和复用模板

以下命令可直接在一个新保险库的 REPL 中执行。反斜杠表示续行。密钥算法也可以换成 RSA、EC 等内置 OpenSSL 支持的算法，并根据需要添加 `-pkeyopt`。

```text
openssl genpkey -algorithm ML-DSA-65 -out /keys/server.key
openssl req -new -key /keys/server.key -out /requests/server.csr \
  -subj "/C=CN/ST=Beijing/L=Beijing/O=MyOrg/CN=www.example.com"
openssl req -in /requests/server.csr -noout -verify -subject
```

右侧「+」创建模板，铅笔图标编辑自定义模板或复制内置模板。将下列内容粘贴到模板正文。国家代码和通用名使用不同变量，字段间保留 `/` 分隔符。

```text
openssl req -new -key {{key}} -out {{csr}} \
  -subj "/C={{country}}/ST={{state}}/L={{locality}}/O={{org}}/CN={{common_name}}"
```

同名变量只显示一次。变量可以使用字母、数字、短横线和下划线。程序先解析命令再填入参数，变量中的空格、引号、管道和重定向字符会保留为参数内容。对于 `-subj` 后以 `/` 开头的 DN，变量中的 `/`、`+`、`\` 会转义。不同 OpenSSL 选项还有各自的语义，请检查预览。不要把口令写入模板或命令行。

```text
template list
template show csr
template run csr key=/keys/server.key csr=/requests/second.csr country=CN state=Beijing locality=Beijing 'org=My Org' common_name=www.example.com
template save inspect-csr 'openssl req -in {{file}} -noout -verify -subject'
template run inspect-csr file=/requests/second.csr
template rm inspect-csr
```

内置 23 个模板，覆盖密钥生成、证书请求、CA、验签、密钥封装、PKCS#12、摘要和 age 后量子文件加解密。自定义模板与文件存储在同一个保险库中。命令历史只保留在当前桌面会话中。

## 本地 CA 和吊销检查

以下示例接着使用上面的 `server.key` 和 `server.csr`。新建 CA 时为 CA 私钥单独设置口令。提示输入 OpenSSL 口令时请使用这个口令。签发前应检查请求方身份、主题及用途。示例只做实验室签发，默认不复制请求中不受信任的扩展，也不自动添加域名 SAN。

```text
template run ca-cert algorithm=ML-DSA-65 ca_key=/keys/ca.key ca_cert=/certs/ca.pem days=730 country=CN org=MyOrg 'ca_name=MyOrg Lab CA'
template run issue csr=/requests/server.csr ca_cert=/certs/ca.pem ca_key=/keys/ca.key cert=/certs/server.pem days=90
template run verify-cert ca_cert=/certs/ca.pem cert=/certs/server.pem
openssl x509 -in /certs/server.pem -noout -subject -issuer -serial -dates
openssl rehash /certs
openssl verify -CApath /certs /certs/server.pem
template run pkcs12 key=/keys/server.key cert=/certs/server.pem bundle=/certs/server.p12
```

`openssl ca` 的配置在虚拟文件 `/etc/ssl/openssl.cnf` 中，索引和签发记录在 `/etc/ssl/ca` 中。每个签发机构应使用独立保险库或独立配置与索引。`openssl rehash` 在虚拟目录内生成指向同目录证书的只读链接。下面的命令会吊销刚签发的测试证书，最后一条预期返回 `certificate revoked`。

```text
template run revoke cert=/certs/server.pem ca_cert=/certs/ca.pem ca_key=/keys/ca.key
template run gen-crl crl=/certs/ca.crl ca_cert=/certs/ca.pem ca_key=/keys/ca.key
template run verify-crl cert=/certs/server.pem ca_cert=/certs/ca.pem crl=/certs/ca.crl
```

## 后量子签名与密钥封装

在单独的新保险库中生成签名和封装密钥。最后的 `cmp` 应返回「文件内容相同」。

```text
echo -n "a message to sign" > /message.txt
template run ml-dsa sign_key=/keys/sign.key
template run public-key key=/keys/sign.key public=/keys/sign.pub
template run sign sign_key=/keys/sign.key message=/message.txt signature=/signature.bin
template run verify public=/keys/sign.pub message=/message.txt signature=/signature.bin
template run ml-kem kem_key=/keys/kem.key
template run public-key key=/keys/kem.key public=/keys/kem.pub
template run encapsulate public=/keys/kem.pub ciphertext=/kem.ct secret=/keys/shared.bin
template run decapsulate kem_key=/keys/kem.key ciphertext=/kem.ct recovered=/keys/recovered.bin
cmp /keys/shared.bin /keys/recovered.bin
```

也可以用 `template run slh-dsa sign_key=/keys/slh.key` 生成 SLH-DSA 密钥，然后传给 `public-key`、`sign` 和 `verify`。独立密钥和 TLS 混合组的用途不同，混合组请在 `s_client`、`s_server` 等 TLS 命令中通过 `-groups` 指定。参阅 [OpenSSL 混合密钥封装说明](https://docs.openssl.org/4.1/man7/EVP_PKEY-MLX-KEM/)。

## 终端和导入导出

下列命令在系统终端中运行。使用单文件版时，把命令开头的 `altasci` 换成 `./altasci`。第一次使用 `--create` 创建文件，后续去掉该参数。切换到另一会话前锁定或退出当前会话。`--import` 和 `--export` 是独立启动参数，模板、OpenSSL 配置和重定向都无法直接访问宿主路径。

```sh
altasci --repl --create --vault ./lab.ascvault
altasci --repl --vault ./lab.ascvault
altasci --vault ./lab.ascvault --import ./input.pem /certs/input.pem
altasci --vault ./lab.ascvault --export /certs/input.pem ./output.pem
```

交互终端隐藏主密码、OpenSSL 口令及 AltasCI 的恢复输入。新建时显示的助记词可能留在终端滚动记录中。以管道或文件输入时，第一行是主密码，创建时再读一行确认，之后每行一条命令。OpenSSL 或 AltasCI 如果要求输入，会继续读取后续的行。批处理中的 `altasci new` 需要 `--mnemonic-out 虚拟文件`。遇到错误即以非零状态退出，已经成功提交的前序命令会保留。**批处理模式无需覆盖确认**，建议使用独立测试保险库，不要在磁盘脚本、进程参数或 shell 历史中记录密码。

桌面及交互终端默认在每次 OpenSSL 调用首次请求解析域名或打开 IP 套接字时询问。确认后授权这次调用整体联网，包括可能的其他目标和监听端口。批处理默认禁止联网。`--repl --allow-network` 为该次终端会话预先授权网络，仅应对可信命令使用。

## 支持范围

- 内置上游 OpenSSL CLI，直接输入 `openssl help` 或 `openssl <子命令> -help`。静态构建包含 default 和 legacy provider。路径指向虚拟根目录，默认配置和信任目录也在保险库内。需要外部根证书时先导入，再用 `-CAfile` 指定。
- 工作进程禁止加载外部共享模块、执行宿主程序、访问 Unix 域套接字和创建子进程。依赖动态 provider、外置硬件、真实 PTY、多进程测速或宿主操作系统集成的选项会受限。联网命令可通过管道或 `<` 供给数据，在命令结束时显示结果。它不提供交互式网络终端。
- 虚拟文件、导入文件和单个标准输出各限 16 MiB，完整 SQLite 镜像限 64 MiB，目录与文件合计 4096 项。单个 OpenSSL 调用超时 5 分钟。桌面文本编辑器接受至多 256 KiB 的 UTF-8 文本，长输出仅预览前 32 KiB，二进制输出可用 `>` 保存。
- 加密保护的是应用管理的保险库内容。显式导出、剪贴板、终端输出、系统交换与休眠以及用户主动授权的网络传输均需另行保护。详见[安全说明](SECURITY.md)。
