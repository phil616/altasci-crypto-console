# AltasCI 密钥树

一份 24 词备份可以恢复 AES-256 根密钥和 age 后量子根密钥。两把根密钥各有固定索引。用某个根密钥、完整派生域和盐，可以在不同设备上重建对应的子密钥。**任何获得 24 词的人都可以重建两条分支。**

保险库主密码只用于打开 `.ascvault`。修改主密码不影响两把根密钥，恢复助记词也无法找回保险库里的证书、文件或自定义模板。请分别备份助记词、派生参数和加密保险库。

## 桌面操作

1. **新建**。解锁保险库，点击顶栏「AltasCI 密钥树」和「生成双根」。选择空闲的目录名。点击「生成并备份」后，确认环境安全再显示单词，按 01 至 24 的顺序抄写并核对。确认「已备份，保存双根密钥」后才会写入。取消或在确认前锁定会放弃生成。默认不保存助记词，也不自动复制到剪贴板。
2. **恢复**。选「助记词恢复」和新的目标目录。选「隐藏输入 24 词」，在下一步的 AltasCI 保密输入窗口填入原始 24 词。已有 sseed `wallet.txt` 时，可以先将其导入虚拟文件系统，在文件树中选中它，再选择「从选中文件恢复」。该文件可以有空行和 `#` 注释。恢复完成后，和可信记录中的公钥文件 SHA-256 核对。
3. **派生 AES**。在文件树中选中所属密钥树内的任意文件，打开「AES 派生」。核对主密钥路径，填写派生域和可选的盐，选择密钥位数、格式及输出文件。使用已导入的主密钥时可直接填写其虚拟路径。
4. **派生 age**。选「age 后量子」，核对父私钥路径，填写派生域、盐和新的输出目录。结果为 `private.key` 和 `public.key`。按域派生采用下文的控制台 v1 扩展。
5. **使用和导出**。可用命令模板「age 后量子加密」和「age 后量子解密」验证文件。左侧点选文件并点击「导出」才会写入宿主路径。导出私钥、裸 AES 密钥或助记词会得到明文。将文件交给他人加密时，只需提供经过核对的 `public.key`。

## 命令速查

在桌面控制台或 `./altasci --repl` 中运行。所有路径都位于保险库内部，绝对路径从虚拟的 `/` 开始。新建目录或输出文件时会自动建立上级目录，已存在的目标不会被覆盖。一次命令的文件一起提交或一起撤销。

| 用途 | 命令 |
| --- | --- |
| 帮助 | `altasci help` |
| 生成并确认备份 | `altasci new [--root 目录]` |
| 生成并明确指定虚拟备份文件 | `altasci new [--root 目录] --mnemonic-out 文件` |
| 隐藏输入恢复 | `altasci recover [--root 目录]` |
| 从虚拟文件恢复 | `altasci recover --in 文件 [--root 目录]` |
| AES | `altasci aes --domain 域 [--salt 盐] [--length 字节数] [--format 格式] --out 文件` |
| age 子密钥 | `altasci age --domain 域 [--salt 盐] --out 目录` |
| 从 age 私钥计算公钥 | `age-keygen -y 私钥文件` |
| 用 age 公钥加密文件 | `age -R 公钥文件 -o 密文文件 明文文件` |
| 用 age 私钥解密文件 | `age -d -i 私钥文件 -o 明文文件 密文文件` |

`altasci aes` 和 `altasci age` 都可加 `--root 目录` 切换树，或用 `--key 文件` 指定已有主密钥。两项互斥。`--key -` 表示下一步隐藏输入一把主密钥，桌面也可在主密钥文件栏填入单个 `-`。请勿把密钥或助记词写进命令、模板、域、文件名或盐。域、盐和路径可能出现在当前会话记录中。

`altasci` 和 `age` 命令要求单独执行，输出位置由选项指定。`age-keygen -y` 输出的是公钥，可以配合重定向使用。内置 age 功能只支持表中的单个后量子收件人、单个后量子私钥和二进制 age 文件。它不会启动宿主 age 或加载插件。每个虚拟文件最多 16 MiB，密文还需要为 age 头部和认证标签留出空间。

### 目录与备份

默认目录是 `/altasci/main`。每个目录对应一组双根。以下三份文件由同一次操作生成。

```text
/altasci/main/
  app-key.hex
  age-keys/
    private.key
    public.key
```

- `app-key.hex` 存放小写的 64 位十六进制正文和一个 LF。解码后为 32 字节。导入 sseed 带注释的文件也可用于派生。
- `private.key` 存放单行大写 `AGE-SECRET-KEY-PQ-1…`。`public.key` 存放单行 `age1pq1…`。两者末尾都有一个 LF。控制台显示的公钥指纹为整个 `public.key` 文件的 SHA-256，**包含该 LF**。
- 交互终端将生成的助记词显示到终端，并要求输入 `yes` 确认。请防范终端回滚记录、录屏和旁观。非交互输入或重定向标准错误时，必须显式指定 `--mnemonic-out`。这会把助记词作为普通虚拟文本文件保存在同一加密保险库，仍须另行离线备份。
- 文件恢复允许多行分词。助记词与主密钥文本文件最大 16 KiB，助记词正文最大 4096 字节。密钥文件忽略空行和注释后必须只有一条密钥。输入窗口和终端提示只接受一行。

### 恢复演练

在临时测试保险库内执行以下命令。这里显式保存测试助记词以便自动化演练。生产时建议使用默认的离线备份流程。

```text
altasci new --root /lab/original --mnemonic-out /lab/wallet.txt
altasci recover --root /lab/recovered --in /lab/wallet.txt
cmp /lab/original/app-key.hex /lab/recovered/app-key.hex
cmp /lab/original/age-keys/private.key /lab/recovered/age-keys/private.key
cmp /lab/original/age-keys/public.key /lab/recovered/age-keys/public.key
altasci aes --root /lab/original --domain infra/altasci_db_core/admin --salt hex:00ff10 --length 24 --format base64 --out /lab/first.b64
altasci aes --root /lab/recovered --domain infra/altasci_db_core/admin --salt hex:00ff10 --length 24 --format base64 --out /lab/second.b64
cmp /lab/first.b64 /lab/second.b64
altasci age --root /lab/original --domain infra/altasci_backup/archives --salt text:2026 --out /lab/pair1
altasci age --root /lab/recovered --domain infra/altasci_backup/archives --salt text:2026 --out /lab/pair2
age-keygen -y /lab/pair2/private.key > /lab/proof.pub
cmp /lab/pair1/public.key /lab/proof.pub
openssl rand 4096 > /lab/input.bin
age -R /lab/pair1/public.key -o /lab/sealed.age /lab/input.bin
age -d -i /lab/pair2/private.key -o /lab/plain.bin /lab/sealed.age
cmp /lab/input.bin /lab/plain.bin
```

应有六次「文件内容相同」。密钥派生可复现，age 对同一明文的多次加密使用新的随机材料，核对应比较解密后的文件。

## 兼容性与派生参数

实现位于 `src/keytree/crypto.rs`，命令和虚拟文件适配位于 `src/keytree/mod.rs`。应用使用 Rust 的 `bip39`、`bip32`、`hmac`、`hkdf`、`sha2`、`bech32` 与 `age`，依赖版本固定在 `Cargo.lock`。运行时没有外部解释器、Go 子进程或 shell 脚本。

### 一份助记词与两把根密钥

对照 [sseed 1.12.1](https://github.com/phil616/sseed/tree/c755c8383a192ccc59d3223c3031070eeb46565e)、[AltasCI 根密钥手册](https://github.com/phil616/altasci-cryptography-toolkit/blob/33a945188ef1315134f9da5879b9dab3cb604b89/docs/AltasCI根密钥生成手册.md) 和 [altasci-age-keygen](https://github.com/phil616/altasci-cryptography-toolkit/blob/33a945188ef1315134f9da5879b9dab3cb604b89/toolkit/altasci-age-keygen/main.go)。

1. 新建时从系统安全随机源读取 32 字节熵，生成带校验和的 [BIP-39](https://bips.dev/39/) 英文 24 词。恢复时按空白分词，检查词数、英文小写词表和校验和。BIP-39 附加口令固定为空。
2. 按 [BIP-85 HEX](https://bips.dev/85/) 的 `bip85-standard-v1` 方案，使用 BIP-32 全硬化路径。取最终子私钥 32 字节大端编码，用 `bip-entropy-from-k` 作为 HMAC-SHA512 的键，以该私钥为消息，截取摘要前 32 字节。
3. 索引 100 的输出直接作为 AES-256 根密钥。索引 101 的输出用 Bech32 编码为 age 后量子私钥，再由 age 库计算混合公钥。中间扩展密钥不写入保险库。

| 分支 | 完整路径 | 用途 |
| --- | --- | --- |
| AES | `m/83696968'/128169'/32'/100'` | 等价于 `sseed bip85 hex -i wallet.txt -b 32 -n 100` 的密钥正文 |
| age | `m/83696968'/128169'/32'/101'` | `AltasCI/age-pqc/bip85-standard-v1/index-101`，ML-KEM-768 + X25519 |

只实现这两条标准路径。非空 BIP-39 附加口令、sseed 历史非标准路径、其他语言和 SLIP-39 份额不在此恢复入口的范围内。若原始生成参数不同，先查验原始记录，避免将另一把合法密钥误作原密钥。age 的后量子混合机制适用于文件加密，整条助记词派生链没有因此获得后量子安全认证。

### AES 子密钥

对照 [altasci-hkdf.sh](https://github.com/phil616/altasci-cryptography-toolkit/blob/33a945188ef1315134f9da5879b9dab3cb604b89/toolkit/altasci-hkdf.sh)，使用 [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) 的 HKDF-SHA256 Extract 和 Expand。

| 参数 | 按字节解释 |
| --- | --- |
| IKM | 解码后的 32 字节 AES 主密钥 |
| `info` | 字节串 `AltasCI/HKDF/v1/domain/` 后直接拼接派生域的 UTF-8 字节 |
| `--domain` | 1 至 128 字节，不允许 ASCII 控制字符。不折叠大小写、空格、斜杠，也不做 Unicode 规范化 |
| 不填 `--salt` 或传入空字符串 | 使用字面字节串 `AltasCI/HKDF-SHA256/default-salt/v1` |
| `--salt hex:00ff10` | 解码为 3 字节。必须为偶数位十六进制，解码后允许 1 至 256 字节 |
| `--salt text:测试` | 取后缀 UTF-8 原始字节，允许 1 至 256 字节，不含 NUL、CR、LF |
| `--length` | 16、24 或 32 字节，默认 32，对应 GUI 的 128、192、256 位 |
| `--format` | `hex` 默认小写十六进制和 LF。`colon` 每字节间加冒号并带 LF。`base64` 标准有填充 Base64，末尾无换行。`raw` 为控制台增加的原始字节输出 |

主密钥文本接受 64 位 hex、`0x` 或 `0X` 加 64 位 hex、冒号分隔的 32 个字节、规范标准 Base64、受限的 Python 字节字面量。字面量只解码 ASCII、`\xNN`、`\\`、`\'`、`\"`、`\r`、`\n` 和 `\t`，不会执行 Python 代码。解码结果必须恰好 32 字节。`raw` 输出用于二进制消费者，`--key` 的输入采用上述文本格式。

同一主密钥、域和盐下，较短结果是较长结果的前缀。改变输出格式仅改变编码。**不同用途要使用不同派生域**。轮换时保存完整的旧参数及密文所需的密钥版本，再为新版本设置不同的域或盐。

### age 子密钥的控制台扩展

上游手册和 [Go 实现](https://github.com/phil616/altasci-cryptography-toolkit/tree/33a945188ef1315134f9da5879b9dab3cb604b89/toolkit/altasci-age-keygen) 固定了 age 根密钥。控制台为按域和盐生成 age 子密钥定义了 **`AltasCI/console/age-pqc-hkdf/v1`**，作为独立的兼容性标识。此标识不额外拼入 `info`。

1. 读取 index 101 根身份或 `--key` 指定的 age 后量子身份，验证私钥类型、Bech32 校验及长度，将 32 字节种子作为 IKM。这里使用私钥的二进制种子，和 AES 分支使用不同的输入材料。
2. 用上表相同的 `info`、盐和 HKDF-SHA256 派生固定 32 字节的新种子。`altasci age` 不接受 `--length` 或 `--format`。
3. 对新种子使用相同的 age 身份编码，得到 `AGE-SECRET-KEY-PQ-1…` 及对应 `age1pq1…`，文件格式与 [age v1.4.0](https://pkg.go.dev/filippo.io/age@v1.4.0) 的混合身份兼容。密文收件人段类型为 `mlkem768x25519`。

### 派生台账

参照[子密钥台账手册](https://github.com/phil616/altasci-cryptography-toolkit/blob/33a945188ef1315134f9da5879b9dab3cb604b89/docs/AltasCI%20子密钥台账手册.md)，为每项派生记录 `name`、`app_id`、`domain`、`length`、`salt` 和 `format`。同时登记所属根、分支和协议版本。台账不保存密钥、助记词或保险库密码。域值中的空格也会影响恢复，需要保留原值。控制台不会自动向外部台账发送数据。

## 公开测试向量

测试只使用公开或临时生成的数据。内置已知答案来自 [Go 单元测试](https://github.com/phil616/altasci-cryptography-toolkit/blob/33a945188ef1315134f9da5879b9dab3cb604b89/toolkit/altasci-age-keygen/main_test.go) 中的公开测试向量和 [HKDF 测试](https://github.com/phil616/altasci-cryptography-toolkit/blob/33a945188ef1315134f9da5879b9dab3cb604b89/toolkit/src/crypto.rs)。不要把测试助记词或示例密钥用于真实数据。

运行 `cargo test --locked --test keytree` 可复核双根恢复、派生参数、age 文件往返及异常输入。
