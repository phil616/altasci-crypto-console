//! Key operations use the same parser and transaction as the terminal.
//! Only paths and derivation parameters appear in the generated command.
use super::*;
use altasci::keytree::{AES_FILE, AGE_FILE, DEFAULT_ROOT, Derivation};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    New,
    Recover,
    Aes,
    Age,
}

impl Operation {
    fn deriving(self) -> bool {
        matches!(self, Self::Aes | Self::Age)
    }
}

pub(super) struct KeyForm {
    op: Operation,
    use_wallet: bool,
    length: &'static str,
    format: &'static str,
}

pub(super) struct Backup {
    words: Zeroizing<String>,
    revealed: bool,
    pub(super) viewed: bool,
    pub(super) reply: mpsc::Sender<()>,
}

// Prefer the tree containing the selected node. This keeps operations on a
// second identity local to that identity, even when the main tree exists.
fn root_for(ws: &Workspace) -> &str {
    let roots = || {
        ws.entries
            .iter()
            .filter(|entry| !entry.directory && entry.name() == AES_FILE)
            .map(|entry| vfs::parent(&entry.path))
            .filter(|dir| {
                ws.entries.iter().any(|entry| {
                    !entry.directory
                        && entry
                            .path
                            .strip_prefix(dir)
                            .is_some_and(|s| s.strip_prefix('/') == Some(AGE_FILE))
                })
            })
    };
    roots()
        .filter(|dir| vfs::within(&ws.selected, dir))
        .max_by_key(|dir| dir.len())
        .or_else(|| roots().find(|dir| *dir == DEFAULT_ROOT))
        .or_else(|| roots().next())
        .unwrap_or(DEFAULT_ROOT)
}

fn available(ws: &Workspace, base: &str, suffix: &str) -> String {
    let mut path = format!("{base}{suffix}");
    let mut i = 2;
    while ws.entries.iter().any(|e| e.path == path) {
        path = format!("{base}-{i}{suffix}");
        i += 1;
    }
    path
}

impl Dialog {
    pub(super) fn key_job(&self, options: &KeyForm, ws: &Workspace, cx: &App) -> Result<Job> {
        let field = |index: usize| value(&self.inputs[index].editor, cx);
        let resolve = |index| vfs::resolve(&ws.cwd, &field(index));
        let dest = resolve(if options.op.deriving() { 3 } else { 0 })?;
        ensure!(
            !ws.entries.iter().any(|e| e.path == dest),
            "输出路径已存在，请换一个名称"
        );
        let out = syntax::quote(&dest);
        let command = match options.op {
            Operation::New => format!("altasci new --root {out}"),
            Operation::Recover if options.use_wallet => {
                let wallet = ws
                    .selected_entry()
                    .filter(|e| !e.directory)
                    .context("请先在文件树中选中助记词文件")?;
                format!(
                    "altasci recover --root {out} --in {}",
                    syntax::quote(&wallet.path)
                )
            }
            Operation::Recover => format!("altasci recover --root {out}"),
            Operation::Aes | Operation::Age => {
                let domain = field(1);
                let salt = field(2);
                Derivation::new(&domain, &salt)?;
                let key = if field(0) == "-" {
                    "-".into()
                } else {
                    let key = resolve(0)?;
                    ensure!(
                        ws.entries.iter().any(|e| e.path == key && !e.directory),
                        "未找到主密钥文件，请先生成或恢复，或填 - 隐藏输入"
                    );
                    syntax::quote(&key)
                };
                let action = if options.op == Operation::Aes {
                    format!(
                        "aes --length {} --format {}",
                        options.length, options.format
                    )
                } else {
                    "age".into()
                };
                let mut command = format!(
                    "altasci {action} --key {key} --domain {}",
                    syntax::quote(&domain)
                );
                if !salt.is_empty() {
                    command.push_str(&format!(" --salt {}", syntax::quote(&salt)));
                }
                format!("{command} --out {out}")
            }
        };
        Ok(Job::Run(Zeroizing::new(command)))
    }
}

impl View {
    pub(in crate::desktop) fn key_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let root = root_for(self.ws());
        let has_key = self
            .ws()
            .entries
            .iter()
            .any(|e| e.path == format!("{root}/{AES_FILE}"));
        self.show_keys(
            if has_key {
                Operation::Aes
            } else {
                Operation::New
            },
            window,
            cx,
        );
    }

    fn show_keys(&mut self, op: Operation, window: &mut Window, cx: &mut Context<Self>) {
        let (help, confirm) = match op {
            Operation::New => (
                "随机生成 24 个英文助记词。下一步离线备份，确认后才会将两把根密钥存入保险库。",
                "生成并备份",
            ),
            Operation::Recover => (
                "使用原始 24 词恢复。采用标准路径与空 BIP-39 口令，恢复后请核对公钥指纹。",
                "输入助记词",
            ),
            Operation::Aes => (
                "HKDF-SHA256  ·  域和盐区分大小写及空格。不同用途请使用不同的域。",
                "派生 AES 密钥",
            ),
            Operation::Age => (
                "控制台 v1 扩展  ·  以 age 私钥种子和域、盐派生 ML-KEM-768 + X25519 密钥对。",
                "派生 age 密钥对",
            ),
        };
        let mut form = Dialog::new(
            Action::Keys(KeyForm {
                op,
                use_wallet: false,
                length: "32",
                format: "hex",
            }),
            "AltasCI 密钥树",
            help,
            confirm,
            cx,
        );
        let ws = self.ws();
        let old = self
            .dialog
            .as_ref()
            .filter(|d| matches!(&d.kind, Action::Keys(k) if k.op.deriving() == op.deriving()));
        let previous = |index: usize| old.map(|d| value(&d.inputs[index].editor, cx));
        if op.deriving() {
            let root = root_for(ws);
            let domain = previous(1).unwrap_or_default();
            let salt = previous(2).unwrap_or_default();
            let aes = op == Operation::Aes;
            let file = if aes { AES_FILE } else { AGE_FILE };
            let target = if aes {
                available(ws, &format!("{root}/children/aes"), ".key")
            } else {
                available(ws, &format!("{root}/children/age"), "")
            };
            form.add(
                if aes {
                    "AES 主密钥文件  ·  填 - 可隐藏输入"
                } else {
                    "age 私钥文件  ·  填 - 可隐藏输入"
                },
                format!("{root}/{file}"),
                false,
                window,
                cx,
            );
            for (name, hint, value) in [
                ("派生域  ·  1 至 128 字节", "例如 storage/db-prod", domain),
                (
                    "盐  ·  可选",
                    "留空使用协议默认盐，或输入 text:示例、hex:00ff10",
                    salt,
                ),
            ] {
                form.inputs.push(Field {
                    name,
                    editor: View::field(window, cx, hint, value, false),
                    masked: false,
                });
            }
            form.add(
                if aes {
                    "输出文件"
                } else {
                    "输出目录  ·  private.key 与 public.key"
                },
                target,
                false,
                window,
                cx,
            );
        } else {
            let suggested = previous(0).unwrap_or_else(|| available(ws, DEFAULT_ROOT, ""));
            form.add(
                "双根密钥目录  ·  保险库内的新目录",
                suggested,
                false,
                window,
                cx,
            );
        }
        self.show(form, window, cx);
        if op.deriving() {
            focus(&self.dialog.as_ref().unwrap().inputs[1].editor, window, cx);
        }
    }

    pub(in crate::desktop) fn backup_dialog(
        &mut self,
        words: Zeroizing<String>,
        reply: mpsc::Sender<()>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let form = Dialog::new(
            Action::Backup(Backup {
                words,
                revealed: false,
                viewed: false,
                reply,
            }),
            "离线备份 24 个助记词",
            "按编号顺序抄写并核对。持有这些单词就能恢复两把根密钥。窗口关闭后无法再次查看，取消将放弃这次生成。",
            "已备份，保存双根密钥",
            cx,
        );
        self.show(form, window, cx);
    }

    pub(super) fn key_body(
        &self,
        dialog: &Dialog,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let compact = window.viewport_size().height < px(700.);
        let mut body = v_flex()
            .when_else(compact, |el| el.gap_2(), |el| el.gap_3())
            .w_full()
            .min_h_0()
            .max_h(
                window.viewport_size().height * 0.90
                    - px(if dialog.error.is_empty() { 150. } else { 190. }),
            );
        match &dialog.kind {
            Action::Backup(backup) => {
                let visible = backup.revealed;
                body = body
                    .child(
                        caption(dialog.description.clone())
                            .text_color(rgb(GOLD))
                            .text_size(px(13.)),
                    )
                    .child(v_flex().gap_1p5().children((0..6).map(|row| {
                        h_flex().gap_1p5().children(
                            backup
                                .words
                                .split_ascii_whitespace()
                                .enumerate()
                                .skip(row * 4)
                                .take(4)
                                .map(|(i, word)| {
                                    h_flex()
                                        .flex_1()
                                        .gap_2()
                                        .bg(rgb(PANEL))
                                        .rounded_md()
                                        .px_2()
                                        .py_1p5()
                                        .child(
                                            div()
                                                .code_small()
                                                .child(format!("{:02}", i + 1))
                                                .text_color(rgb(DIM)),
                                        )
                                        .child(
                                            mono(if visible {
                                                word.to_owned()
                                            } else {
                                                "••••••".into()
                                            })
                                            .text_color(rgb(if visible { TEXT } else { DIM })),
                                        )
                                }),
                        )
                    })))
                    .child(
                        Button::new("show-words")
                            .icon(Icon::new(if visible { I::EyeOff } else { I::Eye }))
                            .label(if visible {
                                "隐藏助记词"
                            } else {
                                "显示助记词"
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(Dialog {
                                    kind: Action::Backup(b),
                                    ..
                                }) = this.dialog.as_mut()
                                {
                                    b.revealed = !b.revealed;
                                    b.viewed = true;
                                    cx.notify();
                                }
                            })),
                    );
            }
            Action::Keys(options) => {
                let op = options.op;
                body = body
                    .child(
                        h_flex().gap_1().rounded_lg().p_1().bg(rgb(INSET)).children(
                            [
                                (Operation::New, "生成双根"),
                                (Operation::Recover, "助记词恢复"),
                                (Operation::Aes, "AES 派生"),
                                (Operation::Age, "age 后量子"),
                            ]
                            .into_iter()
                            .enumerate()
                            .map(|(i, (target, label))| {
                                Button::new(("key-mode", i))
                                    .flex_1()
                                    .label(label)
                                    .when_else(op == target, |b| b.primary(), |b| b.ghost())
                                    .on_click(cx.listener(move |this, _, w, cx| {
                                        if op != target {
                                            this.show_keys(target, w, cx);
                                        }
                                    }))
                            }),
                        ),
                    )
                    .child(
                        caption(dialog.description.clone())
                            .text_size(px(13.))
                            .when(op == Operation::Age, |el| el.text_color(rgb(GOLD))),
                    );
                if !op.deriving() {
                    body = body.child(
                        v_flex()
                            .bg(rgb(INSET))
                            .rounded_lg()
                            .p_3()
                            .gap_2()
                            .child(
                                h_flex()
                                    .gap_2()
                                    .child(icon(I::ShieldCheck, 16., PRIMARY))
                                    .child(mono("BIP-39  /  24 words").text_color(rgb(PRIMARY)))
                                    .child(div().flex_1())
                                    .child(caption("BIP-85 HEX  ·  32 字节")),
                            )
                            .children(
                                [
                                    ("100", "AES-256", "app-key.hex"),
                                    ("101", "age PQ", "age-keys/{private.key, public.key}"),
                                ]
                                .into_iter()
                                .map(|(index, kind, path)| {
                                    h_flex()
                                        .gap_2()
                                        .child(mono(format!("  ↳  {index}′")).text_color(rgb(DIM)))
                                        .child(mono(kind).w(px(76.)).text_color(rgb(BLUE)))
                                        .child(mono(path))
                                }),
                            ),
                    );
                }
                if op == Operation::Recover {
                    let file = self.ws().selected_entry().filter(|e| !e.directory);
                    body = body.child(
                        h_flex().gap_2().children(
                            [(false, "隐藏输入 24 词"), (true, "从选中文件恢复")]
                                .into_iter()
                                .map(|(use_wallet, label)| {
                                    Button::new(("wallet-source", usize::from(use_wallet)))
                                        .small()
                                        .flex_1()
                                        .label(label)
                                        .disabled(use_wallet && file.is_none())
                                        .when(options.use_wallet == use_wallet, |b| b.primary())
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(Dialog {
                                                kind: Action::Keys(k),
                                                confirm,
                                                ..
                                            }) = this.dialog.as_mut()
                                            {
                                                k.use_wallet = use_wallet;
                                                *confirm = if use_wallet {
                                                    "恢复双根密钥"
                                                } else {
                                                    "输入助记词"
                                                };
                                                cx.notify();
                                            }
                                        }))
                                }),
                        ),
                    );
                    if options.use_wallet
                        && let Some(e) = file
                    {
                        body = body.child(mono(e.path.clone()).text_color(rgb(BLUE)).truncate());
                    }
                }
                for (i, field) in dialog.inputs.iter().enumerate() {
                    let target = field.editor.clone();
                    let input = Input::new(&target)
                        .code_field()
                        .aria_label(field.name)
                        .when(i == 0 && op.deriving(), |el| {
                            el.suffix(
                                tool(
                                    "selected-key",
                                    I::FolderInput,
                                    "使用文件树中选中的主密钥文件",
                                )
                                .xsmall()
                                .on_click(cx.listener(
                                    move |this, _, w, cx| {
                                        if let Some(e) =
                                            this.ws().selected_entry().filter(|e| !e.directory)
                                        {
                                            set(&target, e.path.clone(), w, cx);
                                        } else if let Some(d) = this.dialog.as_mut() {
                                            d.error = "请先在文件树中选择一个主密钥文件".into();
                                        }
                                        cx.notify();
                                    },
                                )),
                            )
                        });
                    body = body.child(labeled(field.name, input));
                }
                if op == Operation::Aes {
                    let length = self.options(
                        "aes-size",
                        options.length,
                        &[("16", "128"), ("24", "192"), ("32", "256")],
                        cx,
                    );
                    let format = self.options(
                        "aes-format",
                        options.format,
                        &[
                            ("hex", "HEX"),
                            ("base64", "Base64"),
                            ("colon", "冒号"),
                            ("raw", "原始"),
                        ],
                        cx,
                    );
                    body = body.child(
                        h_flex()
                            .gap_5()
                            .child(div().w(px(196.)).child(labeled("密钥长度  ·  位", length)))
                            .child(div().flex_1().child(labeled("输出格式", format))),
                    );
                }
            }
            _ => unreachable!(),
        }
        body.overflow_y_scrollbar()
            .id("key-dialog-body")
            .into_any_element()
    }

    fn options(
        &self,
        group: &'static str,
        selected: &str,
        choices: &[(&'static str, &'static str)],
        cx: &mut Context<Self>,
    ) -> Div {
        h_flex().gap_1().children(
            choices
                .iter()
                .copied()
                .enumerate()
                .map(|(i, (value, label))| {
                    Button::new((group, i))
                        .small()
                        .flex_1()
                        .label(label)
                        .when(selected == value, |b| b.primary())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(Dialog {
                                kind: Action::Keys(options),
                                ..
                            }) = this.dialog.as_mut()
                            {
                                if group == "aes-size" {
                                    options.length = value;
                                } else {
                                    options.format = value;
                                }
                                cx.notify();
                            }
                        }))
                }),
        )
    }
}
