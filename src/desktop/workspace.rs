use super::library::Library;
use super::*;
use anyhow::{Context as _, Result, bail};
use std::collections::HashSet;
use std::sync::mpsc;

pub(super) struct Workspace {
    pub console: Option<Console>,
    pub cwd: String,
    pub vault_name: String,
    pub entries: Vec<vfs::Entry>,
    pub expanded: HashSet<String>,
    pub selected: String,
    pub command: Entity<TextareaState>,
    pub history: Vec<String>,
    pub cursor: Option<usize>,
    pub completion: Option<altasci::completion::Cycle>,
    pub examples: bool,
    pub draft: String,
    pub log: Vec<Record>,
    pub scroll: ScrollHandle,
    pub library: Library,
    pub warning: bool,
    pub key_locked: bool,
    pub show_files: bool,
    pub show_templates: bool,
}

pub(super) struct Record {
    pub command: String,
    pub cwd: String,
    pub body: String,
    pub status: Status,
    pub replay: bool,
}

pub(super) enum Status {
    Running,
    Done(Duration),
    Error,
}

pub(super) enum Job {
    Run(Zeroizing<String>),
    ConfirmedDelete(String),
    Import(PathBuf, String),
    Export(String, PathBuf),
    Write(String, Zeroizing<String>, bool),
    Rotate(Zeroizing<String>, Zeroizing<String>),
    Save(String, String),
    Remove(String),
}

enum Update {
    Network(String, mpsc::Sender<()>),
    Review(Vec<String>, mpsc::Sender<()>),
    Backup(Zeroizing<String>, mpsc::Sender<()>),
    Prompt(&'static str, String, bool, mpsc::Sender<Zeroizing<String>>),
    Finished(Box<Console>, Result<Output>),
}

// Protect common mistakes such as pasting words into the command box
// instead of waiting for the masked prompt. This is a history filter only.
fn looks_like_key(command: &str) -> bool {
    let mut words = 0;
    for raw in command.split_whitespace() {
        let token = raw.trim_matches(['\'', '"']);
        if token.contains("age-secret-key-")
            || (matches!(token.len(), 64 | 66)
                && token
                    .trim_start_matches("0x")
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit()))
            || (token.len() == 95 && token.split(':').count() == 32)
            || (token.len() == 44 && token.ends_with('='))
            || ((token.starts_with("b'") || token.starts_with("b\"")) && token.len() >= 34)
        {
            return true;
        }
        if bip39::Language::English.find_word(token).is_some() {
            words += 1;
            if words >= 12 {
                return true;
            }
        }
    }
    false
}

fn sensitive(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    [
        "pass:",
        "-pass ",
        "-passin ",
        "-passout ",
        "-password ",
        "-k ",
        "-hmac ",
        "-macopt ",
        "-keylogfile ",
        "-psk ",
        "-secretkey ",
        "-kdfopt ",
        "template save ",
    ]
    .iter()
    .any(|s| lower.contains(s))
        || lower.starts_with("echo ")
        || looks_like_key(&lower)
}

impl Job {
    fn label(&self) -> (String, bool) {
        match self {
            Self::Run(s) if sensitive(s) => ("含敏感参数的命令  ·  已隐藏".into(), false),
            Self::Run(s) => (s.to_string(), true),
            Self::ConfirmedDelete(s) => (s.clone(), false),
            Self::Import(_, p) => (format!("导入  {p}"), false),
            Self::Export(p, _) => (format!("导出  {p}"), false),
            Self::Write(p, _, _) => (format!("保存  {p}"), false),
            Self::Rotate(..) => ("修改主密码".into(), false),
            Self::Save(n, _) => (format!("保存模板  {n}"), false),
            Self::Remove(n) => (format!("删除模板  {n}"), false),
        }
    }

    fn execute(
        self,
        console: &mut Console,
        control: &mut Control<'_>,
        dialogs: altasci::keytree::Dialogs<'_>,
    ) -> Result<Output> {
        match self {
            Self::Run(line) => return console.run_with_keys(&line, control, Some(dialogs)),
            Self::ConfirmedDelete(line) => {
                control.review = None;
                return console.run(&line, control);
            }
            Self::Import(local, path) => console.import_file(&local, &path)?,
            Self::Export(path, local) => console.export_file(&path, &local)?,
            Self::Write(path, data, replace) => {
                console.write_file(&path, data.as_bytes(), replace)?
            }
            Self::Rotate(old, new) => console.change_password(&old, &new)?,
            Self::Save(name, body) => console.save_template(&name, &body)?,
            Self::Remove(name) => console.remove_template(&name)?,
        }
        Ok(Output::default())
    }
}

impl Workspace {
    pub(super) fn new(
        console: Console,
        window: &mut Window,
        cx: &mut Context<View>,
    ) -> Result<Self> {
        let command = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("输入命令，或从右侧填入模板")
                .auto_grow(1, 6)
                .submit_on_enter(true)
        });
        cx.subscribe_in(&command, window, |this, edit, event, window, cx| {
            if this.dialog.is_some() || this.workspace.is_none() {
                return;
            }
            if matches!(event, InputEvent::Change) {
                this.ws_mut().completion = None;
                cx.notify();
            }
            if let InputEvent::PressEnter { shift: false, .. } = event {
                let line = edit.read(cx).value().to_string();
                if this.busy.is_none() && !line.trim().is_empty() {
                    fill_command(edit, String::new(), window, cx);
                    this.submit(line, window, cx);
                }
            }
        })
        .detach();
        command.update(cx, |a, cx| a.focus(window, cx));
        let entries = console.entries()?;
        let vault_name = console
            .path()
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let library = Library::new(console.templates()?, window, cx)?;
        Ok(Self {
            cwd: "/".into(),
            selected: "/".into(),
            vault_name,
            expanded: ["/", "/certs", "/keys", "/requests"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            entries,
            command,
            history: Vec::new(),
            cursor: None,
            draft: String::new(),
            completion: None,
            examples: false,
            log: vec![],
            scroll: ScrollHandle::new(),
            library,
            warning: console.sync_warning(),
            key_locked: console.key_locked(),
            show_files: true,
            show_templates: true,
            console: Some(console),
        })
    }

    fn refresh(&mut self, window: &mut Window, cx: &mut Context<View>) -> Result<()> {
        let live = self.console.as_ref().context("没有可用会话")?;
        self.warning = live.sync_warning();
        self.key_locked = live.key_locked();
        let entries = live.entries()?;
        let previous: HashSet<_> = self
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        for e in &entries {
            if !previous.contains(e.path.as_str()) {
                self.selected = e.path.clone();
                let mut p = vfs::parent(&e.path);
                while p != "/" {
                    self.expanded.insert(p.to_owned());
                    p = vfs::parent(p);
                }
                self.expanded.insert("/".into());
            }
        }
        if self.cwd != live.cwd() || !entries.iter().any(|e| e.path == self.selected) {
            self.selected = live.cwd().to_owned();
        }
        self.cwd = live.cwd().to_owned();
        self.entries = entries;
        self.library.refresh(live.templates()?, window, cx)?;
        Ok(())
    }

    pub fn selected_entry(&self) -> Option<&vfs::Entry> {
        self.entries.iter().find(|e| e.path == self.selected)
    }

    pub fn selected_dir(&self) -> &str {
        match self.selected_entry() {
            Some(e) if e.directory => &self.selected,
            _ => vfs::parent(&self.selected),
        }
    }

    pub fn focus_command(&self, window: &mut Window, cx: &mut App) {
        self.command.update(cx, |s, cx| s.focus(window, cx));
    }
}

impl View {
    pub(super) fn ws(&self) -> &Workspace {
        self.workspace.as_ref().unwrap()
    }
    pub(super) fn ws_mut(&mut self) -> &mut Workspace {
        self.workspace.as_mut().unwrap()
    }

    pub(super) fn submit(&mut self, line: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.workspace.is_none() || self.dialog.is_some() {
            return;
        }
        self.ws_mut().cursor = None;
        self.ws_mut().completion = None;
        self.ws_mut().draft.clear();
        let line = Zeroizing::new(line);
        match line.trim() {
            "" => (),
            "lock" => self.lock(window, cx),
            "clear" => {
                self.ws_mut().log.clear();
                cx.notify();
            }
            "exit" | "quit" => window.remove_window(),
            s => self.begin(Job::Run(Zeroizing::new(s.to_owned())), window, cx),
        }
    }

    pub(super) fn begin(&mut self, job: Job, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.workspace.is_none() {
            return;
        }
        let ws = self.ws_mut();
        ws.examples = false;
        let Some(mut console) = ws.console.take() else {
            return;
        };
        let (command, replay) = job.label();
        if replay && ws.history.last() != Some(&command) {
            ws.history.push(command.clone());
            if ws.history.len() > 100 {
                ws.history.remove(0);
            }
        }
        if ws.log.len() >= 80 {
            ws.log.remove(0);
        }
        ws.log.push(Record {
            command,
            replay,
            cwd: ws.cwd.clone(),
            body: String::new(),
            status: Status::Running,
        });
        ws.scroll.scroll_to_bottom();
        let start = Instant::now();
        let generation = self.generation;
        let cancel = Arc::new(AtomicBool::new(false));
        self.busy = Some(cancel.clone());
        let (send, recv) = async_channel::bounded(2);
        std::thread::spawn(move || {
            let ask = |title, question: &str, masked| {
                let (reply, answer) = mpsc::channel();
                send.send_blocking(Update::Prompt(title, question.to_owned(), masked, reply))
                    .map_err(|_| anyhow::anyhow!("窗口已关闭"))?;
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        bail!("已取消命令");
                    }
                    match answer.recv_timeout(Duration::from_millis(100)) {
                        Ok(value) => return Ok(value),
                        Err(mpsc::RecvTimeoutError::Disconnected) => bail!("已取消输入"),
                        _ => (),
                    }
                }
            };
            let mut authorize = |endpoint: &str| {
                let (reply, answer) = mpsc::channel();
                send.send_blocking(Update::Network(endpoint.to_owned(), reply))
                    .map_err(|_| anyhow::anyhow!("窗口已关闭"))?;
                answer
                    .recv()
                    .map_err(|_| anyhow::anyhow!("本次命令未获联网授权"))
            };
            let mut review = |paths: &[String]| {
                let (reply, answer) = mpsc::channel();
                send.send_blocking(Update::Review(paths.to_vec(), reply))
                    .map_err(|_| anyhow::anyhow!("窗口已关闭"))?;
                answer
                    .recv()
                    .map_err(|_| anyhow::anyhow!("已撤销更改，原文件保持不变"))
            };
            let mut backup = |words: &str| {
                let (reply, answer) = mpsc::channel();
                send.send_blocking(Update::Backup(Zeroizing::new(words.to_owned()), reply))
                    .map_err(|_| anyhow::anyhow!("窗口已关闭"))?;
                answer
                    .recv()
                    .map_err(|_| anyhow::anyhow!("已取消生成，未保存根密钥"))
            };
            let result = job.execute(
                &mut console,
                &mut Control {
                    network: Some(&mut authorize),
                    review: Some(&mut review),
                    cancel: cancel.clone(),
                    prompt: &mut |q, masked| ask("OpenSSL 请求输入", q, masked),
                },
                altasci::keytree::Dialogs {
                    backup: &mut backup,
                    read_secret: &mut |q| ask("AltasCI 密钥树 · 保密输入", q, true),
                },
            );
            let _ = send.send_blocking(Update::Finished(Box::new(console), result));
        });
        cx.spawn_in(window, async move |view, cx| {
            while let Ok(message) = recv.recv().await {
                let keep = view.update_in(cx, |this, window, cx| {
                    if generation != this.generation {
                        return false;
                    }
                    match message {
                        Update::Network(endpoint, reply) => {
                            this.authorize_network(endpoint, reply, window, cx);
                            true
                        }
                        Update::Review(paths, reply) => {
                            this.review_changes(paths, reply, window, cx);
                            true
                        }
                        Update::Backup(words, reply) => {
                            this.backup_dialog(words, reply, window, cx);
                            true
                        }
                        Update::Prompt(title, question, masked, reply) => {
                            this.prompt(title, question, masked, reply, window, cx);
                            true
                        }
                        Update::Finished(console, result) => {
                            this.busy = None;
                            this.dialog = None;
                            this.ws_mut().console = Some(*console);
                            let result = this.ws_mut().refresh(window, cx).and(result);
                            this.finish_record(result, start.elapsed(), window, cx);
                            false
                        }
                    }
                });
                if !matches!(keep, Ok(true)) {
                    return;
                }
            }
            let _ = view.update_in(cx, |this, window, cx| {
                if generation == this.generation {
                    this.lock(window, cx);
                    this.login.error = "后台会话意外结束，请重新解锁".into();
                }
            });
        })
        .detach();
        cx.notify();
    }

    pub(super) fn workspace_view(&self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let ws = self.ws();
        let compact = window.viewport_size().width < px(1130.);
        let count = ws.entries.iter().filter(|e| !e.directory).count();
        let size: usize = ws.entries.iter().map(|e| e.size).sum();
        v_flex()
            .size_full()
            .child(
                h_flex()
                    .h(px(60.))
                    .flex_shrink_0()
                    .bg(rgb(BG))
                    .px_5()
                    .gap_5()
                    .border_b_1()
                    .border_color(rgb(LINE))
                    .child(logo())
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .justify_center()
                            .gap_2()
                            .child(icon(I::Vault, 16., PRIMARY))
                            .child(
                                div()
                                    .truncate()
                                    .max_w(px(220.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(ws.vault_name.clone()),
                            )
                            .child(
                                div()
                                    .rounded(px(4.))
                                    .px_1p5()
                                    .py_0p5()
                                    .bg(rgb(TINT))
                                    .text_size(px(12.))
                                    .line_height(px(18.))
                                    .text_color(rgb(PRIMARY))
                                    .child("已解锁"),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("key-tree")
                                    .icon(Icon::new(I::FolderTree))
                                    .label("AltasCI 密钥树")
                                    .disabled(self.busy.is_some())
                                    .on_click(cx.listener(|this, _, w, cx| this.key_dialog(w, cx))),
                            )
                            .child(
                                tool("passwd", I::KeyRound, "修改主密码")
                                    .disabled(self.busy.is_some())
                                    .on_click(
                                        cx.listener(|this, _, w, cx| this.change_password(w, cx)),
                                    ),
                            )
                            .child(
                                Button::new("lock")
                                    .icon(Icon::new(I::LockKeyhole))
                                    .label("锁定")
                                    .tooltip("锁定保险库  Ctrl+Shift+L")
                                    .on_click(cx.listener(|this, _, w, cx| this.lock(w, cx))),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .when(ws.show_files, |el| el.child(self.files_panel(compact, cx)))
                    .child(self.terminal(compact, cx))
                    .when(ws.show_templates, |el| {
                        el.child(self.library_panel(compact, cx))
                    }),
            )
            .child(
                h_flex()
                    .w_full()
                    .h(px(32.))
                    .flex_shrink_0()
                    .px_4()
                    .gap_4()
                    .bg(rgb(PANEL))
                    .border_t_1()
                    .border_color(rgb(LINE))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(dot(if ws.warning {
                                RED
                            } else if self.busy.is_some() {
                                GOLD
                            } else {
                                PRIMARY
                            }))
                            .child(caption(if ws.warning {
                                "目录同步失败"
                            } else if self.busy.is_some() {
                                "正在执行"
                            } else {
                                "就绪"
                            })),
                    )
                    .child(
                        div()
                            .code_small()
                            .child(altasci::OPENSSL_LABEL)
                            .text_color(rgb(MUTED)),
                    )
                    .child(caption(format!(
                        "{} 个文件  ·  {}",
                        count,
                        size_label(size)
                    )))
                    .child(div().flex_1())
                    .child(
                        h_flex()
                            .gap_1p5()
                            .child(icon(I::ShieldCheck, 14., PRIMARY))
                            .child(
                                caption(if ws.key_locked {
                                    "本地加密"
                                } else {
                                    "密钥页未锁定"
                                })
                                .text_color(rgb(if ws.key_locked { MUTED } else { GOLD })),
                            ),
                    )
                    .child(caption("空闲 15 分钟后锁定")),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{Job, Zeroizing, sensitive};

    #[test]
    fn accidentally_pasted_recovery_material_is_not_replayable() {
        for line in [
            format!("altasci recover {}", "abandon ".repeat(23) + "art"),
            format!("altasci aes --key {} --domain a --out /a", "00".repeat(32)),
            "altasci age --key AGE-SECRET-KEY-PQ-1EXAMPLE --domain a --out /a".into(),
        ] {
            let (label, replay) = Job::Run(Zeroizing::new(line)).label();
            assert!(!replay && label.contains("已隐藏"));
        }
        assert!(!sensitive("altasci recover --root /altasci/main"));
        assert!(!sensitive("altasci aes --key - --domain x --out /a"));
    }
}
