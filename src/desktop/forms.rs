mod keys;

use super::workspace::Job;
use super::*;
use anyhow::{Context as _, Result, ensure};
use gpui_kit::component::FocusTrapElement;
use std::sync::mpsc;

enum Action {
    Directory,
    Keys(keys::KeyForm),
    Backup(keys::Backup),
    Text(Option<String>),
    Delete(String, bool),
    Rotate,
    Template(Option<String>),
    Remove(String),
    Import,
    Export(String),
    Approve(mpsc::Sender<()>),
    Prompt(mpsc::Sender<Zeroizing<String>>),
    Close,
}

struct Field {
    name: &'static str,
    editor: Entity<InputState>,
    masked: bool,
}

pub(super) struct Dialog {
    kind: Action,
    title: &'static str,
    description: String,
    confirm: &'static str,
    inputs: Vec<Field>,
    area: Option<Entity<TextareaState>>,
    trap: FocusHandle,
    pub error: String,
}

impl Dialog {
    fn new(
        kind: Action,
        title: &'static str,
        hint: impl Into<String>,
        confirm: &'static str,
        cx: &App,
    ) -> Self {
        Dialog {
            kind,
            title,
            description: hint.into(),
            confirm,
            inputs: vec![],
            area: None,
            trap: cx.focus_handle(),
            error: String::new(),
        }
    }

    fn add(
        &mut self,
        name: &'static str,
        value: impl Into<SharedString>,
        masked: bool,
        window: &mut Window,
        cx: &mut Context<View>,
    ) {
        let editor = View::field(window, cx, name, value, masked);
        self.inputs.push(Field {
            name,
            editor,
            masked,
        });
    }

    fn editor(&mut self, value: String, window: &mut Window, cx: &mut Context<View>) {
        self.area = Some(cx.new(|cx| TextareaState::new(window, cx).rows(7).default_value(value)));
    }

    fn job(&self, ws: &Workspace, cx: &App) -> Result<Option<Job>> {
        let field = |index: usize| value(&self.inputs[index].editor, cx);
        let body = || self.area.as_ref().unwrap().read(cx).value().to_string();
        let resolve = |p: String| vfs::resolve(&ws.cwd, &p);
        let local = || -> Result<PathBuf> {
            let path = PathBuf::from(field(0));
            ensure!(path.is_absolute(), "请填写本机文件的绝对路径");
            Ok(path)
        };
        Ok(Some(match &self.kind {
            Action::Keys(options) => self.key_job(options, ws, cx)?,
            Action::Backup(backup) => {
                ensure!(backup.viewed, "请先查看并离线备份 24 个单词");
                backup.reply.send(()).context("命令已结束")?;
                return Ok(None);
            }
            Action::Directory => Job::Run(Zeroizing::new(format!(
                "mkdir -p {}",
                syntax::quote(&resolve(field(0))?)
            ))),
            Action::Text(original) => {
                let path = match original {
                    Some(p) => p.clone(),
                    None => resolve(field(0))?,
                };
                if original.is_none() {
                    ensure!(!ws.entries.iter().any(|e| e.path == path), "该路径已存在");
                }
                Job::Write(path, Zeroizing::new(body()), original.is_some())
            }
            Action::Delete(path, recursive) => Job::ConfirmedDelete(format!(
                "rm {}{}",
                if *recursive { "-r " } else { "" },
                syntax::quote(path)
            )),
            Action::Rotate => {
                let new = Zeroizing::new(field(1));
                ensure!(
                    new.chars().count() >= altasci::vault::MIN_PASSWORD,
                    "新密码至少需要 10 个字符"
                );
                ensure!(
                    new.as_str() == self.inputs[2].editor.read(cx).value().as_ref(),
                    "两次输入的新密码不一致"
                );
                Job::Rotate(Zeroizing::new(field(0)), new)
            }
            Action::Template(original) => {
                let name = field(0).trim().to_owned();
                ensure!(!name.is_empty(), "请填写模板名称");
                ensure!(
                    original.as_ref() == Some(&name)
                        || !ws
                            .console
                            .as_ref()
                            .context("会话不可用")?
                            .templates()?
                            .iter()
                            .any(|t| t.name == name),
                    "该模板名称已被使用"
                );
                let body = body();
                templates::fields(&body)?;
                Job::Save(name, body)
            }
            Action::Remove(name) => Job::Remove(name.clone()),
            Action::Import => {
                let local = local()?;
                let mut path = resolve(field(1))?;
                if ws.entries.iter().any(|e| e.path == path && e.directory) {
                    let name = local
                        .file_name()
                        .and_then(|s| s.to_str())
                        .context("本机文件名无效")?;
                    path = vfs::resolve(&path, name)?;
                }
                ensure!(
                    !ws.entries.iter().any(|e| e.path == path),
                    "目标文件已存在，请指定其他名称"
                );
                Job::Import(local, path)
            }
            Action::Export(path) => Job::Export(path.clone(), local()?),
            Action::Approve(tx) => {
                tx.send(()).context("命令已结束")?;
                return Ok(None);
            }
            Action::Prompt(tx) => {
                let answer = Zeroizing::new(field(0));
                ensure!(answer.len() < 8190, "输入内容过长");
                tx.send(answer).map_err(|_| anyhow::anyhow!("命令已结束"))?;
                return Ok(None);
            }
            Action::Close => return Ok(None),
        }))
    }
}

impl View {
    pub(super) fn dialog_enter(
        &mut self,
        edit: &Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(dialog) = &self.dialog else {
            return;
        };
        let Some(index) = dialog.inputs.iter().position(|field| field.editor == *edit) else {
            return;
        };
        if let Some(next) = dialog.inputs.get(index + 1) {
            focus(&next.editor, window, cx);
        } else if let Some(area) = &dialog.area {
            area.update(cx, |s, cx| s.focus(window, cx));
        } else {
            self.accept_dialog(window, cx);
        }
    }

    fn show(&mut self, form: Dialog, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(field) = form.inputs.first() {
            focus(&field.editor, window, cx);
        } else if let Some(area) = &form.area {
            area.update(cx, |s, cx| s.focus(window, cx));
        } else {
            form.trap.focus(window, cx);
        }
        self.dialog = Some(form);
        cx.notify();
    }

    pub(super) fn authorize_network(
        &mut self,
        endpoint: String,
        reply: mpsc::Sender<()>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let form = Dialog::new(
            Action::Approve(reply),
            "是否允许本次 OpenSSL 命令联网？",
            format!(
                "首次请求  {endpoint}\n允许后，这次命令可以解析域名、连接其他主机或监听端口，并能发送虚拟文件内容。请确认命令和配置可信。"
            ),
            "仅允许本次",
            cx,
        );
        self.show(form, w, cx);
    }

    pub(super) fn review_changes(
        &mut self,
        paths: Vec<String>,
        reply: mpsc::Sender<()>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let form = Dialog::new(
            Action::Approve(reply),
            "确认更改已有文件",
            format!(
                "这条命令会覆盖或删除以下 {} 个文件。若覆盖私钥，将无法恢复原密钥。\n{}",
                paths.len(),
                paths.join("\n")
            ),
            "确认更改",
            cx,
        );
        self.show(form, w, cx);
    }

    pub(super) fn prompt(
        &mut self,
        title: &'static str,
        question: String,
        masked: bool,
        reply: mpsc::Sender<Zeroizing<String>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut form = Dialog::new(Action::Prompt(reply), title, question, "继续", cx);
        form.add(
            if masked {
                "保密输入（不进入命令历史）"
            } else {
                "输入内容"
            },
            "",
            masked,
            window,
            cx,
        );
        self.show(form, window, cx);
    }

    pub(super) fn change_password(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let mut form = Dialog::new(
            Action::Rotate,
            "修改主密码",
            "新密码仅用于当前保险库。已有备份仍需原密码解锁。",
            "确认修改",
            cx,
        );
        for name in ["当前主密码", "新主密码（至少 10 个字符）", "确认新主密码"]
        {
            form.add(name, "", true, w, cx);
        }
        self.show(form, w, cx);
    }

    pub(super) fn new_directory(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let mut form = Dialog::new(
            Action::Directory,
            "新建文件夹",
            "可以一次创建多级目录。",
            "创建",
            cx,
        );
        let dir = format!("{}/", self.ws().selected_dir().trim_end_matches('/'));
        form.add("虚拟路径", dir, false, w, cx);
        self.show(form, w, cx);
    }

    pub(super) fn text_file(&mut self, edit: bool, w: &mut Window, cx: &mut Context<Self>) {
        let ws = self.ws();
        let mut form;
        if edit {
            let path = ws.selected.clone();
            let content = ws
                .console
                .as_ref()
                .context("会话不可用")
                .and_then(|c| c.read_file(&path))
                .and_then(|text| {
                    ensure!(
                        text.len() <= 262144 && !text.contains(&0),
                        "编辑器仅支持 256 KiB 以内的 UTF-8 文本"
                    );
                    Ok(std::str::from_utf8(&text)
                        .context("二进制文件无法编辑")?
                        .to_owned())
                });
            match content {
                Ok(text) => {
                    form = Dialog::new(
                        Action::Text(Some(path.clone())),
                        "编辑虚拟文件",
                        path,
                        "保存",
                        cx,
                    );
                    form.editor(text, w, cx);
                }
                Err(e) => {
                    form = Dialog::new(Action::Close, "无法编辑文件", e.to_string(), "关闭", cx)
                }
            }
        } else {
            let dir = format!("{}/", ws.selected_dir().trim_end_matches('/'));
            form = Dialog::new(
                Action::Text(None),
                "新建文本文件",
                "文件保存在当前保险库内，可用于 OpenSSL 配置或消息输入。",
                "创建",
                cx,
            );
            form.add("虚拟路径", dir, false, w, cx);
            form.editor(String::new(), w, cx);
        }
        self.show(form, w, cx);
    }

    pub(super) fn delete_entry(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some(entry) = self.ws().selected_entry() else {
            return;
        };
        let info = if entry.directory {
            "该目录和全部子项将被永久删除"
        } else {
            "该文件将被永久删除"
        };
        let form = Dialog::new(
            Action::Delete(entry.path.clone(), entry.directory),
            "确认删除",
            format!("{info}\n{}", entry.path),
            "删除",
            cx,
        );
        self.show(form, w, cx);
    }

    pub(super) fn transfer(&mut self, import: bool, w: &mut Window, cx: &mut Context<Self>) {
        let mut form;
        if import {
            form = Dialog::new(
                Action::Import,
                "导入文件",
                "选择本机文件，目标可填写虚拟目录或完整文件名。原文件将保留在本机。",
                "导入",
                cx,
            );
            form.add("本机文件", "", false, w, cx);
            form.add(
                "保险库目标路径",
                self.ws().selected_dir().to_owned(),
                false,
                w,
                cx,
            );
        } else {
            let path = self.ws().selected.clone();
            form = Dialog::new(
                Action::Export(path.clone()),
                "导出文件",
                format!(
                    "将按原始内容写入本机，导出文件不受保险库加密保护。请妥善保管私钥。\n{path}"
                ),
                "确认导出",
                cx,
            );
            form.add("本机目标路径（不覆盖已有文件）", "", false, w, cx);
        }
        self.show(form, w, cx);
    }

    pub(super) fn edit_template(&mut self, edit: bool, w: &mut Window, cx: &mut Context<Self>) {
        let current = &self.ws().library.selected;
        let original = (edit && !current.builtin).then(|| current.name.clone());
        let name = original.clone().unwrap_or_default();
        let title = if original.is_some() {
            "编辑模板"
        } else if edit {
            "另存为自定义模板"
        } else {
            "新建命令模板"
        };
        let mut form = Dialog::new(
            Action::Template(original),
            title,
            "使用 {{变量名}} 定义输入字段。重复变量只需填写一次。请勿在模板内保存口令。",
            "保存模板",
            cx,
        );
        let content = if edit {
            current.body.clone()
        } else {
            self.ws().command.read(cx).value().to_string()
        };
        form.add("模板名称", name, false, w, cx);
        form.editor(content, w, cx);
        self.show(form, w, cx);
    }

    pub(super) fn delete_template(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let name = self.ws().library.selected.name.clone();
        let form = Dialog::new(
            Action::Remove(name.clone()),
            "删除自定义模板",
            format!("将永久删除模板「{name}」。保险库中的文件不受影响。"),
            "删除",
            cx,
        );
        self.show(form, w, cx);
    }

    pub(super) fn dismiss_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self
            .dialog
            .as_ref()
            .is_some_and(|d| matches!(d.kind, Action::Prompt(_) | Action::Backup(_)))
        {
            self.cancel();
        }
        self.dialog = None;
        if let Some(ws) = &self.workspace {
            ws.focus_command(window, cx);
        }
        cx.notify();
    }

    pub(super) fn accept_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = self.dialog.as_ref() else {
            return;
        };
        match form.job(self.ws(), cx) {
            Ok(job) => {
                self.dialog = None;
                if let Some(job) = job {
                    self.begin(job, window, cx);
                } else {
                    self.ws().focus_command(window, cx);
                }
            }
            Err(err) => self.dialog.as_mut().unwrap().error = format!("{err:#}"),
        }
        cx.notify();
    }

    pub(super) fn dialog_view(&self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let dialog = self.dialog.as_ref().unwrap();
        let danger = matches!(dialog.kind, Action::Delete(..) | Action::Remove(_));
        let transfer = matches!(dialog.kind, Action::Import | Action::Export(_));
        let export = matches!(dialog.kind, Action::Export(_) | Action::Approve(_));
        let special = matches!(dialog.kind, Action::Keys(_) | Action::Backup(_));
        let ready = !matches!(&dialog.kind, Action::Backup(backup) if !backup.viewed);
        let content =
            v_flex()
                .w(px(if special { 610. } else { 520. }))
                .max_h(relative(0.9))
                .bg(rgb(BG))
                .border_1()
                .border_color(rgb(LINE))
                .rounded(px(14.))
                .p_6()
                .gap_4()
                .child(
                    h_flex()
                        .gap_2()
                        .child(icon(
                            if danger {
                                I::Trash
                            } else if export {
                                I::TriangleAlert
                            } else {
                                I::Shield
                            },
                            20.,
                            if danger {
                                RED
                            } else if export {
                                GOLD
                            } else {
                                PRIMARY
                            },
                        ))
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(18.))
                                .line_height(px(26.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(dialog.title),
                        )
                        .child(
                            tool("close-form", I::X, "关闭  Esc")
                                .on_click(cx.listener(|this, _, w, cx| this.dismiss_dialog(w, cx))),
                        ),
                )
                .when(special, |el| el.child(self.key_body(dialog, window, cx)))
                .when(!special, |el| {
                    el.child(
                        div()
                            .max_h(px(124.))
                            .child(
                                caption(dialog.description.clone())
                                    .text_size(px(13.))
                                    .text_color(rgb(if export { GOLD } else { MUTED })),
                            )
                            .overflow_y_scrollbar()
                            .id("dialog-description"),
                    )
                })
                .children(dialog.inputs.iter().filter(|_| !special).enumerate().map(
                    |(i, field)| {
                        let edit = field.editor.clone();
                        let input = Input::new(&edit)
                            .code_field()
                            .aria_label(field.name)
                            .when(field.masked, |el| el.mask_toggle());
                        let input = h_flex()
                            .gap_2()
                            .child(div().flex_1().min_w_0().child(input))
                            .when(transfer && i == 0, |el| {
                                el.child(
                                    Button::new("pick")
                                        .icon(Icon::new(I::FolderOpen))
                                        .label("选择")
                                        .on_click(cx.listener(move |this, _, w, cx| {
                                            this.pick_file(
                                                export.then(|| vfs::name(&this.ws().selected)),
                                                edit.clone(),
                                                w,
                                                cx,
                                            );
                                        })),
                                )
                            });
                        labeled(field.name, input)
                    },
                ))
                .when_some(dialog.area.as_ref(), |el, area| {
                    el.child(labeled(
                        if matches!(dialog.kind, Action::Template(_)) {
                            "命令内容"
                        } else {
                            "文件内容"
                        },
                        Textarea::new(area).code_text().h(px(174.)),
                    ))
                })
                .when(!dialog.error.is_empty(), |el| {
                    el.child(caption(dialog.error.clone()).text_color(rgb(RED)))
                })
                .child(
                    h_flex()
                        .justify_end()
                        .gap_2()
                        .when(!matches!(dialog.kind, Action::Close), |el| {
                            el.child(
                                Button::new("dismiss").label("取消").on_click(
                                    cx.listener(|this, _, w, cx| this.dismiss_dialog(w, cx)),
                                ),
                            )
                        })
                        .child(
                            Button::new("accept")
                                .label(dialog.confirm)
                                .disabled(!ready)
                                .when_else(danger, |b| b.danger(), |b| b.primary())
                                .on_click(cx.listener(|this, _, w, cx| this.accept_dialog(w, cx))),
                        ),
                )
                .focus_trap("active-form", &dialog.trap);
        h_flex()
            .absolute()
            .inset_0()
            .occlude()
            .bg(rgba(SCRIM))
            .justify_center()
            .child(content)
            .into_any_element()
    }
}
