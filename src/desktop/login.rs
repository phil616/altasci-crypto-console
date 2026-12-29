use super::*;

pub(super) struct Login {
    pub path: Entity<InputState>,
    pub password: Entity<InputState>,
    pub confirm: Entity<InputState>,
    pub create: bool,
    pub error: String,
}

impl Login {
    pub fn new(path: PathBuf, window: &mut Window, cx: &mut Context<View>) -> Self {
        let create = !path.exists();
        let path = View::field(
            window,
            cx,
            "保险库路径",
            path.to_string_lossy().into_owned(),
            false,
        );
        let password = View::field(window, cx, "输入主密码", "", true);
        let confirm = View::field(window, cx, "再次输入主密码", "", true);
        focus(&password, window, cx);
        Self {
            path,
            password,
            confirm,
            create,
            error: String::new(),
        }
    }

    pub fn reset(&self, window: &mut Window, cx: &mut App) {
        for edit in [&self.password, &self.confirm] {
            edit.update(cx, |s, cx| {
                s.set_value("", window, cx);
                s.set_masked(true, window, cx);
            });
        }
    }
}

impl View {
    pub(super) fn authenticate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.workspace.is_some() {
            return;
        }
        let path = PathBuf::from(value(&self.login.path, cx));
        let password = Zeroizing::new(value(&self.login.password, cx));
        let create = self.login.create;
        self.login.error.clear();
        if path.as_os_str().is_empty() {
            self.login.error = "请指定保险库文件位置".into();
        } else if password.is_empty() {
            self.login.error = "请输入主密码".into();
        } else if create && password.as_str() != self.login.confirm.read(cx).value().as_ref() {
            self.login.error = "两次输入的主密码不一致".into();
        }
        if !self.login.error.is_empty() {
            cx.notify();
            return;
        }
        self.login.reset(window, cx);
        self.busy = Some(Arc::new(AtomicBool::new(false)));
        cx.notify();
        let job = cx.background_spawn(async move {
            let result = if create {
                Vault::create(&path, &password)
            } else {
                Vault::unlock(&path, &password)
            };
            drop(password);
            result.map(Console::new)
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = job.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = None;
                match result {
                    Ok(console) => {
                        this.generation += 1;
                        this.last_activity = Instant::now();
                        match Workspace::new(console, window, cx) {
                            Ok(ws) => this.workspace = Some(ws),
                            Err(e) => this.login.error = format!("{e:#}"),
                        }
                    }
                    Err(err) => {
                        this.login.error = format!("{err:#}");
                        focus(&this.login.password, window, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn login_view(&self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let short = window.viewport_size().height < px(690.);
        let login = &self.login;
        let create = login.create;
        let busy = self.busy.is_some();
        fn field(label: &'static str, hint: Option<&'static str>, input: impl IntoElement) -> Div {
            v_flex()
                .gap_1p5()
                .child(
                    h_flex()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(14.))
                                .line_height(px(20.))
                                .font_weight(FontWeight::MEDIUM)
                                .child(label),
                        )
                        .when_some(hint, |row, hint| row.child(caption(hint))),
                )
                .child(input)
        }
        let password = |label: &'static str, hint, input: &Entity<InputState>| {
            field(
                label,
                hint,
                Input::new(input)
                    .code_text()
                    .aria_label(label)
                    .mask_toggle()
                    .large()
                    .disabled(busy),
            )
        };
        let path = h_flex()
            .gap_2()
            .child(
                div().flex_1().min_w_0().child(
                    Input::new(&login.path)
                        .code_text()
                        .aria_label("保险库文件")
                        .large()
                        .disabled(busy),
                ),
            )
            .child(
                Button::new("browse")
                    .icon(Icon::new(I::FolderOpen))
                    .size_11()
                    .tooltip(if create {
                        "选择新建位置"
                    } else {
                        "选择保险库文件"
                    })
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, window, cx| this.pick_vault(window, cx))),
            );
        let form = v_flex()
            .w(px(464.))
            .p(px(if short { 26. } else { 36. }))
            .gap(px(if short { 14. } else { 18. }))
            .rounded(px(14.))
            .border_1()
            .border_color(rgb(LINE))
            .bg(rgb(BG))
            .child(
                div()
                    .text_center()
                    .text_size(px(24.))
                    .line_height(px(34.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .pb_2()
                    .child(altasci::APP_NAME),
            )
            .child(field("保险库文件", None, path))
            .child(password(
                "主密码",
                create.then_some("至少 10 个字符，遗失后无法找回"),
                &login.password,
            ))
            .when(create, |form| {
                form.child(password("确认主密码", None, &login.confirm))
            })
            .when(!login.error.is_empty(), |form| {
                form.child(caption(login.error.clone()).text_color(rgb(RED)))
            })
            .child(
                v_flex()
                    .pt_1()
                    .gap_3()
                    .items_center()
                    .child(
                        Button::new("enter")
                            .primary()
                            .w_full()
                            .h_11()
                            .loading(busy)
                            .disabled(busy)
                            .label(if create {
                                "创建并打开保险库"
                            } else {
                                "解锁保险库"
                            })
                            .on_click(
                                cx.listener(|this, _, window, cx| this.authenticate(window, cx)),
                            ),
                    )
                    .child(
                        Button::new("switch")
                            .ghost()
                            .disabled(busy)
                            .text_color(rgb(PRIMARY))
                            .label(if create {
                                "打开已有保险库"
                            } else {
                                "创建新保险库"
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.login.error.clear();
                                this.login.create = !this.login.create;
                                this.login.reset(window, cx);
                                focus(&this.login.password, window, cx);
                                cx.notify();
                            })),
                    ),
            );
        v_flex()
            .size_full()
            .bg(rgb(PANEL))
            .items_center()
            .justify_center()
            .child(form)
            .into_any_element()
    }

    fn pick_vault(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let create = self.login.create;
        self.pick_file(
            create.then_some("default.ascvault"),
            self.login.path.clone(),
            window,
            cx,
        );
    }

    pub(super) fn pick_file(
        &self,
        suggested: Option<&str>,
        field: Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default();
        let save = suggested.map(|s| cx.prompt_for_new_path(&home, Some(s)));
        let open = suggested.is_none().then(|| {
            cx.prompt_for_paths(PathPromptOptions {
                files: true,
                directories: false,
                multiple: false,
                prompt: None,
            })
        });
        let generation = self.generation;
        cx.spawn_in(window, async move |view, cx| {
            let choice = if let Some(open) = open {
                open.await
                    .map(|result| result.map(|paths| paths.and_then(|v| v.into_iter().next())))
            } else {
                save.unwrap().await
            };
            let _ = view.update_in(cx, |this, window, cx| {
                if this.generation != generation {
                    return;
                }
                match choice {
                    Ok(Ok(Some(p))) => set(&field, p.to_string_lossy(), window, cx),
                    Ok(Ok(None)) => (),
                    _ => {
                        let err = "系统文件选择器不可用，请直接输入路径".into();
                        if let Some(form) = &mut this.dialog {
                            form.error = err;
                        } else {
                            this.login.error = err;
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}
