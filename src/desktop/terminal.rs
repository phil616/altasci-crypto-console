use super::workspace::{Record, Status};
use super::*;

fn output_text(result: anyhow::Result<Output>, elapsed: Duration) -> (Status, String) {
    let (status, mut text) = match result {
        Ok(output) => {
            let mut body = String::new();
            if !output.stdout.is_empty() {
                match std::str::from_utf8(&output.stdout) {
                    Ok(s) if !s.contains('\0') => body.push_str(s),
                    _ => {
                        body.push_str(&format!(
                            "二进制输出  {}  ·  使用 > 文件名 保存完整内容\n",
                            size_label(output.stdout.len())
                        ));
                        for b in output.stdout.iter().take(64) {
                            body.push_str(&format!("{b:02x} "));
                        }
                        if output.stdout.len() > 64 {
                            body.push('…');
                        }
                    }
                }
            }
            if !output.stderr.is_empty() {
                if !body.is_empty() && !body.ends_with('\n') {
                    body.push('\n');
                }
                body.push_str(&output.stderr);
            }
            (Status::Done(elapsed), body)
        }
        Err(e) => (Status::Error, format!("{e:#}")),
    };
    if text.len() > 32_768 {
        text.truncate(text.floor_char_boundary(32_768));
        text.push_str("\n… 已截断显示，使用 > 文件名 保存完整输出");
    }
    (status, text.trim_end().to_owned())
}

impl View {
    pub(super) fn finish_record(
        &mut self,
        result: anyhow::Result<Output>,
        elapsed: Duration,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ws = self.ws_mut();
        if let Some(record) = ws.log.last_mut() {
            (record.status, record.body) = output_text(result, elapsed);
        }
        ws.scroll.scroll_to_bottom();
        ws.focus_command(window, cx);
        cx.notify();
    }

    pub(super) fn workspace_keyboard(
        &mut self,
        event: &KeystrokeEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let key = &event.keystroke;
        if key.key == "escape" && self.busy.is_some() {
            self.cancel();
            return true;
        }
        let ws = self.ws();
        let command = ws.command.read(cx);
        let in_prompt = command.focus_handle(cx).is_focused(window);
        match key.key.as_str() {
            "tab"
                if in_prompt
                    && self.busy.is_none()
                    && !key.modifiers.control
                    && !key.modifiers.alt =>
            {
                let line = command.value().to_string();
                if command.selected_range() != (line.len()..line.len()) {
                    return false;
                }
                let ws = self.ws_mut();
                let cycle = match ws.completion.take() {
                    Some(mut c) if c.current() == line => {
                        c.advance(key.modifiers.shift);
                        c
                    }
                    _ => {
                        let Some(c) = altasci::completion::Cycle::new(
                            &line,
                            &ws.cwd,
                            &ws.entries,
                            &ws.library.items,
                        ) else {
                            return false;
                        };
                        c
                    }
                };
                let completed = cycle.current();
                if cycle.hint().is_some() {
                    ws.completion = Some(cycle);
                }
                ws.cursor = None;
                fill_command(&ws.command, completed, window, cx);
            }
            "escape" if in_prompt && ws.completion.is_some() => {
                let original = self.ws_mut().completion.take().unwrap().original;
                self.insert_command(original, window, cx);
            }
            "l" if key.modifiers.control && self.busy.is_none() => self.ws_mut().log.clear(),
            "k" if key.modifiers.control => ws.focus_command(window, cx),
            "up" | "down"
                if in_prompt
                    && !key.modifiers.modified()
                    && !command.value().contains('\n')
                    && !ws.history.is_empty() =>
            {
                let current = command.value().to_string();
                let ws = self.ws_mut();
                ws.completion = None;
                if ws.cursor.is_none() {
                    ws.draft = current;
                }
                let mut pos = ws.cursor.unwrap_or(ws.history.len());
                if key.key == "up" {
                    pos = pos.saturating_sub(1);
                } else {
                    pos = (pos + 1).min(ws.history.len());
                }
                ws.cursor = Some(pos);
                fill_command(
                    &ws.command,
                    ws.history.get(pos).unwrap_or(&ws.draft).clone(),
                    window,
                    cx,
                );
            }
            _ => return false,
        }
        cx.notify();
        true
    }

    pub(super) fn insert_command(
        &mut self,
        text: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ws = self.ws_mut();
        ws.cursor = None;
        ws.completion = None;
        ws.examples = false;
        fill_command(&ws.command, text, window, cx);
        cx.notify();
    }

    fn run_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cmd = self.ws().command.clone();
        let line = cmd.read(cx).value().to_string();
        if !line.trim().is_empty() && self.busy.is_none() {
            fill_command(&cmd, String::new(), window, cx);
            self.submit(line, window, cx);
        } else {
            self.ws().focus_command(window, cx);
        }
    }

    pub(super) fn terminal(&self, compact: bool, cx: &mut Context<Self>) -> Div {
        let ws = self.ws();
        let busy = self.busy.is_some();
        let examples = ws.log.is_empty() || ws.examples;
        let transcript = v_flex()
            .id("transcript")
            .flex_1()
            .w_full()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&ws.scroll)
            .vertical_scrollbar(&ws.scroll)
            .px_5()
            .when(examples, |el| el.child(self.welcome(cx).mt_3()))
            .when(!examples, |el| {
                el.children(
                    ws.log
                        .iter()
                        .enumerate()
                        .map(|(idx, record)| self.record(idx, record, cx)),
                )
            });
        let toolbar = h_flex()
            .h(px(49.))
            .flex_shrink_0()
            .px_3()
            .gap_2()
            .border_b_1()
            .border_color(rgb(LINE))
            .child(
                tool("toggle-files", I::PanelLeft, "显示或隐藏文件树").on_click(cx.listener(
                    |this, _, _, cx| {
                        this.ws_mut().show_files = !this.ws().show_files;
                        cx.notify();
                    },
                )),
            )
            .child(heading("控制台", I::Terminal))
            .child(div().flex_1())
            .when(!ws.log.is_empty(), |el| {
                el.child(
                    tool(
                        "examples",
                        if ws.examples { I::Clock } else { I::Lightbulb },
                        if ws.examples {
                            "返回命令记录"
                        } else {
                            "快速开始示例"
                        },
                    )
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, _, cx| {
                        let ws = this.ws_mut();
                        ws.examples = !ws.examples;
                        if ws.examples {
                            ws.scroll.set_offset(point(px(0.), px(0.)));
                        } else {
                            ws.scroll.scroll_to_bottom();
                        }
                        cx.notify();
                    })),
                )
            })
            .child(
                tool("help", I::CircleQuestionMark, "命令帮助")
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, w, cx| this.submit("help".into(), w, cx))),
            )
            .child(
                tool("clear", I::Eraser, "清屏  Ctrl+L")
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, w, cx| this.submit("clear".into(), w, cx))),
            )
            .child(
                tool("toggle-library", I::PanelRight, "显示或隐藏模板").on_click(cx.listener(
                    |this, _, _, cx| {
                        this.ws_mut().show_templates = !this.ws().show_templates;
                        cx.notify();
                    },
                )),
            );
        let prompt = v_flex()
            .flex_shrink_0()
            .px_4()
            .py_3()
            .gap_2()
            .child(
                h_flex()
                    .bg(rgb(BG))
                    .border_1()
                    .border_color(rgb(if busy { LINE } else { PROMPT_BORDER }))
                    .rounded(px(9.))
                    .px_3()
                    .py_2p5()
                    .gap_2()
                    .child(
                        mono(ws.cwd.clone())
                            .truncate()
                            .max_w(px(104.))
                            .text_color(rgb(PRIMARY)),
                    )
                    .child(icon(I::ChevronRight, 16., PRIMARY))
                    .child(
                        div().flex_1().min_w_0().child(
                            Textarea::new(&ws.command)
                                .appearance(false)
                                .bordered(false)
                                .disabled(busy)
                                .aria_label("控制台命令")
                                .code_text(),
                        ),
                    )
                    .when_else(
                        busy,
                        |el| {
                            el.child(
                                Button::new("cancel")
                                    .danger()
                                    .small()
                                    .label("停止")
                                    .on_click(cx.listener(|this, _, _, _| this.cancel())),
                            )
                        },
                        |el| {
                            el.child(
                                Button::new("run")
                                    .primary()
                                    .icon(Icon::new(I::CornerDownLeft))
                                    .label("执行")
                                    .on_click(cx.listener(|this, _, w, cx| this.run_input(w, cx))),
                            )
                        },
                    ),
            )
            .child(
                h_flex()
                    .gap_3()
                    .px_1()
                    .child(caption("Enter 执行").text_color(rgb(DIM)))
                    .child(caption("Shift + Enter 换行").text_color(rgb(DIM)))
                    .when(!compact, |el| {
                        el.child(caption("↑ ↓ 历史命令").text_color(rgb(DIM)))
                    })
                    .child(div().flex_1())
                    .child(
                        caption(
                            ws.completion
                                .as_ref()
                                .and_then(|c| c.hint())
                                .unwrap_or_else(|| "Tab 补全".to_owned()),
                        )
                        .text_color(rgb(DIM)),
                    ),
            );
        v_flex()
            .h_full()
            .flex_1()
            .min_w_0()
            .bg(rgb(BG))
            .child(toolbar)
            .child(transcript)
            .child(prompt)
    }

    fn welcome(&self, cx: &mut Context<Self>) -> Div {
        let examples = [
            (
                "生成密钥",
                "openssl genpkey -algorithm ML-DSA-65 -out /keys/server.key",
                I::KeyRound,
                GOLD,
            ),
            (
                "创建签名请求",
                "openssl req -new -key /keys/server.key -out /requests/server.csr -subj \"/C=CN/O=MyOrg/CN=www.example.com\"",
                I::FilePenLine,
                BLUE,
            ),
            (
                "验证 CSR",
                "openssl req -in /requests/server.csr -noout -verify -subject",
                I::ShieldCheck,
                PRIMARY,
            ),
        ];
        v_flex()
            .gap_3()
            .py_4()
            .px_1()
            .child(
                h_flex()
                    .gap_2()
                    .child(icon(I::Terminal, 20., PRIMARY))
                    .child(
                        div()
                            .child(altasci::OPENSSL_LABEL)
                            .text_size(px(18.))
                            .line_height(px(26.))
                            .font_weight(FontWeight::SEMIBOLD),
                    ),
            )
            .child(
                div()
                    .text_size(px(14.))
                    .text_color(rgb(MUTED))
                    .child("在保险库中运行 OpenSSL 和文件命令。输入 help 查看用法。"),
            )
            .child(
                h_flex()
                    .gap_2()
                    .children(["ML-DSA", "ML-KEM", "SLH-DSA"].map(|name| {
                        div()
                            .code_small()
                            .child(name)
                            .rounded(px(4.))
                            .bg(rgb(TINT))
                            .text_color(rgb(PRIMARY))
                            .px_2()
                            .py_0p5()
                    })),
            )
            .child(caption("快速开始  ·  点击示例填入命令").mt_5())
            .children(
                examples
                    .into_iter()
                    .enumerate()
                    .map(|(index, (label, cmd, name, color))| {
                        h_flex()
                            .id(("example", index))
                            .border_1()
                            .border_color(rgb(LINE))
                            .rounded(px(8.))
                            .cursor_pointer()
                            .bg(rgb(PANEL))
                            .px_3()
                            .py_3()
                            .gap_3()
                            .hover(|style| style.bg(rgb(HOVER)).border_color(rgb(INPUT_BORDER)))
                            .child(icon(name, 19., color))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap_1()
                                    .child(label)
                                    .child(mono(cmd).truncate().text_color(rgb(MUTED))),
                            )
                            .child(icon(I::ArrowDownLeft, 15., DIM))
                            .on_click(cx.listener(move |this, _, w, cx| {
                                this.insert_command(cmd.into(), w, cx)
                            }))
                    }),
            )
    }

    fn record(&self, index: usize, entry: &Record, cx: &mut Context<Self>) -> AnyElement {
        let (name, color, label) = match entry.status {
            Status::Done(elapsed) => (I::Check, PRIMARY, format!("{} ms", elapsed.as_millis())),
            Status::Error => (I::CircleAlert, RED, "未完成".into()),
            Status::Running => (I::Clock, GOLD, "执行中".into()),
        };
        let body = &entry.body;
        v_flex()
            .id(("log", index))
            .w_full()
            .flex_shrink_0()
            .py_3()
            .gap_2()
            .border_b_1()
            .border_color(rgb(LINE))
            .child(
                h_flex()
                    .gap_1p5()
                    .child(icon(name, 15., color))
                    .child(
                        mono(entry.cwd.clone())
                            .text_color(rgb(PRIMARY))
                            .truncate()
                            .max_w(px(180.)),
                    )
                    .child(div().flex_1())
                    .child(caption(label).text_color(rgb(DIM)))
                    .when(entry.replay, |el| {
                        el.child(
                            tool(("replay", index), I::CornerDownLeft, "填回输入框").on_click(
                                cx.listener(move |this, _, w, cx| {
                                    let line = this.ws().log[index].command.clone();
                                    this.insert_command(line, w, cx);
                                }),
                            ),
                        )
                    })
                    .when(!body.is_empty(), |el| {
                        el.child(
                            tool(("copy-output", index), I::Copy, "复制输出到系统剪贴板").on_click(
                                cx.listener(move |this, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        this.ws().log[index].body.clone(),
                                    ));
                                }),
                            ),
                        )
                    }),
            )
            .child(
                Label::new(entry.command.clone())
                    .id(("command", index))
                    .code_text()
                    .text_color(rgb(TEXT))
                    .selectable(true),
            )
            .when(!body.is_empty(), |el| {
                el.child(
                    Label::new(body.clone())
                        .id(("body", index))
                        .code_text()
                        .text_color(rgb(if matches!(entry.status, Status::Error) {
                            RED
                        } else {
                            BODY
                        }))
                        .selectable(true),
                )
            })
            .into_any_element()
    }
}
