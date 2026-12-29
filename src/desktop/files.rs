use super::*;
use std::collections::{BTreeMap, HashSet};
use vfs::Entry;

fn visible_entries<'a>(
    entries: &'a [Entry],
    expanded: &HashSet<String>,
) -> Vec<(&'a Entry, usize)> {
    let mut children = BTreeMap::<&str, Vec<&Entry>>::new();
    let mut stack = Vec::new();
    for entry in entries {
        if entry.path == "/" {
            stack.push((entry, 0));
        } else {
            children
                .entry(vfs::parent(&entry.path))
                .or_default()
                .push(entry);
        }
    }
    let mut result = vec![];
    while let Some((entry, depth)) = stack.pop() {
        result.push((entry, depth));
        if entry.directory
            && expanded.contains(&entry.path)
            && let Some(mut nodes) = children.remove(entry.path.as_str())
        {
            nodes.sort_by_key(|node| !node.directory);
            stack.extend(nodes.into_iter().rev().map(|node| (node, depth + 1)));
        }
    }
    result
}

fn file_icon(entry: &Entry, opened: bool) -> (I, u32) {
    if entry.path == "/" {
        return (I::HardDrive, PRIMARY);
    }
    if entry.directory {
        return (if opened { I::FolderOpen } else { I::Folder }, BLUE);
    }
    if entry.name() == "public.key" {
        return (I::FileKey, PRIMARY);
    }
    if entry.link.is_some() {
        return (I::Link, VIOLET);
    }
    match entry
        .name()
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .unwrap_or_default()
    {
        "key" | "hex" | "p8" | "p12" | "pfx" => (I::FileKey, GOLD),
        "crt" | "cer" | "pem" => (I::FileBadge, PRIMARY),
        "csr" => (I::FilePenLine, VIOLET),
        "bin" | "der" | "sig" => (I::Binary, MUTED),
        "cnf" | "conf" => (I::FileCode, MUTED),
        _ => (I::FileText, MUTED),
    }
}

impl View {
    fn attach_path(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ws = self.ws();
        let mut text = ws.command.read(cx).value().to_string();
        if !text.is_empty() && !text.ends_with(char::is_whitespace) {
            text.push(' ');
        }
        text.push_str(&syntax::quote(&ws.selected));
        self.insert_command(text, window, cx);
    }

    pub(super) fn files_panel(&self, compact: bool, cx: &mut Context<Self>) -> Div {
        let ws = self.ws();
        let busy = self.busy.is_some();
        let selected = ws.selected_entry().unwrap();
        let toolbar = h_flex()
            .px_3()
            .h(px(49.))
            .flex_shrink_0()
            .gap_1()
            .border_b_1()
            .border_color(rgb(LINE))
            .child(heading("虚拟文件", I::FolderTree))
            .child(div().flex_1())
            .child(
                tool("new-file", I::FilePlus, "新建文本文件")
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, w, cx| this.text_file(false, w, cx))),
            )
            .child(
                tool("new-dir", I::FolderPlus, "新建文件夹")
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, w, cx| this.new_directory(w, cx))),
            );
        let transfer = h_flex()
            .px_3()
            .py_3()
            .gap_2()
            .flex_shrink_0()
            .child(
                Button::new("import")
                    .icon(Icon::new(I::Upload))
                    .label("导入")
                    .h(px(30.))
                    .flex_1()
                    .tooltip("从本机导入文件")
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, w, cx| this.transfer(true, w, cx))),
            )
            .child(
                Button::new("export")
                    .icon(Icon::new(I::Download))
                    .label("导出")
                    .h(px(30.))
                    .flex_1()
                    .tooltip("将选中的文件导出到本机")
                    .disabled(busy || selected.directory)
                    .on_click(cx.listener(|this, _, w, cx| this.transfer(false, w, cx))),
            );
        let tree = v_flex()
            .flex_1()
            .min_h_0()
            .p_2()
            .gap_0p5()
            .children(
                visible_entries(&ws.entries, &ws.expanded)
                    .into_iter()
                    .enumerate()
                    .map(|(idx, (e, depth))| {
                        let open = ws.expanded.contains(&e.path);
                        let active = ws.selected == e.path;
                        let (image, color) = file_icon(e, open);
                        let path = e.path.clone();
                        let dir = e.directory;
                        h_flex()
                            .id(("path", idx))
                            .w_full()
                            .h(px(32.))
                            .flex_shrink_0()
                            .rounded(px(5.))
                            .pl(px(7. + depth.min(6) as f32 * 14.))
                            .pr_2()
                            .gap_1p5()
                            .cursor_pointer()
                            .when_else(
                                active,
                                |el| el.bg(rgb(TINT)).text_color(rgb(PRIMARY)),
                                |el| el.hover(|s| s.bg(rgb(HOVER))).text_color(rgb(BODY)),
                            )
                            .when_else(
                                dir,
                                |el| {
                                    el.child(icon(
                                        if open {
                                            I::ChevronDown
                                        } else {
                                            I::ChevronRight
                                        },
                                        12.,
                                        MUTED,
                                    ))
                                },
                                |el| el.child(div().w(px(12.))),
                            )
                            .child(icon(image, 16., color))
                            .child(mono(e.name().to_owned()).truncate())
                            .when(ws.cwd == e.path && e.path != "/", |el| {
                                el.child(dot(PRIMARY))
                            })
                            .on_click(cx.listener(move |this, event: &ClickEvent, w, cx| {
                                let ws = this.ws_mut();
                                ws.selected = path.clone();
                                if event.click_count() == 2 {
                                    if dir {
                                        this.submit(format!("cd {}", syntax::quote(&path)), w, cx);
                                    } else {
                                        this.attach_path(w, cx);
                                    }
                                } else if dir && !ws.expanded.remove(&path) {
                                    ws.expanded.insert(path.clone());
                                }
                                cx.notify();
                            }))
                    }),
            )
            .overflow_y_scrollbar()
            .id("virtual-tree");
        let details = v_flex()
            .flex_shrink_0()
            .p_3()
            .gap_2()
            .border_t_1()
            .border_color(rgb(LINE))
            .child(
                h_flex()
                    .gap_1p5()
                    .child(mono(selected.path.clone()).truncate().flex_1())
                    .when(selected.path != "/", |el| {
                        el.child(
                            tool("delete-file", I::Trash, "删除所选项")
                                .disabled(busy)
                                .on_click(cx.listener(|this, _, w, cx| this.delete_entry(w, cx))),
                        )
                    }),
            )
            .when_else(
                selected.directory,
                |el| {
                    let cwd = ws.cwd == selected.path;
                    el.child(caption(if cwd {
                        "当前工作目录"
                    } else {
                        "双击目录进入"
                    }))
                    .child(
                        Button::new("cd")
                            .w_full()
                            .label("进入目录")
                            .disabled(cwd || busy)
                            .on_click(cx.listener(|this, _, w, cx| {
                                this.submit(
                                    format!("cd {}", syntax::quote(&this.ws().selected)),
                                    w,
                                    cx,
                                )
                            })),
                    )
                },
                |el| {
                    el.child(
                        caption(match &selected.link {
                            Some(name) => format!("链接到 {name}"),
                            None => format!("{}  ·  双击插入路径", size_label(selected.size)),
                        })
                        .truncate(),
                    )
                    .child(
                        h_flex()
                            .gap_1p5()
                            .child(
                                Button::new("paste-path")
                                    .flex_1()
                                    .label("插入路径")
                                    .disabled(busy)
                                    .on_click(
                                        cx.listener(|this, _, w, cx| this.attach_path(w, cx)),
                                    ),
                            )
                            .child(
                                tool("read-file", I::Eye, "在控制台显示文件内容")
                                    .disabled(busy)
                                    .on_click(cx.listener(|this, _, w, cx| {
                                        this.submit(
                                            format!("cat {}", syntax::quote(&this.ws().selected)),
                                            w,
                                            cx,
                                        )
                                    })),
                            )
                            .child(
                                tool("edit-file", I::Pencil, "编辑文本文件")
                                    .disabled(busy || selected.link.is_some())
                                    .on_click(
                                        cx.listener(|this, _, w, cx| this.text_file(true, w, cx)),
                                    ),
                            ),
                    )
                },
            );
        v_flex()
            .h_full()
            .flex_shrink_0()
            .w(px(if compact { 206. } else { 244. }))
            .bg(rgb(PANEL))
            .border_r_1()
            .border_color(rgb(LINE))
            .child(toolbar)
            .child(transfer)
            .child(tree)
            .child(details)
    }
}
