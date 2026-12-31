//! The Linux desktop portal can reject a non-dumpable process because it cannot
//! inspect /proc/<pid>/root. Browse locally without relaxing the vault process's
//! protections or starting an external program.
use super::*;
use std::{env, fs, io, ops::Range, path::Path};

struct Entry {
    name: String,
    directory: bool,
}

impl Entry {
    fn sort_key(&self) -> (bool, bool, &str) {
        (self.name.starts_with('.'), !self.directory, &self.name)
    }
}

#[derive(Clone, Copy)]
enum Mode {
    OpenVault,
    CreateVault,
    Import,
    Export,
}

#[derive(Debug, PartialEq)]
enum Choice {
    Directory,
    Existing,
    New,
}

impl Mode {
    fn vault(self) -> bool {
        matches!(self, Self::OpenVault | Self::CreateVault)
    }

    fn resolve(self, name: &str, entries: &[Entry]) -> Result<Choice, &'static str> {
        if name.is_empty() || matches!(name, "." | "..") || name.contains(['/', '\0', '\n', '\r']) {
            return Err("请输入当前目录下的文件名");
        }
        match entries.iter().find(|e| e.name == name) {
            Some(e) if e.directory => Ok(Choice::Directory),
            Some(_) if matches!(self, Self::Export) => Err("目标文件已存在，请更换文件名"),
            Some(_) => Ok(Choice::Existing),
            None if matches!(self, Self::OpenVault | Self::Import) => Err("请选择已有文件"),
            None => Ok(Choice::New),
        }
    }
}

fn home() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn starting_location(current: &str, suggested: Option<&str>) -> (PathBuf, String) {
    let default = suggested.unwrap_or_default();
    if current.is_empty() {
        return (home(), default.into());
    }
    let Ok(path) = std::path::absolute(current) else {
        return (home(), default.into());
    };
    let Some((parent, name)) = path.parent().zip(path.file_name()) else {
        return (path, default.into());
    };
    if current.ends_with('/') {
        return (path, default.into());
    }
    (parent.to_owned(), name.to_str().unwrap_or(default).into())
}

fn read_directory(dir: &Path, mode: Mode) -> io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        // Never put a lossy or multi-line path into a single-line editor.
        if name.contains(['\n', '\r']) {
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let directory = kind.is_dir() || (kind.is_symlink() && entry.path().is_dir());
        // Keep custom vault names selectable, but omit the companion lock files.
        if directory || (kind.is_file() && !(mode.vault() && name.ends_with(".ascvault.lock"))) {
            entries.push(Entry { name, directory });
        }
    }
    entries.sort_unstable_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    Ok(entries)
}

struct Selection {
    path: String,
    existing: bool,
}

struct Picker {
    directory: PathBuf,
    entries: Vec<Entry>,
    name: Entity<InputState>,
    mode: Mode,
    error: &'static str,
    directory_error: Option<String>,
    loading: Option<Task<()>>,
    scroll: UniformListScrollHandle,
}

impl EventEmitter<Selection> for Picker {}

impl Picker {
    fn navigate(&mut self, dir: PathBuf, cx: &mut Context<Self>) {
        self.directory = dir.clone();
        self.entries.clear();
        self.error = "";
        self.directory_error = None;
        self.scroll = UniformListScrollHandle::new();
        let mode = self.mode;
        let read = cx.background_spawn(async move { read_directory(&dir, mode) });
        // Replacing the task cancels the previous directory's pending update.
        self.loading = Some(cx.spawn(async move |picker, cx| {
            let result = read.await;
            let _ = picker.update(cx, |this, cx| {
                this.loading = None;
                match result {
                    Ok(entries) => this.entries = entries,
                    Err(e) => this.directory_error = Some(format!("无法读取目录：{e}")),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn accept(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.loading.is_some() || self.directory_error.is_some() {
            return;
        }
        let name = value(&self.name, cx);
        match self.mode.resolve(&name, &self.entries) {
            Ok(Choice::Directory) => {
                self.navigate(self.directory.join(name), cx);
                set(&self.name, "", window, cx);
            }
            Ok(choice) => match self.directory.join(name).into_os_string().into_string() {
                Ok(path) => {
                    window.close_dialog(cx);
                    cx.emit(Selection {
                        path,
                        existing: choice == Choice::Existing,
                    });
                }
                Err(_) => self.error = "文件路径必须为 UTF-8",
            },
            Err(error) => self.error = error,
        }
        cx.notify();
    }

    fn rows(&self, range: Range<usize>, cx: &mut Context<Self>) -> Vec<Stateful<Div>> {
        let selected = value(&self.name, cx);
        range
            .map(|i| {
                let entry = &self.entries[i];
                let name = entry.name.clone();
                let directory = entry.directory;
                let (image, color) = if directory {
                    (I::Folder, BLUE)
                } else if name.ends_with(".ascvault") {
                    (I::FileLock, PRIMARY)
                } else {
                    (I::FileText, MUTED)
                };
                let active = !directory && name == selected;
                h_flex()
                    .id(("local-file", i))
                    .w_full()
                    .h(px(32.))
                    .px_2()
                    .gap_2()
                    .cursor_pointer()
                    .when_else(
                        active,
                        |row| row.bg(rgb(TINT)).text_color(rgb(PRIMARY)),
                        |row| row.hover(|s| s.bg(rgb(HOVER))),
                    )
                    .child(icon(image, 16., color))
                    .child(
                        mono(name.clone())
                            .truncate()
                            .text_ellipsis_middle()
                            .flex_1(),
                    )
                    .when(directory, |row| {
                        row.child(icon(I::ChevronRight, 14., MUTED))
                    })
                    .on_click(cx.listener(move |this, event: &ClickEvent, w, cx| {
                        if directory {
                            if event.click_count() == 1 {
                                this.navigate(this.directory.join(&name), cx);
                            }
                        } else {
                            set(&this.name, &name, w, cx);
                            this.error = "";
                            if active && event.click_count() == 2 {
                                this.accept(w, cx);
                            }
                            cx.notify();
                        }
                    }))
            })
            .collect()
    }
}

impl Render for Picker {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let name = value(&self.name, cx);
        let confirm = match (self.mode, self.mode.resolve(&name, &self.entries)) {
            (_, Ok(Choice::Directory)) => "进入目录",
            (Mode::CreateVault, Ok(Choice::Existing)) => "打开已有保险库",
            (Mode::OpenVault | Mode::Import, _) => "选择文件",
            _ => "选择位置",
        };
        let list = div()
            .relative()
            .h(px(288.))
            .rounded(px(6.))
            .border_1()
            .border_color(rgb(LINE))
            .overflow_hidden()
            .when_else(
                self.entries.is_empty(),
                |list| {
                    let message = if self.loading.is_some() {
                        "正在读取目录…".into()
                    } else {
                        self.directory_error
                            .clone()
                            .unwrap_or_else(|| "目录为空".into())
                    };
                    list.flex()
                        .items_center()
                        .justify_center()
                        .child(caption(message))
                },
                |list| {
                    list.child(
                        uniform_list(
                            "local-entries",
                            self.entries.len(),
                            cx.processor(|this, range, _, cx| this.rows(range, cx)),
                        )
                        .size_full()
                        .track_scroll(&self.scroll),
                    )
                    .vertical_scrollbar(&self.scroll)
                },
            );
        v_flex()
            .gap_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        tool("parent", I::ArrowUp, "上一级")
                            .disabled(self.directory.parent().is_none())
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(parent) = this.directory.parent() {
                                    this.navigate(parent.to_owned(), cx);
                                }
                            })),
                    )
                    .child(
                        tool("home", I::House, "主目录")
                            .on_click(cx.listener(|this, _, _, cx| this.navigate(home(), cx))),
                    )
                    .child(
                        mono(self.directory.display().to_string())
                            .truncate()
                            .text_ellipsis_start()
                            .flex_1(),
                    )
                    .child(tool("refresh", I::RefreshCw, "刷新").on_click(
                        cx.listener(|this, _, _, cx| this.navigate(this.directory.clone(), cx)),
                    )),
            )
            .child(list)
            .child(
                h_flex().gap_2().child("文件名").child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&self.name).code_field().aria_label("文件名")),
                ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(caption(self.error).text_color(rgb(RED)).flex_1())
                    .child(
                        Button::new("cancel-pick")
                            .label("取消")
                            .on_click(|_, w, cx| w.close_dialog(cx)),
                    )
                    .child(
                        Button::new("accept-pick")
                            .primary()
                            .label(confirm)
                            .disabled(
                                self.loading.is_some()
                                    || self.directory_error.is_some()
                                    || name.is_empty(),
                            )
                            .on_click(cx.listener(|this, _, w, cx| this.accept(w, cx))),
                    ),
            )
    }
}

impl View {
    pub(super) fn pick_file(
        &self,
        suggested: Option<&str>,
        field: Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (directory, name) = starting_location(&value(&field, cx), suggested);
        let (title, mode) = match (field == self.login.path, suggested.is_some()) {
            (true, true) => ("选择保险库位置", Mode::CreateVault),
            (true, false) => ("打开已有保险库", Mode::OpenVault),
            (false, true) => ("选择导出位置", Mode::Export),
            (false, false) => ("选择导入文件", Mode::Import),
        };
        let name = cx.new(|cx| InputState::new(window, cx).default_value(name));
        let picker = cx.new(|cx: &mut Context<Picker>| {
            cx.subscribe(&name, |this, _, event, cx| {
                if matches!(event, InputEvent::Change) {
                    this.error = "";
                    cx.notify();
                }
            })
            .detach();
            let mut picker = Picker {
                directory: PathBuf::new(),
                entries: vec![],
                name: name.clone(),
                mode,
                error: "",
                directory_error: None,
                loading: None,
                scroll: UniformListScrollHandle::new(),
            };
            picker.navigate(directory, cx);
            picker
        });
        cx.subscribe_in(&picker, window, move |this, _, selection, w, cx| {
            field.update(cx, |input, cx| {
                input.set_value(selection.path.clone(), w, cx);
                // The editor clamps this to the end, keeping the file name visible.
                input.set_scroll_offset(point(Pixels::MIN, px(0.)), cx);
            });
            if mode.vault() {
                if this.login.create && selection.existing {
                    this.login.create = false;
                    this.login.reset(w, cx);
                }
                this.login.error.clear();
                focus(&this.login.password, w, cx);
            } else if let Some(form) = &mut this.dialog {
                form.error.clear();
                focus(&field, w, cx);
            }
            cx.notify();
        })
        .detach();
        window.open_dialog(cx, move |dialog, _, _| {
            let confirm = picker.clone();
            dialog
                .title(title)
                .centered()
                .w(px(610.))
                .on_ok(move |_, w, cx| {
                    // Enter follows the same validation and close path as a click.
                    confirm.update(cx, |picker, cx| picker.accept(w, cx));
                    false
                })
                .child(picker.clone())
        });
        focus(&name, window, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::{Choice, Mode, home, read_directory, starting_location};
    use std::{fs, io, os::unix::fs::symlink, path::PathBuf};

    #[test]
    fn picker_starts_at_the_current_path_and_preserves_the_name() {
        let file = "存档 目录/测试 1.ascvault";
        let (dir, name) = starting_location(file, Some("default.ascvault"));
        assert_eq!(dir.join(name), std::path::absolute(file).unwrap());
        assert_eq!(
            starting_location("/", Some("new.ascvault")),
            (PathBuf::from("/"), "new.ascvault".into())
        );
        assert_eq!(starting_location("", None), (home(), String::new()));
    }

    #[test]
    fn browsing_distinguishes_open_create_and_export_without_writing() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        fs::create_dir(dir.join("目录"))?;
        let file = "测试 1.ascvault";
        fs::write(dir.join(file), b"unchanged")?;
        symlink(file, dir.join("link"))?;
        fs::write(dir.join("two\nlines"), b"")?;
        fs::write(dir.join("测试 1.ascvault.lock"), b"")?;
        let entries = read_directory(dir, Mode::OpenVault)?;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "目录");
        assert_eq!(read_directory(dir, Mode::Import)?.len(), 3);
        for mode in [
            Mode::OpenVault,
            Mode::CreateVault,
            Mode::Import,
            Mode::Export,
        ] {
            assert_eq!(mode.resolve("目录", &entries), Ok(Choice::Directory));
            for name in ["", ".", "..", "../another", "/outside", "two\nlines"] {
                assert!(mode.resolve(name, &entries).is_err());
            }
        }
        assert_eq!(
            Mode::OpenVault.resolve(file, &entries),
            Ok(Choice::Existing)
        );
        assert_eq!(
            Mode::CreateVault.resolve(file, &entries),
            Ok(Choice::Existing)
        );
        assert!(Mode::Export.resolve(file, &entries).is_err());
        let new = "新保险库.ascvault";
        assert!(Mode::OpenVault.resolve(new, &entries).is_err());
        assert_eq!(Mode::CreateVault.resolve(new, &entries), Ok(Choice::New));
        assert_eq!(Mode::Export.resolve(new, &entries), Ok(Choice::New));
        assert_eq!(fs::read(dir.join(file))?, b"unchanged");
        assert!(!dir.join(new).exists());
        Ok(())
    }
}
