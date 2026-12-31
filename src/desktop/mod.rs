mod files;
mod forms;
mod library;
mod login;
mod picker;
mod style;
mod terminal;
mod typography;
mod workspace;

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use altasci::{
    console::Console,
    engine::{Control, Output},
    syntax, templates,
    vault::Vault,
    vfs,
};
use forms::Dialog;
use gpui_kit::{
    assets::IconName as I,
    component::{
        Disableable, Icon, Sizable, WindowExt,
        button::{Button, ButtonVariants},
        h_flex,
        input::{Input, InputEvent, InputState, Textarea, TextareaState},
        label::Label,
        scroll::ScrollableElement,
        v_flex,
    },
    prelude::FluentBuilder,
    *,
};
use login::Login;
use style::*;
use typography::*;
use workspace::Workspace;
use zeroize::Zeroizing;

pub fn launch(path: PathBuf) -> anyhow::Result<()> {
    let app = gpui_kit::application().with_assets(gpui_kit::assets::AllAssets);
    register(&app.text_system())?;
    app.run(move |cx| {
        init_components(cx);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        let bounds = Bounds::centered(None, size(px(1280.), px(816.)), cx);
        let task = gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(940.), px(620.))),
                app_id: Some("io.altasci.CryptoConsole".into()),
                ..Default::default()
            },
            cx,
            move |window, cx| {
                window.set_window_title(altasci::APP_NAME);
                cx.new(|cx| View::new(path, window, cx))
            },
        );
        cx.spawn(async move |cx| {
            if let Err(e) = task.await {
                eprintln!("无法打开桌面窗口 {e:#}");
                cx.update(|cx| cx.quit());
            }
        })
        .detach();
        cx.activate(true);
    });
    Ok(())
}

struct View {
    ui_font: Font,
    login: Login,
    workspace: Option<Workspace>,
    dialog: Option<Dialog>,
    busy: Option<Arc<AtomicBool>>,
    last_activity: Instant,
    generation: u64,
}

impl Drop for View {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl View {
    fn new(path: PathBuf, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let login = Login::new(path, window, cx);
        // GPUI text widgets consume arrow and navigation actions before
        // capture_key_down fires. Only intercept console shortcuts.
        let own_window = window.window_handle();
        let listener = cx.listener(Self::keyboard);
        cx.intercept_keystrokes(move |event, window, cx| {
            if window.window_handle() == own_window {
                listener(event, window, cx);
            }
        })
        .detach();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(5)).await;
                if view
                    .update_in(cx, |this, window, cx| {
                        if this.workspace.is_some()
                            && this.last_activity.elapsed() >= Duration::from_secs(900)
                        {
                            this.lock(window, cx);
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
        Self {
            ui_font: interface_font(gpui_kit::component::Theme::global(cx).font_family.clone()),
            login,
            workspace: None,
            dialog: None,
            busy: None,
            last_activity: Instant::now(),
            generation: 0,
        }
    }

    fn cancel(&self) {
        if let Some(busy) = &self.busy {
            busy.store(true, Ordering::Relaxed);
        }
    }

    fn lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.cancel();
        window.close_all_dialogs(cx);
        self.generation += 1;
        self.dialog = None;
        self.workspace = None;
        self.busy = None;
        self.login.create = false;
        self.login.error.clear();
        self.login.reset(window, cx);
        focus(&self.login.password, window, cx);
        cx.notify();
    }

    fn field(
        window: &mut Window,
        cx: &mut Context<Self>,
        hint: &'static str,
        default: impl Into<SharedString>,
        masked: bool,
    ) -> Entity<InputState> {
        let edit = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(hint)
                .default_value(default)
                .masked(masked)
        });
        cx.subscribe_in(&edit, window, |this, edit, event, window, cx| {
            this.last_activity = Instant::now();
            match event {
                InputEvent::PressEnter { .. } => {
                    if this.dialog.is_some() {
                        this.dialog_enter(edit, window, cx);
                    } else if this.workspace.is_none() {
                        if this.login.path == *edit {
                            focus(&this.login.password, window, cx);
                        } else if this.login.create && this.login.password == *edit {
                            focus(&this.login.confirm, window, cx);
                        } else {
                            this.authenticate(window, cx);
                        }
                    } else {
                        this.fill_template(window, cx);
                    }
                }
                InputEvent::Change => {
                    if let Some(dialog) = this.dialog.as_mut() {
                        dialog.error.clear();
                    } else if let Some(ws) = this.workspace.as_mut() {
                        ws.library.error.clear();
                    }
                    cx.notify();
                }
                _ => (),
            }
        })
        .detach();
        edit
    }

    fn keyboard(&mut self, event: &KeystrokeEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.last_activity = Instant::now();
        let key = &event.keystroke;
        if key.modifiers.control
            && key.modifiers.shift
            && key.key == "l"
            && self.workspace.is_some()
        {
            self.lock(window, cx);
        } else if window.has_active_dialog(cx) {
            // Let the file picker handle keys, including Escape, before the transfer form.
            return;
        } else if self.dialog.is_some() {
            if key.key != "escape" {
                return;
            }
            self.dismiss_dialog(window, cx);
        } else if self.workspace.is_some() {
            if !self.workspace_keyboard(event, window, cx) {
                return;
            }
        } else {
            return;
        }
        window.prevent_default();
        cx.stop_propagation();
    }
}

impl Render for View {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let screen = if self.workspace.is_some() {
            self.workspace_view(window, cx)
        } else {
            self.login_view(window, cx)
        };
        div()
            .relative()
            .size_full()
            .overflow_hidden()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .font(self.ui_font.clone())
            .text_size(px(14.))
            .line_height(px(21.))
            .capture_any_mouse_down(
                cx.listener(|this, _, _, _| this.last_activity = Instant::now()),
            )
            .on_scroll(cx.listener(|this, _, _, _| this.last_activity = Instant::now()))
            .child(screen)
            .when(self.dialog.is_some(), |el| {
                el.child(self.dialog_view(window, cx))
            })
    }
}
