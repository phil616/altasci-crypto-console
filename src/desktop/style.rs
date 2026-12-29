use super::typography::*;
use gpui_kit::{
    assets::IconName as I,
    component::{
        Icon, Sizable, Theme, ThemeRegistry,
        button::{Button, ButtonVariants},
        h_flex,
        input::{InputState, Position, TextareaState},
        v_flex,
    },
    *,
};

pub const BG: u32 = 0xffffff;
pub const PANEL: u32 = 0xf7f9fc;
pub const INSET: u32 = 0xeff3f8;
pub const HOVER: u32 = 0xe8eff6;
pub const LINE: u32 = 0xdce4ec;
pub const INPUT_BORDER: u32 = 0xc1ceda;
pub const SCRIM: u32 = 0x22374c42;
pub const TEXT: u32 = 0x18263a;
pub const BODY: u32 = 0x34465e;
pub const MUTED: u32 = 0x4b6078;
pub const DIM: u32 = 0x596c82;
pub const PRIMARY: u32 = 0x087565;
pub const TINT: u32 = 0xddf4ee;
pub const PROMPT_BORDER: u32 = 0x89bdb3;
pub const CODE: u32 = 0x195a55;
pub const BLUE: u32 = 0x285fb4;
pub const VIOLET: u32 = 0x7049af;
pub const GOLD: u32 = 0x955600;
pub const RED: u32 = 0xba3041;

pub fn init_components(cx: &mut App) {
    // GPUI Kit probes its default monospace family during init. Supply our
    // own faces first, even on desktops without a system font collection.
    let mut initial = Theme::default();
    initial.font_family = interface_family(&cx.text_system().all_font_names()).into();
    initial.mono_font_family = MONO.into();
    cx.set_global(initial);
    gpui_kit::init(cx);
    gpui_kit::component::set_locale("zh-CN");

    let registry = ThemeRegistry::global(cx);
    let light = registry.default_light_theme().clone();
    let dark = registry.default_dark_theme().clone();
    Theme::update(cx, |theme| {
        theme.dark_theme = dark;
        theme.apply_config(&light);
        theme.font_size = px(15.);
        theme.mono_font_size = px(CODE_PX);
        theme.radius = px(6.);
        theme.radius_lg = px(10.);
        theme.shadow = false;
        let colors = &mut theme.colors;
        colors.background = rgb(BG).into();
        colors.foreground = rgb(TEXT).into();
        colors.primary = rgb(PRIMARY).into();
        colors.primary_hover = rgb(0x066557).into();
        colors.primary_active = rgb(0x045346).into();
        colors.primary_foreground = rgb(BG).into();
        colors.button_primary = colors.primary;
        colors.button_primary_foreground = colors.primary_foreground;
        colors.button_primary_hover = colors.primary_hover;
        colors.button_primary_active = colors.primary_active;
        colors.danger = rgb(RED).into();
        colors.danger_hover = rgb(0xa22637).into();
        colors.danger_active = rgb(0x891d2d).into();
        colors.danger_foreground = colors.background;
        colors.button_danger = colors.danger;
        colors.button_danger_hover = colors.danger_hover;
        colors.button_danger_active = colors.danger_active;
        colors.button_danger_foreground = colors.danger_foreground;
        colors.button = colors.background;
        colors.button_hover = rgb(HOVER).into();
        colors.button_active = rgb(LINE).into();
        colors.button_foreground = colors.foreground;
        colors.secondary = rgb(INSET).into();
        colors.secondary_hover = colors.button_hover;
        colors.secondary_active = colors.button_active;
        colors.secondary_foreground = colors.foreground;
        colors.border = rgb(LINE).into();
        colors.input = rgb(INPUT_BORDER).into();
        colors.muted = rgb(INSET).into();
        colors.muted_foreground = rgb(MUTED).into();
        colors.accent = rgb(HOVER).into();
        colors.accent_foreground = colors.foreground;
        colors.popover = colors.background;
        colors.popover_foreground = colors.foreground;
        colors.ring = rgb(0x139380).into();
        colors.caret = colors.primary;
        colors.selection = rgba(0x23ba9c44).into();
    });
}

pub fn icon(name: I, size: f32, color: u32) -> Icon {
    Icon::new(name)
        .size(px(size))
        .text_color(rgb(color))
        .flex_shrink_0()
}

pub fn tool(id: impl Into<ElementId>, name: I, label: &'static str) -> Button {
    Button::new(id)
        .icon(Icon::new(name))
        .ghost()
        .small()
        .tooltip(label)
}

pub fn caption(label: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(12.))
        .line_height(px(18.))
        .text_color(rgb(MUTED))
        .child(label.into())
}

pub fn logo() -> Div {
    h_flex()
        .gap_2p5()
        .child(
            Icon::default()
                .data(include_bytes!("../../native/mark.svg"))
                .size(px(29.))
                .text_color(rgb(PRIMARY)),
        )
        .child(
            div()
                .font_weight(FontWeight::SEMIBOLD)
                .text_size(px(18.))
                .line_height(px(26.))
                .child(altasci::APP_NAME),
        )
}

pub fn heading(title: &'static str, image: I) -> Div {
    h_flex()
        .gap_2()
        .font_weight(FontWeight::SEMIBOLD)
        .text_size(px(15.))
        .line_height(px(22.))
        .child(icon(image, 16., MUTED))
        .child(title)
}

pub fn dot(color: u32) -> Div {
    div()
        .size(px(7.))
        .bg(rgb(color))
        .rounded_full()
        .flex_shrink_0()
}

pub fn mono(value: impl Into<SharedString>) -> Div {
    div().code_text().child(value.into())
}

pub fn labeled(label: impl Into<SharedString>, field: impl IntoElement) -> Div {
    v_flex()
        .gap_1p5()
        .w_full()
        .child(caption(label))
        .child(field)
}

pub fn value(input: &Entity<InputState>, cx: &App) -> String {
    input.read(cx).value().to_string()
}

pub fn focus(input: &Entity<InputState>, window: &mut Window, cx: &mut App) {
    input.update(cx, |input, cx| input.focus(window, cx));
}

pub fn set(input: &Entity<InputState>, text: impl Into<String>, window: &mut Window, cx: &mut App) {
    input.update(cx, |input, cx| input.set_value(text.into(), window, cx));
}

pub fn fill_command(
    input: &Entity<TextareaState>,
    text: String,
    window: &mut Window,
    cx: &mut App,
) {
    let last = text.rsplit('\n').next().unwrap_or_default();
    let pos = Position::new(
        text.matches('\n').count() as u32,
        last.encode_utf16().count() as u32,
    );
    input.update(cx, |input, cx| {
        input.set_value(text, window, cx);
        input.set_cursor_position(pos, window, cx);
    });
}

pub fn size_label(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.)
    } else {
        format!("{:.1} MiB", bytes as f64 / 1048576.)
    }
}
