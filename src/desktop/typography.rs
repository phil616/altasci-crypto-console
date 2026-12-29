//! Interface text and literal command text have different spacing rules.
use gpui_kit::{Font, FontFallbacks, FontFeatures, SharedString, Styled, TextSystem, font, px};
use std::{borrow::Cow, sync::LazyLock};

pub(super) const MONO: &str = "Sarasa Mono SC";
pub(super) const CODE_PX: f32 = 14.;
const UI: &str = "AltasCI UI SC";
const SMALL_PX: f32 = 12.;

// include_bytes! also accepts Git LFS pointers. Check the TrueType signature
// at compile time so a source archive cannot silently produce a broken GUI.
const fn ttf(bytes: &'static [u8]) -> &'static [u8] {
    assert!(
        matches!(bytes, [0, 1, 0, 0, ..]),
        "Invalid bundled font in native/fonts. Clone the repository and run 'git lfs pull'."
    );
    bytes
}

pub(super) fn register(system: &TextSystem) -> anyhow::Result<()> {
    const FONTS: [&[u8]; 3] = [
        ttf(include_bytes!("../../native/fonts/AltasCIUiSC-Regular.ttf")),
        ttf(include_bytes!(
            "../../native/fonts/AltasCIUiSC-SemiBold.ttf"
        )),
        ttf(include_bytes!(
            "../../native/fonts/SarasaMonoSC-Regular.ttf"
        )),
    ];
    system.add_fonts(FONTS.into_iter().map(Cow::Borrowed).collect())
}

pub(super) fn interface_family(installed: &[String]) -> &'static str {
    ["DengXian", "等线"]
        .into_iter()
        .find(|name| installed.iter().any(|s| s == name))
        .unwrap_or(UI)
}

fn features(tags: &[(&str, u32)]) -> FontFeatures {
    FontFeatures(
        tags.iter()
            .map(|&(tag, value)| (tag.to_owned(), value))
            .collect::<Vec<_>>()
            .into(),
    )
}

pub(super) fn interface_font(family: SharedString) -> Font {
    static FEATURES: LazyLock<FontFeatures> =
        LazyLock::new(|| features(&[("tnum", 1), ("palt", 0), ("halt", 0)]));
    // The UI faces are subsets. User-supplied names may contain less common
    // ideographs, for which the full SC programming face remains available.
    static FALLBACK: LazyLock<FontFallbacks> =
        LazyLock::new(|| FontFallbacks::from_fonts(vec![MONO.into()]));
    static DENG_FALLBACK: LazyLock<FontFallbacks> =
        LazyLock::new(|| FontFallbacks::from_fonts(vec![UI.into(), MONO.into()]));
    Font {
        features: FEATURES.clone(),
        fallbacks: Some(if family == UI {
            FALLBACK.clone()
        } else {
            DENG_FALLBACK.clone()
        }),
        ..font(family)
    }
}

fn code_font() -> Font {
    static FACE: LazyLock<Font> = LazyLock::new(|| Font {
        // Keep shell punctuation literal, including arrows, redirects and
        // consecutive dashes. Leave combining-mark positioning enabled.
        features: features(&[
            ("calt", 0),
            ("liga", 0),
            ("clig", 0),
            ("dlig", 0),
            ("kern", 0),
            ("palt", 0),
            ("halt", 0),
            ("zero", 1),
        ]),
        fallbacks: Some(FontFallbacks::default()),
        ..font(MONO)
    });
    FACE.clone()
}

// Apply these to the actual label/editor. GPUI components supply their own
// default line height, which would otherwise override the parent's settings.
pub(super) trait Typography: Styled + Sized {
    fn code_text(self) -> Self {
        self.font(code_font())
            .text_size(px(CODE_PX))
            .line_height(px(22.))
    }

    fn code_field(self) -> Self {
        self.code_text().line_height(px(20.))
    }

    fn code_small(self) -> Self {
        self.font(code_font())
            .text_size(px(SMALL_PX))
            .line_height(px(18.))
    }
}

impl<T: Styled> Typography for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_kit::{TextRun, WindowTextSystem, black, platform};

    #[test]
    fn interface_prefers_installed_dengxian() {
        assert_eq!(interface_family(&["DengXian".into()]), "DengXian");
        assert_eq!(interface_family(&["等线".into()]), "等线");
        assert_eq!(interface_family(&["Noto Sans".into()]), UI);
    }

    #[test]
    fn desktop_shaping_keeps_command_columns_and_caret_offsets() -> anyhow::Result<()> {
        let system = platform::headless().text_system();
        register(&system)?;
        let installed = system.all_font_names();
        for name in [UI, MONO] {
            assert!(installed.iter().any(|s| s == name), "missing {name}");
        }
        let text = WindowTextSystem::new(system);
        let shape_with = |s: &str, size: f32, font: Font| {
            let run = TextRun {
                font,
                len: s.len(),
                color: black(),
                background_color: None,
                underline: None,
                strikethrough: None,
            };
            text.shape_line(s.to_owned().into(), px(size), &[run], None)
        };
        let ui = interface_font(UI.into());
        let label = |s: &str| shape_with(s, CODE_PX, ui.clone());
        assert_eq!(label("1").width, label("8").width);
        // A supplementary ideograph absent from the UI subset must resolve
        // via the bundled SC face, not the host's default serif or .notdef.
        let rare = label("\u{20bb7}");
        assert_eq!(rare.width, px(CODE_PX));
        assert_ne!(rare.runs[0].glyphs[0].id.0, 0);
        let fallback = Font {
            features: ui.features.clone(),
            ..font(MONO)
        };
        assert_eq!(rare.runs[0].font_id, text.resolve_font(&fallback));

        let shape = |s: &str, size: f32| shape_with(s, size, code_font());
        let font_id = text.resolve_font(&code_font());
        for size in [SMALL_PX, CODE_PX] {
            let cell = px(size / 2.);
            for (prefix, cells) in [
                ("ABCDEF", 6),
                ("中国区", 6),
                ("，。！", 6),
                ("「中」", 6),
                ("中A：1", 6),
                ("汉字——", 8),
                ("ＡＢ１２", 8),
                ("你好/123.中文", 13),
                ("'a'/.-", 6),
                ("（），、；", 10),
                ("【】！？《》", 12),
                ("密钥/证书.pem", 13),
                ("A\t", 4),
                ("中\t", 4),
                ("e\u{301}", 1),
            ] {
                let line = shape(&format!("{prefix}|"), size);
                let x = cell * cells as f32;
                assert_eq!(line.x_for_index(prefix.len()), x, "{prefix:?}");
                assert_eq!(line.index_for_x(x), Some(prefix.len()), "{prefix:?}");
                assert_eq!(line.width, x + cell, "{prefix:?}");
                assert!(line.runs.iter().all(|r| r.font_id == font_id), "{prefix:?}");
            }
            let literal = "--key -> => != == >= && >> 00 O0 1Il | / \\";
            let line = shape(literal, size);
            for (i, c) in literal.char_indices() {
                let single = shape(&c.to_string(), size);
                assert_eq!(line.x_for_index(i), cell * i as f32);
                assert_eq!(
                    line.runs[0].glyphs[i].id, single.runs[0].glyphs[0].id,
                    "{i}:{c}"
                );
            }
        }
        Ok(())
    }
}
