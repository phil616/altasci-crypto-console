use super::*;
use anyhow::{Result, ensure};
use std::collections::BTreeMap;
use templates::Template;

pub(super) struct Library {
    pub(super) items: Vec<Template>,
    pub selected: Template,
    fields: Vec<(String, Entity<InputState>)>,
    picker: bool,
    pub(super) error: String,
}

fn title(template: &Template) -> &str {
    if !template.builtin {
        return &template.name;
    }
    let name = template.name.as_str();
    match name {
        "csr" => "创建 CSR",
        "keygen" => "生成私钥",
        "self-signed" => "生成自签名证书",
        "verify-csr" => "验证 CSR",
        "ca-cert" => "创建本地 CA",
        "issue" => "签发证书",
        "verify-cert" => "验证证书链",
        "revoke" => "吊销证书",
        "gen-crl" => "生成吊销列表",
        "verify-crl" => "检查证书吊销状态",
        "inspect" => "查看证书详情",
        "public-key" => "提取公钥",
        "ml-dsa" => "ML-DSA 签名密钥",
        "ml-kem" => "ML-KEM 封装密钥",
        "slh-dsa" => "SLH-DSA 签名密钥",
        "sign" => "数字签名",
        "verify" => "验证签名",
        "encapsulate" => "封装共享密钥",
        "decapsulate" => "解封装共享密钥",
        "pkcs12" => "打包 PKCS#12",
        "sha256" => "计算 SHA-256",
        "age-pq-encrypt" => "age 后量子加密",
        "age-pq-decrypt" => "age 后量子解密",
        _ => name,
    }
}

fn field_name(name: &str) -> &str {
    match name {
        "country" => "国家代码   C",
        "state" => "省 / 州   ST",
        "locality" => "城市   L",
        "org" => "组织   O",
        "common_name" => "通用名   CN",
        "cert" => "证书路径",
        "key" => "私钥路径",
        "ca_key" => "CA 私钥路径",
        "ca_cert" => "CA 证书路径",
        "ca_name" => "CA 通用名   CN",
        "crl" => "吊销列表路径",
        "public" => "公钥路径",
        "csr" => "CSR 路径",
        "message" => "消息文件",
        "secret" => "共享密钥路径",
        "recovered" => "恢复密钥路径",
        "algorithm" => "算法名称",
        "days" => "有效天数",
        "ciphertext" => "密文路径",
        "signature" => "签名路径",
        "sign_key" => "签名私钥路径",
        "kem_key" => "封装私钥路径",
        "bundle" => "PKCS#12 路径",
        "age_public" => "age 后量子公钥文件",
        "age_private" => "age 后量子私钥文件",
        "age_file" => "age 密文文件",
        "plaintext" => "解密输出文件",
        _ => name,
    }
}

impl Library {
    pub fn new(items: Vec<Template>, window: &mut Window, cx: &mut Context<View>) -> Result<Self> {
        let mut library = Self {
            selected: items[0].clone(),
            items,
            fields: Vec::new(),
            picker: false,
            error: String::new(),
        };
        library.select(0, window, cx)?;
        Ok(library)
    }

    pub fn refresh(
        &mut self,
        items: Vec<Template>,
        window: &mut Window,
        cx: &mut Context<View>,
    ) -> Result<()> {
        let changed = items.iter().position(|t| {
            !t.builtin
                && !self
                    .items
                    .iter()
                    .any(|old| old.name == t.name && old.body == t.body)
        });
        self.items = items;
        if let Some(index) = changed {
            self.select(index, window, cx)?;
        } else if !self
            .items
            .iter()
            .any(|item| item.name == self.selected.name)
        {
            self.select(0, window, cx)?;
        }
        Ok(())
    }

    fn select(&mut self, index: usize, window: &mut Window, cx: &mut Context<View>) -> Result<()> {
        let item = &self.items[index];
        let fields = templates::fields(&item.body)?;
        let values: BTreeMap<_, _> = self
            .fields
            .iter()
            .map(|(k, e)| (k.as_str(), value(e, cx)))
            .collect();
        self.fields = fields
            .into_iter()
            .map(|name| {
                let sample = values
                    .get(name.as_str())
                    .map(String::as_str)
                    .unwrap_or_else(|| templates::example(&name));
                let edit = View::field(window, cx, "填写变量", sample.to_string(), false);
                (name, edit)
            })
            .collect();
        self.selected = item.clone();
        self.error.clear();
        self.picker = false;
        Ok(())
    }

    fn render_command(&self, cx: &App) -> Result<String> {
        let mut values = BTreeMap::new();
        for (key, entity) in &self.fields {
            let val = value(entity, cx);
            ensure!(!val.trim().is_empty(), "请填写 {}", field_name(key));
            if self.selected.builtin && key == "country" {
                ensure!(
                    val.len() == 2 && val.chars().all(|c| c.is_ascii_alphabetic()),
                    "国家代码应为两位英文字母"
                );
            }
            if self.selected.builtin && key == "days" {
                ensure!(
                    val.parse::<u32>().is_ok_and(|d| d > 0),
                    "有效天数应为正整数"
                );
            }
            values.insert(key.clone(), val);
        }
        Ok(syntax::display(&templates::render(
            &self.selected.body,
            &values,
        )?))
    }
}

impl View {
    pub(super) fn fill_template(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        match self.ws().library.render_command(cx) {
            Ok(line) => {
                self.ws_mut().library.error.clear();
                self.insert_command(line, window, cx);
            }
            Err(err) => {
                self.ws_mut().library.error = err.to_string();
                cx.notify();
            }
        }
    }

    pub(super) fn library_panel(&self, compact: bool, cx: &mut Context<Self>) -> Div {
        let ws = self.ws();
        let lib = &ws.library;
        let busy = self.busy.is_some();
        let toolbar = h_flex()
            .h(px(49.))
            .flex_shrink_0()
            .px_3()
            .gap_1()
            .border_b_1()
            .border_color(rgb(LINE))
            .child(heading("命令模板", I::Braces))
            .child(div().flex_1())
            .child(
                tool("new-template", I::Plus, "新建模板")
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, w, cx| this.edit_template(false, w, cx))),
            )
            .child(
                tool("edit-template", I::Pencil, "编辑模板或另存为副本")
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, w, cx| this.edit_template(true, w, cx))),
            )
            .when(!lib.selected.builtin, |el| {
                el.child(
                    tool("delete-template", I::Trash, "删除模板")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, w, cx| this.delete_template(w, cx))),
                )
            });
        let select = h_flex()
            .id("select-template")
            .cursor_pointer()
            .mx_3()
            .mt_3()
            .px_3()
            .py_2p5()
            .gap_2()
            .bg(rgb(BG))
            .border_1()
            .border_color(rgb(INPUT_BORDER))
            .rounded(px(7.))
            .flex_shrink_0()
            .hover(|style| style.border_color(rgb(MUTED)))
            .child(icon(I::BookMarked, 15., VIOLET))
            .child(
                div()
                    .flex_1()
                    .truncate()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title(&lib.selected).to_owned()),
            )
            .child(icon(
                if lib.picker {
                    I::ChevronUp
                } else {
                    I::ChevronDown
                },
                16.,
                MUTED,
            ))
            .on_click(cx.listener(|this, _, _, cx| {
                let lib = &mut this.ws_mut().library;
                lib.picker = !lib.picker;
                cx.notify();
            }));
        let mut panel = v_flex()
            .h_full()
            .w(px(if compact { 276. } else { 316. }))
            .flex_shrink_0()
            .bg(rgb(PANEL))
            .border_l_1()
            .border_color(rgb(LINE))
            .child(toolbar)
            .child(select);
        if lib.picker {
            let list = v_flex().flex_1().min_h_0().p_3().gap_1().children(
                lib.items.iter().enumerate().map(|(index, item)| {
                    let active = item.name == lib.selected.name;
                    h_flex()
                        .id(("choose", index))
                        .flex_shrink_0()
                        .cursor_pointer()
                        .h(px(34.))
                        .gap_2()
                        .px_2()
                        .rounded(px(5.))
                        .hover(|s| s.bg(rgb(HOVER)))
                        .when(active, |el| el.bg(rgb(TINT)).text_color(rgb(PRIMARY)))
                        .child(icon(
                            if item.builtin { I::Terminal } else { I::Braces },
                            14.,
                            if item.builtin { DIM } else { VIOLET },
                        ))
                        .child(
                            div()
                                .flex_1()
                                .truncate()
                                .text_size(px(13.))
                                .child(title(item).to_owned()),
                        )
                        .when(active, |el| el.child(icon(I::Check, 14., PRIMARY)))
                        .on_click(cx.listener(move |this, _, w, cx| {
                            let lib = &mut this.ws_mut().library;
                            if let Err(e) = lib.select(index, w, cx) {
                                lib.error = e.to_string();
                                lib.picker = false;
                            }
                            cx.notify();
                        }))
                }),
            );
            return panel.child(list.overflow_y_scrollbar().id("template-picker"));
        }
        let folder = ws.selected.clone();
        let fields = v_flex()
            .flex_1()
            .min_h_0()
            .p_3()
            .gap_2()
            .children(lib.fields.iter().enumerate().map(|(i, (key, field))| {
                let path = templates::example(key).starts_with('/') || !lib.selected.builtin;
                let target = field.clone();
                let selected = folder.clone();
                let is_dir = ws.selected_entry().is_some_and(|e| e.directory);
                let input = Input::new(field)
                    .code_field()
                    .aria_label(field_name(key).to_owned())
                    .when(path, |input| {
                        input.suffix(
                            tool(("set-path", i), I::FolderInput, "使用文件树中选中的路径")
                                .xsmall()
                                .on_click(cx.listener(move |_, _, w, cx| {
                                    let name = value(&target, cx);
                                    let val = if is_dir && name.starts_with('/') {
                                        vfs::resolve(&selected, vfs::name(&name))
                                            .unwrap_or_else(|_| selected.clone())
                                    } else {
                                        selected.clone()
                                    };
                                    set(&target, val, w, cx);
                                    cx.notify();
                                })),
                        )
                    });
                labeled(field_name(key).to_owned(), input).flex_shrink_0()
            }))
            .child(
                v_flex()
                    .flex_shrink_0()
                    .mt_2()
                    .gap_1p5()
                    .child(caption("命令预览"))
                    .child(
                        div().bg(rgb(INSET)).rounded(px(6.)).p_2p5().child(
                            Label::new(
                                lib.render_command(cx)
                                    .unwrap_or_else(|_| lib.selected.body.clone()),
                            )
                            .code_small()
                            .text_color(rgb(CODE))
                            .selectable(true),
                        ),
                    ),
            );
        panel = panel.child(fields.overflow_y_scrollbar().id(SharedString::from(format!(
            "template-fields-{}",
            lib.selected.name
        ))));
        panel.child(
            v_flex()
                .p_3()
                .gap_2()
                .flex_shrink_0()
                .border_t_1()
                .border_color(rgb(LINE))
                .when(!lib.error.is_empty(), |el| {
                    el.child(caption(lib.error.clone()).text_color(rgb(RED)))
                })
                .child(
                    Button::new("apply")
                        .w_full()
                        .label("填入控制台")
                        .icon(Icon::new(I::ArrowLeft))
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, w, cx| this.fill_template(w, cx))),
                ),
        )
    }
}
