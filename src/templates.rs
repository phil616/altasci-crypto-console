//! Template values are bound to already parsed arguments, never re-tokenized.
use crate::syntax::{self, Stage};
use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, params};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct Template {
    pub name: String,
    pub body: String,
    pub builtin: bool,
}

pub const BUILTINS: &[(&str, &str)] = &[
    (
        "csr",
        r#"openssl req -new -key {{key}} -out {{csr}} -subj "/C={{country}}/ST={{state}}/L={{locality}}/O={{org}}/CN={{common_name}}""#,
    ),
    (
        "keygen",
        "openssl genpkey -algorithm {{algorithm}} -out {{key}}",
    ),
    (
        "self-signed",
        r#"openssl req -x509 -new -key {{key}} -days {{days}} -out {{cert}} -subj "/C={{country}}/O={{org}}/CN={{common_name}}" -addext "subjectAltName=DNS:{{common_name}}""#,
    ),
    (
        "verify-csr",
        "openssl req -in {{csr}} -noout -verify -subject",
    ),
    (
        "ca-cert",
        r#"openssl req -new -x509 -newkey {{algorithm}} -keyout {{ca_key}} -out {{ca_cert}} -days {{days}} -subj "/C={{country}}/O={{org}}/CN={{ca_name}}" -extensions v3_ca"#,
    ),
    (
        "issue",
        "openssl ca -batch -notext -rand_serial -in {{csr}} -cert {{ca_cert}} -keyfile {{ca_key}} -out {{cert}} -days {{days}}",
    ),
    ("verify-cert", "openssl verify -CAfile {{ca_cert}} {{cert}}"),
    (
        "revoke",
        "openssl ca -revoke {{cert}} -cert {{ca_cert}} -keyfile {{ca_key}}",
    ),
    (
        "gen-crl",
        "openssl ca -gencrl -cert {{ca_cert}} -keyfile {{ca_key}} -out {{crl}}",
    ),
    (
        "verify-crl",
        "openssl verify -CAfile {{ca_cert}} -CRLfile {{crl}} -crl_check {{cert}}",
    ),
    ("inspect", "openssl x509 -in {{cert}} -noout -text"),
    (
        "public-key",
        "openssl pkey -in {{key}} -pubout -out {{public}}",
    ),
    (
        "ml-dsa",
        "openssl genpkey -algorithm ML-DSA-65 -out {{sign_key}}",
    ),
    (
        "ml-kem",
        "openssl genpkey -algorithm ML-KEM-768 -out {{kem_key}}",
    ),
    (
        "slh-dsa",
        "openssl genpkey -algorithm SLH-DSA-SHA2-128f -out {{sign_key}}",
    ),
    (
        "sign",
        "openssl pkeyutl -sign -rawin -inkey {{sign_key}} -in {{message}} -out {{signature}}",
    ),
    (
        "verify",
        "openssl pkeyutl -verify -rawin -pubin -inkey {{public}} -in {{message}} -sigfile {{signature}}",
    ),
    (
        "encapsulate",
        "openssl pkeyutl -encap -pubin -inkey {{public}} -out {{ciphertext}} -secret {{secret}}",
    ),
    (
        "decapsulate",
        "openssl pkeyutl -decap -inkey {{kem_key}} -in {{ciphertext}} -secret {{recovered}}",
    ),
    (
        "pkcs12",
        "openssl pkcs12 -export -inkey {{key}} -in {{cert}} -out {{bundle}}",
    ),
    ("sha256", "openssl dgst -sha256 {{message}}"),
    (
        "age-pq-encrypt",
        "age -R {{age_public}} -o {{age_file}} {{message}}",
    ),
    (
        "age-pq-decrypt",
        "age -d -i {{age_private}} -o {{plaintext}} {{age_file}}",
    ),
];

pub fn example(field: &str) -> &'static str {
    match field {
        "country" => "CN",
        "state" | "locality" => "Beijing",
        "org" => "MyOrg",
        "common_name" => "www.example.com",
        "days" => "365",
        "algorithm" => "ML-DSA-65",
        "key" => "/keys/server.key",
        "ca_key" => "/keys/ca.key",
        "ca_cert" => "/certs/ca.pem",
        "ca_name" => "MyOrg Lab CA",
        "crl" => "/certs/ca.crl",
        "csr" => "/requests/server.csr",
        "cert" => "/certs/server.pem",
        "public" => "/keys/public.pem",
        "sign_key" => "/keys/sign.key",
        "kem_key" => "/keys/kem.key",
        "message" => "/message.txt",
        "signature" => "/signature.bin",
        "ciphertext" => "/kem.ct",
        "secret" => "/keys/shared.bin",
        "recovered" => "/keys/recovered.bin",
        "bundle" => "/certs/server.p12",
        "age_public" => "/altasci/main/children/age/public.key",
        "age_private" => "/altasci/main/children/age/private.key",
        "age_file" => "/message.age",
        "plaintext" => "/decrypted.txt",
        _ => "",
    }
}

fn substitute(text: &str, mut field: impl FnMut(&str) -> Result<String>) -> Result<String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some((prefix, tail)) = rest.split_once("{{") {
        ensure!(!prefix.contains("}}"), "模板中存在多余的结束标记");
        out.push_str(prefix);
        let Some((var, suffix)) = tail.split_once("}}") else {
            bail!("模板变量未闭合");
        };
        let var = var.trim();
        ensure!(
            !var.is_empty()
                && var.len() <= 64
                && var
                    .chars()
                    .all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '-'),
            "变量名须由字母、数字、下划线或短横线组成"
        );
        out.push_str(&field(var)?);
        ensure!(out.len() <= 65536, "模板展开结果过长");
        rest = suffix;
    }
    ensure!(!rest.contains("}}"), "模板中存在多余的结束标记");
    out.push_str(rest);
    Ok(out)
}

pub fn fields(body: &str) -> Result<Vec<String>> {
    ensure!(body.len() <= 8192, "模板最长 8192 字节");
    let mut result = vec![];
    for stage in syntax::parse(body)? {
        ensure!(
            stage.args[0] != "template" && !stage.args[0].contains("{{"),
            "模板中需要明确的命令名，禁止嵌套模板"
        );
        for value in stage
            .args
            .iter()
            .chain(stage.input.iter())
            .chain(stage.output.iter().map(|o| &o.0))
        {
            substitute(value, |var| {
                if !result.iter().any(|s| s == var) {
                    result.push(var.to_owned());
                }
                Ok(String::new())
            })?;
        }
    }
    ensure!(result.len() <= 32, "模板最多可包含 32 个不同变量");
    Ok(result)
}

fn escape_dn(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('/', "\\/")
        .replace('+', "\\+")
}

pub fn render(body: &str, values: &BTreeMap<String, String>) -> Result<Vec<Stage>> {
    let names = fields(body)?;
    for key in values.keys() {
        ensure!(names.contains(key), "未知模板变量 {key}");
    }
    let expand = |s: &str, dn: bool| {
        substitute(s, |var| {
            let val = values
                .get(var)
                .ok_or_else(|| anyhow::anyhow!("缺少模板变量 {var}"))?;
            ensure!(
                !val.contains(['\0', '\n', '\r']),
                "变量 {var} 含换行或空字符"
            );
            Ok(if dn { escape_dn(val) } else { val.clone() })
        })
    };
    let mut stages = syntax::parse(body)?;
    for stage in &mut stages {
        let mut subject = false;
        for arg in &mut stage.args {
            let is_dn = subject && arg.starts_with('/');
            subject = arg == "-subj";
            *arg = expand(arg, is_dn)?;
        }
        if let Some(input) = &mut stage.input {
            *input = expand(input, false)?;
        }
        if let Some((out, _)) = &mut stage.output {
            *out = expand(out, false)?;
        }
    }
    ensure!(syntax::display(&stages).len() <= 65536, "命令过长");
    Ok(stages)
}

pub(crate) fn list(db: &Connection) -> Result<Vec<Template>> {
    let mut templates = BUILTINS
        .iter()
        .map(|(name, body)| Template {
            name: (*name).into(),
            body: (*body).into(),
            builtin: true,
        })
        .collect::<Vec<_>>();
    let mut query = db.prepare("SELECT name,body FROM templates ORDER BY name")?;
    let saved = query.query_map([], |row| {
        Ok(Template {
            name: row.get(0)?,
            body: row.get(1)?,
            builtin: false,
        })
    })?;
    // Upgrades can introduce built-ins with an existing user's name.
    // Keep their template editable and visible until they remove it.
    for item in saved {
        let item = item?;
        if let Some(old) = templates
            .iter_mut()
            .find(|t| t.builtin && t.name == item.name)
        {
            *old = item;
        } else {
            templates.push(item);
        }
    }
    Ok(templates)
}

pub(crate) fn save(db: &Connection, name: &str, body: &str) -> Result<()> {
    ensure!(
        !name.trim().is_empty() && name.len() <= 96 && !name.chars().any(char::is_control),
        "模板名不能为空或过长"
    );
    ensure!(
        !BUILTINS.iter().any(|v| v.0 == name)
            || db.query_row(
                "SELECT EXISTS(SELECT 1 FROM templates WHERE name=?1)",
                [name],
                |r| r.get::<_, bool>(0)
            )?,
        "内置模板不可覆盖，请使用新名称"
    );
    fields(body)?;
    db.execute(
        "INSERT INTO templates(name,body) VALUES (?1,?2)
        ON CONFLICT(name) DO UPDATE SET body=excluded.body",
        params![name, body],
    )?;
    Ok(())
}

pub(crate) fn delete(db: &Connection, name: &str) -> Result<()> {
    ensure!(
        db.execute("DELETE FROM templates WHERE name=?1", [name])? == 1,
        "找不到该自定义模板"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgraded_vault_keeps_its_preexisting_custom_template() -> Result<()> {
        let db = Connection::open_in_memory()?;
        crate::vfs::initialize(&db)?;
        let name = "age-pq-encrypt";
        assert!(save(&db, name, "pwd").is_err());
        db.execute("INSERT INTO templates VALUES (?1, 'pwd')", [name])?;
        save(&db, name, "ls")?;
        let items = list(&db)?;
        let mut matches = items.iter().filter(|t| t.name == name);
        let old = matches.next().unwrap();
        assert!(!old.builtin && old.body == "ls");
        assert!(matches.next().is_none());
        delete(&db, name)?;
        assert!(list(&db)?.iter().any(|t| t.name == name && t.builtin));
        Ok(())
    }

    #[test]
    fn fields_bind_to_one_argument() -> Result<()> {
        let body = r#"openssl req -subj "/O={{org}}/CN={{name}}" -out {{name}}"#;
        let values = BTreeMap::from([
            ("org".into(), "A/B + C".into()),
            ("name".into(), "a' > file | echo".into()),
        ]);
        assert_eq!(fields(body)?, ["org", "name"]);
        let stages = render(body, &values)?;
        assert_eq!(stages[0].args[3], "/O=A\\/B \\+ C/CN=a' > file | echo");
        assert_eq!(stages[0].args[5], "a' > file | echo");
        assert_eq!(syntax::parse(&syntax::display(&stages))?, stages);
        assert!(render(body, &BTreeMap::new()).is_err());
        for bad in [
            "echo {{x",
            "echo x}}",
            "echo {{}}",
            "echo {{x y}}",
            "template run foo",
        ] {
            assert!(fields(bad).is_err());
        }
        Ok(())
    }
}
