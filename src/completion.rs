//! Read-only completion in the virtual namespace. No shell evaluation,
//! background provider calls or host completions are used.
use crate::{
    syntax,
    templates::Template,
    vfs::{self, Entry},
};

const BUILTINS: &str = "openssl altasci age age-keygen pwd cd ls tree stat readlink mkdir touch cp mv rm rmdir cat echo head tail grep wc xxd cmp sha256sum base64 template help clear lock exit";
const OPENSSL: &str = "asn1parse ca ciphers cmp cms configutl crl crl2pkcs7 dgst dhparam dsa dsaparam ec ech ecparam enc errstr fipsinstall gendsa genpkey genrsa help info kdf list mac nseq ocsp passwd pkcs12 pkcs7 pkcs8 pkey pkeyparam pkeyutl prime rand rehash req rsa rsautl s_client s_server s_time sess_id skeyutl smime speed spkac srp storeutl ts verify version x509";
const KEY_TYPES: &str = "ML-DSA-44 ML-DSA-65 ML-DSA-87 ML-KEM-512 ML-KEM-768 ML-KEM-1024 RSA RSA-PSS EC ED25519 ED448 X25519 X448 SM2";

pub struct Cycle {
    pub original: String,
    start: usize,
    choices: Vec<String>,
    index: usize,
}

impl Cycle {
    pub fn new(line: &str, cwd: &str, entries: &[Entry], templates: &[Template]) -> Option<Self> {
        if line.trim().is_empty() {
            return None;
        }
        let (start, args, word, redirected) = syntax::completion_word(line)?;
        let first = args.first().map(String::as_str).unwrap_or("");
        let mut choices = vec![];
        let commands = if redirected {
            None
        } else if args.is_empty() {
            Some(BUILTINS)
        } else if first == "openssl" && args.len() == 1 {
            Some(OPENSSL)
        } else if first == "age" && args.len() == 1 {
            Some("-R -d --help")
        } else if first == "age-keygen" && args.len() == 1 {
            Some("-y")
        } else if first == "altasci" && args.len() == 1 {
            Some("new recover aes age help")
        } else if first == "altasci" && args.len() % 2 == 0 {
            match args[1].as_str() {
                "new" => Some("--root --mnemonic-out"),
                "recover" => Some("--root --in"),
                "aes" => Some("--root --key --domain --salt --length --format --out"),
                "age" => Some("--root --key --domain --salt --out"),
                _ => None,
            }
        } else if first == "altasci" {
            match args.last().map(String::as_str) {
                Some("--format") => Some("hex base64 colon raw"),
                Some("--length") => Some("16 24 32"),
                Some("--domain" | "--salt") => return None,
                _ => None,
            }
        } else if first == "template" && args.len() == 1 {
            Some("list run show save rm")
        } else if first == "openssl" && args.last().is_some_and(|s| s == "-algorithm") {
            Some(KEY_TYPES)
        } else {
            None
        };
        if let Some(names) = commands {
            choices.extend(
                names
                    .split_ascii_whitespace()
                    .filter(|n| n.starts_with(&word))
                    .map(|n| format!("{n} ")),
            );
            if names == KEY_TYPES {
                for hash in ["SHA2", "SHAKE"] {
                    for group in ["128s", "128f", "192s", "192f", "256s", "256f"] {
                        let alg = format!("SLH-DSA-{hash}-{group} ");
                        if alg.starts_with(&word) {
                            choices.push(alg);
                        }
                    }
                }
            }
        } else if !redirected && first == "template" && args.len() == 2 {
            for t in templates {
                if args[1] == "rm" && t.builtin {
                    continue;
                }
                if t.name.starts_with(&word) {
                    choices.push(format!("{} ", syntax::quote(&t.name)));
                }
            }
        } else {
            let (leader, fragment) = if first == "template"
                && let Some((key, value)) = word.split_once('=')
            {
                (&word[..key.len() + 1], value)
            } else if let Some(filename) = word.strip_prefix("file:") {
                ("file:", filename)
            } else {
                ("", word.as_str())
            };
            let (base, prefix) = fragment.split_at(fragment.rfind('/').map_or(0, |pos| pos + 1));
            let dir = vfs::resolve(cwd, if base.is_empty() { "." } else { base }).ok()?;
            for entry in entries {
                if entry.path == "/"
                    || vfs::parent(&entry.path) != dir
                    || !entry.name().starts_with(prefix)
                    || (first == "cd" && !entry.directory)
                {
                    continue;
                }
                let suffix = if entry.directory { "/" } else { "" };
                let raw = format!("{leader}{base}{}{suffix}", entry.name());
                let mut rendered = syntax::quote(&raw);
                if !entry.directory {
                    rendered.push(' ');
                }
                choices.push(rendered);
            }
        }
        if choices.is_empty() {
            return None;
        }
        choices.sort();
        Some(Self {
            original: line.into(),
            start,
            choices,
            index: 0,
        })
    }

    pub fn current(&self) -> String {
        format!(
            "{}{}",
            &self.original[..self.start],
            self.choices[self.index]
        )
    }
    pub fn advance(&mut self, reverse: bool) {
        let count = self.choices.len();
        self.index = (self.index + if reverse { count - 1 } else { 1 }) % count;
    }
    pub fn hint(&self) -> Option<String> {
        (self.choices.len() > 1)
            .then(|| format!("Tab 选下一个  {}/{}", self.index + 1, self.choices.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    #[test]
    fn complete_virtual_names_only() -> Result<()> {
        let db = rusqlite::Connection::open_in_memory()?;
        vfs::initialize(&db)?;
        vfs::write(&db, "/keys/我的 key", b"data", false)?;
        vfs::write(&db, "/keys/ab'|>cd", b"data", false)?;
        let files = vfs::tree(&db)?;
        let examples = crate::templates::list(&db)?;
        let complete = |s: &str| {
            Cycle::new(s, "/keys", &files, &examples)
                .map(|c| c.current())
                .unwrap()
        };
        assert_eq!(complete("opens"), "openssl ");
        assert_eq!(complete("altas"), "altasci ");
        assert_eq!(complete("altasci rec"), "altasci recover ");
        assert_eq!(complete("altasci aes --dom"), "altasci aes --domain ");
        assert_eq!(
            complete("altasci aes --format bas"),
            "altasci aes --format base64 "
        );
        assert_eq!(
            complete("altasci age --key /keys/我"),
            "altasci age --key '/keys/我的 key' "
        );
        assert!(Cycle::new("altasci age --len", "/", &files, &examples).is_none());
        assert_eq!(
            complete("cat file | openssl genp"),
            "cat file | openssl genpkey "
        );
        assert_eq!(
            complete("openssl genpkey -algorithm ML-DSA-6"),
            "openssl genpkey -algorithm ML-DSA-65 "
        );
        assert_eq!(
            complete("template run verify-cs"),
            "template run verify-csr "
        );
        assert_eq!(complete("cat '/keys/我的 "), "cat '/keys/我的 key' ");
        assert_eq!(complete("cat 我的"), "cat '我的 key' ");
        assert_eq!(
            complete("template run csr key=/keys/我"),
            "template run csr 'key=/keys/我的 key' "
        );
        assert_eq!(complete("cat x >>/ce"), "cat x >>/certs/");
        let parsed = syntax::parse(&complete("cat ab"))?;
        assert_eq!(parsed[0].args, ["cat", "ab'|>cd"]);
        assert!(parsed[0].output.is_none());
        assert!(Cycle::new("cat /proc/", "/", &files, &examples).is_none());
        let mut c = Cycle::new("openssl gen", "/", &files, &examples).unwrap();
        let first = c.current();
        c.advance(false);
        assert_ne!(first, c.current());
        c.advance(true);
        assert_eq!(first, c.current());
        Ok(())
    }
}
