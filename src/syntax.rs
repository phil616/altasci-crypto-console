//! Small, non-evaluating command language. Quoted strings, pipes and file
//! redirection are explicit. There is no shell, globbing or environment lookup.
use anyhow::{Result, bail, ensure};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stage {
    pub args: Vec<String>,
    pub input: Option<String>,
    pub output: Option<(String, bool)>,
}

#[derive(Debug)]
enum Token {
    Word(String),
    Pipe,
    In,
    Out(bool),
}

fn tokens(line: &str, partial: bool) -> Result<(Vec<Token>, usize)> {
    ensure!(
        line.len() <= 65536 && !line.contains('\0'),
        "命令过长或包含 NUL"
    );
    let mut chars = line.chars().peekable();
    let mut boundary = 0;
    let mut tokens = vec![];
    let mut word = None::<String>;
    let mut quoted = None;
    let mut offset = 0;
    while let Some(ch) = chars.next() {
        offset += ch.len_utf8();
        if ch == '\\' && quoted != Some('\'') {
            let next = chars
                .next()
                .ok_or_else(|| anyhow::anyhow!("反斜杠后缺少内容"))?;
            offset += next.len_utf8();
            if next == '\n' {
                continue;
            }
            if next == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
                offset += 1;
                continue;
            }
            let w = word.get_or_insert_with(String::new);
            if quoted.is_some() && !matches!(next, '"' | '\\') {
                w.push('\\');
            }
            w.push(next);
        } else if let Some(delimiter) = quoted {
            if ch == delimiter {
                quoted = None;
            } else {
                word.get_or_insert_with(String::new).push(ch);
            }
        } else if matches!(ch, '\'' | '"') {
            quoted = Some(ch);
            word.get_or_insert_with(String::new);
        } else if ch.is_whitespace() || matches!(ch, '|' | '>' | '<') {
            if let Some(w) = word.take() {
                tokens.push(Token::Word(w));
            }
            match ch {
                '|' => tokens.push(Token::Pipe),
                '<' => tokens.push(Token::In),
                '>' => {
                    let append = chars.next_if_eq(&'>').is_some();
                    if append {
                        offset += 1;
                    }
                    tokens.push(Token::Out(append));
                }
                _ => (),
            }
            boundary = offset;
        } else if matches!(ch, ';' | '&' | '`') {
            bail!("不支持宿主 Shell 语法，请用引号包裹字面字符 {ch}");
        } else {
            word.get_or_insert_with(String::new).push(ch);
        }
    }
    ensure!(partial || quoted.is_none(), "引号未闭合");
    if let Some(w) = word {
        tokens.push(Token::Word(w));
    }
    Ok((tokens, boundary))
}

/// The current stage and unfinished word for interactive completion. This
/// deliberately uses the REPL lexer so escaped whitespace and quotes agree.
pub(crate) fn completion_word(line: &str) -> Option<(usize, Vec<String>, String, bool)> {
    let (mut parts, start) = tokens(line, true).ok()?;
    let word = if start < line.len() {
        let Token::Word(s) = parts.pop()? else {
            return None;
        };
        s
    } else {
        String::new()
    };
    let redirected = matches!(parts.last(), Some(Token::In | Token::Out(_)));
    let mut args = Vec::new();
    for part in parts.into_iter().rev() {
        match part {
            Token::Pipe => break,
            Token::Word(s) => args.push(s),
            _ => (),
        }
    }
    args.reverse();
    Some((start, args, word, redirected))
}

pub fn parse(line: &str) -> Result<Vec<Stage>> {
    let mut tokens = tokens(line, false)?.0.into_iter();
    let mut stages = Vec::new();
    let mut stage = Stage::default();
    while let Some(token) = tokens.next() {
        match token {
            Token::Word(value) => stage.args.push(value),
            Token::Pipe => {
                ensure!(
                    !stage.args.is_empty() && stage.output.is_none(),
                    "管道左侧缺少命令或有重复输出"
                );
                ensure!(stages.len() < 15, "管道最多支持 16 个命令");
                stages.push(std::mem::take(&mut stage));
            }
            Token::In | Token::Out(_) => {
                let Some(Token::Word(path)) = tokens.next() else {
                    bail!("重定向需要虚拟路径");
                };
                if let Token::Out(append) = token {
                    ensure!(stage.output.is_none(), "重复的输出重定向");
                    stage.output = Some((path, append));
                } else {
                    ensure!(
                        stages.is_empty() && stage.input.is_none(),
                        "重复的输入重定向"
                    );
                    stage.input = Some(path);
                }
            }
        }
    }
    ensure!(!stage.args.is_empty(), "缺少命令");
    stages.push(stage);
    Ok(stages)
}

pub fn quote(word: &str) -> String {
    if !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_alphanumeric() || "/:_.=@,+%-".contains(c))
    {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

pub fn display(stages: &[Stage]) -> String {
    stages
        .iter()
        .map(|stage| {
            let mut line = stage
                .args
                .iter()
                .map(|s| quote(s))
                .collect::<Vec<_>>()
                .join(" ");
            if let Some(input) = &stage.input {
                line.push_str(&format!(" < {}", quote(input)));
            }
            if let Some((output, append)) = &stage.output {
                line.push_str(if *append { " >> " } else { " > " });
                line.push_str(&quote(output));
            }
            line
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_round_trip() -> Result<()> {
        let line = "echo -n 'a | b' \"x > y\" '' a\\ b | openssl dgst -sha256 > '/a b'";
        let stages = parse(line)?;
        assert_eq!(stages[0].args, ["echo", "-n", "a | b", "x > y", "", "a b"]);
        assert_eq!(parse(&display(&stages))?, stages);
        for value in [
            "'",
            "a'bc",
            "",
            "x; rm -r /",
            "中文",
            "line\nbreak",
            "|",
            "a\\b",
        ] {
            assert_eq!(parse(&format!("echo {}", quote(value)))?[0].args[1], value);
        }
        Ok(())
    }

    #[test]
    fn continuation_and_errors() {
        assert_eq!(
            parse("openssl req \\\n  -new").unwrap()[0].args,
            ["openssl", "req", "-new"]
        );
        for bad in [
            "",
            "x \\",
            "x 'y",
            "a |",
            "x > y | z",
            "x | y < z",
            "x > > z",
            "x && y",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
