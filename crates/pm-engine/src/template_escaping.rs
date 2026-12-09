//! IMP-11: locate substitutions in the *template's* syntax, never parse answers as syntax.
//! Only rewritten YAML scalar/command spans change; comments, anchors and other files survive.
use super::{
    PlaceholderEntry, PlaceholderKind, PmError, format_bare_json_placeholder, match_placeholder,
};
use std::collections::BTreeMap;
use tree_sitter::{Language, Node, Parser, Tree};

fn invalid(msg: &str) -> PmError {
    PmError::InvalidParam(format!("模板占位符：{msg}"))
}

fn parse(text: &str, language: Language) -> Result<Tree, PmError> {
    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .map_err(|_| invalid("无法加载语法"))?;
    parser
        .parse(text, None)
        .filter(|t| !t.root_node().has_error())
        .ok_or_else(|| invalid("无法确定 YAML/shell 占位符的语法上下文"))
}

// Legal, unique word tokens allow even an unquoted YAML `key: {{answer}}` to be
// parsed before interpolation. The random prefix is never included in the output.
struct Slots<'a> {
    prefix: String,
    entries: Vec<PlaceholderEntry<'a>>,
}

impl Slots<'_> {
    fn locations<'a>(
        &'a self,
        text: &'a str,
    ) -> impl Iterator<Item = (usize, usize, PlaceholderEntry<'a>)> {
        text.match_indices(&self.prefix)
            .map(move |(start, prefix)| {
                let digits = start + prefix.len();
                let end = digits + text[digits..].find('_').expect("generated slot suffix");
                let idx: usize = text[digits..end].parse().expect("generated slot number");
                (start, end + 1, self.entries[idx])
            })
    }

    fn replace(&self, text: &str, mut emit: impl FnMut(&str) -> String) -> String {
        let mut out = String::new();
        let mut prev = 0;
        for (start, end, entry) in self.locations(text) {
            out.push_str(&text[prev..start]);
            out.push_str(&emit(entry.value));
            prev = end;
        }
        out.push_str(&text[prev..]);
        out
    }
}

pub(super) fn is_shell(path: &str, text: &str) -> bool {
    if path.ends_with(".sh") {
        return true;
    }
    let Some(line) = text.strip_prefix("#!").and_then(|s| s.lines().next()) else {
        return false;
    };
    let mut words = line.split_ascii_whitespace();
    let mut name = words.next().unwrap_or("").rsplit('/').next();
    if name == Some("env") {
        name = words.find(|word| *word != "-S");
    }
    matches!(name, Some("sh" | "bash" | "dash" | "ash"))
}

pub(super) fn render(
    path: &str,
    text: &str,
    repls: &BTreeMap<&str, PlaceholderEntry<'_>>,
) -> Result<String, PmError> {
    if !text.contains("{{") {
        return Ok(text.to_owned());
    }
    let mut slots = Slots {
        prefix: format!("WpmmccSlot{}x", uuid::Uuid::new_v4().simple()),
        entries: Vec::new(),
    };
    let mut masked = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("{{") {
        masked.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(close) = rest[2..].find("}}") else {
            break;
        };
        let (token, tail) = rest.split_at(close + 4);
        if let Some((_, entry)) = match_placeholder(token, repls) {
            masked.push_str(&format!("{}{}_", slots.prefix, slots.entries.len()));
            slots.entries.push(entry);
        } else {
            masked.push_str(token);
        }
        rest = tail;
    }
    if slots.entries.is_empty() {
        return Ok(text.to_owned());
    }
    masked.push_str(rest);
    if path.ends_with(".yml") || path.ends_with(".yaml") {
        yaml(path, &masked, &slots)
    } else {
        shell(&masked, &slots, false)
    }
}

fn data(value: &str, compose: bool) -> String {
    if compose {
        value.replace('$', "$$")
    } else {
        value.to_owned()
    }
}

fn shell(text: &str, slots: &Slots<'_>, compose: bool) -> Result<String, PmError> {
    let tree = parse(text, tree_sitter_bash::LANGUAGE.into())?;
    let mut out = String::new();
    let mut prev = 0;
    for (start, end, entry) in slots.locations(text) {
        let n = tree
            .root_node()
            .named_descendant_for_byte_range(start, end)
            .ok_or_else(|| invalid("未知 shell 上下文"))?;
        let ancestors = std::iter::successors(Some(n), |n| n.parent());
        // These are not ordinary shell words, or involve a second decoding step.
        if ancestors.clone().any(|a| {
            matches!(
                a.kind(),
                "arithmetic_expansion"
                    | "expansion"
                    | "subscript"
                    | "heredoc_redirect"
                    | "binary_expression"
                    | "ansi_c_string"
            ) || (a.kind() == "command_substitution" && text[a.byte_range()].starts_with('`'))
        }) {
            return Err(invalid("不支持在 shell 展开式或 here-document 中插值"));
        }
        if let Some(cmd) = ancestors.clone().find(|a| a.kind() == "command")
            && let Some(name) = cmd.child_by_field_name("name")
            && shell_or_wrapper(text[name.byte_range()].trim_matches(['\'', '"']))
        {
            let mut cursor = cmd.walk();
            let words: Vec<_> = cmd
                .child_by_field_name("name")
                .into_iter()
                .chain(cmd.children_by_field_name("argument", &mut cursor))
                .collect();
            let args: Vec<_> = words
                .iter()
                .map(|w| text[w.byte_range()].trim_matches(['\'', '"']).to_owned())
                .collect();
            if args.first().is_some_and(|s| s == "eval")
                || script_index(&args)
                    .and_then(|i| words.get(i))
                    .is_some_and(|w| w.byte_range().contains(&start))
            {
                return Err(invalid(
                    "不要将答案写入二次执行的 shell 源码；请作为位置参数传入",
                ));
            }
        }
        let val = data(entry.value, compose);
        let inner = val.replace('\'', "'\\''");
        let escaped = match n.kind() {
            "comment" if !(n.start_byte() == 0 && text.starts_with("#!")) => val,
            "raw_string" => inner,
            "word" | "string" | "string_content" => {
                if text[..start]
                    .bytes()
                    .rev()
                    .take_while(|b| *b == b'\\')
                    .count()
                    % 2
                    == 1
                {
                    return Err(invalid("shell 占位符前的反斜杠有歧义"));
                }
                if n.kind() == "word" {
                    format!("'{inner}'")
                } else {
                    format!("\"'{inner}'\"")
                }
            }
            _ => return Err(invalid("shell 占位符须位于普通参数或引号内")),
        };
        out.push_str(&text[prev..start]);
        out.push_str(&escaped);
        prev = end;
    }
    out.push_str(&text[prev..]);
    Ok(out)
}

// Compose scalar command/entrypoint uses shellword splitting; list form is argv.
// Freeze argv *before* inserting answers. Only the script operand of sh -c is shell source.
fn command_words(value: serde_yaml::Value) -> Result<Vec<String>, PmError> {
    match value {
        serde_yaml::Value::String(s) => {
            shlex::split(&s).ok_or_else(|| invalid("Compose command 引号不匹配"))
        }
        serde_yaml::Value::Sequence(seq) => seq
            .into_iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| invalid("Compose command 参数必须为字符串"))
            })
            .collect(),
        _ => Err(invalid("Compose command 必须为字符串或 argv")),
    }
}

fn shell_or_wrapper(word: &str) -> bool {
    matches!(
        word.rsplit('/').next(),
        Some(
            "sh" | "bash"
                | "ash"
                | "dash"
                | "ksh"
                | "zsh"
                | "eval"
                | "exec"
                | "command"
                | "env"
                | "busybox"
                | "tini"
                | "dumb-init"
                | "CMD"
        )
    )
}

fn script_index(args: &[String]) -> Option<usize> {
    if !shell_or_wrapper(args.first()?) {
        return None;
    }
    let shell = args.iter().position(|a| {
        matches!(
            a.rsplit('/').next(),
            Some("sh" | "bash" | "ash" | "dash" | "ksh" | "zsh")
        )
    })?;
    let mut i = shell + 1;
    let mut code = false;
    while let Some(opt) = args
        .get(i)
        .filter(|s| s.starts_with('-') || s.starts_with('+'))
    {
        i += 1;
        if opt == "--" {
            break;
        }
        if matches!(
            opt.as_str(),
            "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file"
        ) {
            i += 1;
        } else if opt.starts_with('-') && !opt.starts_with("--") && opt.contains('c') {
            code = true;
        }
    }
    code.then_some(i)
}

fn yaml_value(text: &str, node: Node<'_>) -> Result<serde_yaml::Value, PmError> {
    let line = text[..node.start_byte()].rsplit('\n').next().unwrap_or("");
    let indent = line.bytes().take_while(|b| *b == b' ').count();
    let newline = if text[node.end_byte()..].starts_with(['\n', '\r']) {
        "\n"
    } else {
        ""
    };
    serde_yaml::from_str(&format!(
        "{:indent$}{}{newline}",
        "",
        &text[node.byte_range()]
    ))
    .map_err(|_| invalid("无效 YAML 标量或 Compose command"))
}

fn compose_argv(
    text: &str,
    node: Node<'_>,
    field: &str,
    slots: &Slots<'_>,
) -> Result<String, PmError> {
    let value = yaml_value(text, node)?;
    if field == "test"
        && let Some(src) = value.as_str()
    {
        return Ok(yaml_json(&shell(src, slots, true)?));
    }
    let mut args = command_words(value)?;
    // With entrypoint: [sh, -c], the first command argument is already shell source.
    let mut combined = Vec::new();
    if field == "command"
        && let Some(mapping) = node.parent().and_then(|pair| pair.parent())
    {
        let mut cursor = mapping.walk();
        for pair in mapping.named_children(&mut cursor) {
            if pair.child_by_field_name("key").is_some_and(|k| {
                serde_yaml::from_str::<String>(&text[k.byte_range()])
                    .is_ok_and(|s| s == "entrypoint")
            }) && let Some(entry) = pair.child_by_field_name("value")
            {
                let val = yaml_value(text, entry)?;
                if !val.is_null() {
                    combined = command_words(val)?;
                }
                break;
            }
        }
    }
    let offset = combined.len();
    combined.extend_from_slice(&args);
    let script = if field == "test" && args.first().is_some_and(|s| s == "CMD-SHELL") {
        if args.len() != 2 {
            return Err(invalid("CMD-SHELL 健康检查必须有一个脚本参数"));
        }
        Some(1)
    } else {
        script_index(&combined).and_then(|i| i.checked_sub(offset))
    };
    for (i, arg) in args.iter_mut().enumerate() {
        if arg.contains(&slots.prefix) {
            *arg = if script == Some(i) {
                shell(arg, slots, true)?
            } else {
                slots.replace(arg, |v| data(v, true))
            };
        }
    }
    Ok(yaml_json(&args))
}

fn yaml_json<T: serde::Serialize>(v: &T) -> String {
    // JSON string/array syntax is also YAML flow syntax; don't emit literal YAML line breaks.
    serde_json::to_string(v)
        .expect("strings serialize")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn yaml(path: &str, text: &str, slots: &Slots<'_>) -> Result<String, PmError> {
    let tree = parse(text, tree_sitter_yaml::LANGUAGE.into())?;
    let file = path.rsplit('/').next().unwrap_or(path);
    let compose_name = file.starts_with("compose.") || file.starts_with("docker-compose.");
    let mut out = String::new();
    let mut prev = 0;
    for (start, end, entry) in slots.locations(text) {
        if start < prev {
            continue;
        } // the entire containing scalar/argv was already rendered
        let n = tree
            .root_node()
            .named_descendant_for_byte_range(start, end)
            .ok_or_else(|| invalid("未知 YAML 上下文"))?;
        let ancestors = std::iter::successors(Some(n), |n| n.parent());
        let fields: Vec<_> = ancestors
            .clone()
            .filter_map(|a| {
                let value = a.child_by_field_name("value")?;
                if !value.byte_range().contains(&start) {
                    return None;
                }
                let key = &text[a.child_by_field_name("key")?.byte_range()];
                Some((serde_yaml::from_str::<String>(key).ok()?, value))
            })
            .collect();
        let service = fields.last().is_some_and(|(k, _)| k == "services");
        let compose = compose_name || service;
        let command = fields
            .first()
            .filter(|(k, _)| {
                (matches!(k.as_str(), "command" | "entrypoint")
                    && ((service && fields.len() == 3) || (compose_name && fields.len() <= 2)))
                    || (compose
                        && k == "test"
                        && fields.get(1).is_some_and(|(k, _)| k == "healthcheck"))
            })
            .map(|(key, v)| (*v, key.as_str()));
        let node: Node<'_> = command
            .map(|(v, _)| v)
            .or_else(|| {
                ancestors.clone().find(|a| {
                    matches!(
                        a.kind(),
                        "plain_scalar"
                            | "double_quote_scalar"
                            | "single_quote_scalar"
                            | "block_scalar"
                            | "comment"
                    )
                })
            })
            .ok_or_else(|| invalid("YAML 占位符须位于标量内"))?;
        let raw = &text[node.byte_range()];
        let rendered = if node.kind() == "comment" {
            slots.replace(raw, |v| v.replace(['\u{2028}', '\u{2029}'], " "))
        } else if node.kind() == "plain_scalar"
            && node.byte_range() == (start..end)
            && matches!(
                entry.kind,
                PlaceholderKind::Boolean | PlaceholderKind::Integer | PlaceholderKind::Number
            )
        {
            format_bare_json_placeholder(entry)?
        } else if let Some((_, field)) = command {
            compose_argv(text, node, field, slots)?
        } else {
            let literal = yaml_value(text, node)?;
            let value = slots.replace(
                literal
                    .as_str()
                    .ok_or_else(|| invalid("无效 YAML 字符串标量"))?,
                |v| data(v, compose),
            );
            // Preserve conventional plain slugs. Ambiguous values (including YAML 1.1
            // booleans) and all punctuation-bearing answers use an explicit string.
            if node.kind() == "plain_scalar"
                && value.starts_with(|c: char| c.is_ascii_alphabetic())
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                && !matches!(
                    value.to_ascii_lowercase().as_str(),
                    "y" | "n" | "on" | "off" | "yes" | "no" | "null" | "true" | "false"
                )
            {
                value
            } else {
                yaml_json(&value)
            }
        };
        out.push_str(&text[prev..node.start_byte()]);
        out.push_str(&rendered);
        prev = node.end_byte();
    }
    out.push_str(&text[prev..]);
    Ok(out)
}
