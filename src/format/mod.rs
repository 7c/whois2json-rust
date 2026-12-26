//! Output formatters for the whois2json Rust CLI — mirrors `go/format/format.go`
//! and `ts/src/tools/format.ts` byte-for-byte across all 8 formats + `--color`.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};

/// Canonical field order for result objects (matches Go `keyOrder` and TS `KEY_ORDER`).
const KEY_ORDER: &[&str] = &[
    "time", "query", "tld", "whoisServer", "rdapServer", "outcome", "domain",
    "objectType", "handle", "name", "url", "id", "email", "phone", "status",
    "nameservers", "created", "updated", "expiration", "transferred",
    "ageDays", "expiresInDays", "expiringSoon",
    "registrar", "registrant", "org", "state", "dnssec", "redacted",
    "contacts", "events", "cidr", "startAddress", "endAddress", "ipVersion",
    "type", "country", "startAutnum", "endAutnum", "source", "verify", "error", "errorKind", "retryAfter",
];

fn key_rank(k: &str) -> Option<usize> {
    static RANKS: OnceLock<HashMap<&'static str, usize>> = OnceLock::new();
    let map = RANKS.get_or_init(|| {
        KEY_ORDER
            .iter()
            .enumerate()
            .map(|(i, &k)| (k, i))
            .collect()
    });
    map.get(k).copied()
}

pub fn ordered_keys(m: &Map<String, Value>) -> Vec<&str> {
    let mut ks: Vec<&str> = m.keys().map(|s| s.as_str()).collect();
    ks.sort_by(|a, b| match (key_rank(a), key_rank(b)) {
        (Some(ra), Some(rb)) => ra.cmp(&rb),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.cmp(b),
    });
    ks
}

fn is_container(v: &Value) -> bool {
    matches!(v, Value::Array(_) | Value::Object(_))
}

fn is_empty_container(v: &Value) -> bool {
    match v {
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
        _ => true,
    }
}

fn collapse(rows: &[Value]) -> Value {
    if rows.len() == 1 {
        rows[0].clone()
    } else {
        Value::Array(rows.to_vec())
    }
}

/// Pick the requested output format from parsed CLI flags (default: `"json"`).
pub fn pick_format(flags: &HashMap<&str, bool>) -> &'static str {
    for f in ["ndjson", "compact", "csv", "yaml", "xml", "md", "text"] {
        if flags.get(f).copied().unwrap_or(false) {
            return f;
        }
    }
    "json"
}

/// Render `rows` in the requested format. `color` applies to JSON only.
pub fn format_output(rows: &[Value], format: &str, color: bool) -> String {
    if (format == "json" || format.is_empty()) && color {
        return colorize_json(&collapse(rows));
    }
    match format {
        "ndjson" => rows
            .iter()
            .map(json_compact)
            .collect::<Vec<_>>()
            .join("\n"),
        "compact" => json_compact(&collapse(rows)),
        "csv" => to_csv(rows),
        "yaml" => to_yaml(&collapse(rows), 0).trim_end_matches('\n').to_string(),
        "xml" => to_xml(&collapse(rows)),
        "md" => to_markdown(&collapse(rows)).trim_end_matches('\n').to_string(),
        "text" => to_text(&collapse(rows), 0).trim_end_matches('\n').to_string(),
        _ => json_pretty(&collapse(rows), 0),
    }
}

/* ----------------------------- JSON ----------------------------- */

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r"\\"),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!(r"\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn scalar_json(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => if *b { "true" } else { "false" }.into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => json_string(s),
        _ => json_string(&v.to_string()),
    }
}

fn scalar_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => if *b { "true" } else { "false" }.into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        _ => v.to_string(),
    }
}

pub fn json_compact(v: &Value) -> String {
    match v {
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(json_compact).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(m) => {
            let ks = ordered_keys(m);
            let parts: Vec<String> = ks
                .into_iter()
                .map(|k| format!("{}:{}", json_string(k), json_compact(&m[k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        _ => scalar_json(v),
    }
}

fn json_pretty(v: &Value, indent: usize) -> String {
    let pad = "  ".repeat(indent);
    let pad1 = "  ".repeat(indent + 1);
    match v {
        Value::Array(a) => {
            if a.is_empty() {
                return "[]".into();
            }
            let parts: Vec<String> = a
                .iter()
                .map(|x| format!("{pad1}{}", json_pretty(x, indent + 1)))
                .collect();
            format!("[\n{}\n{pad}]", parts.join(",\n"))
        }
        Value::Object(m) => {
            let ks = ordered_keys(m);
            if ks.is_empty() {
                return "{}".into();
            }
            let parts: Vec<String> = ks
                .into_iter()
                .map(|k| format!("{pad1}{}: {}", json_string(k), json_pretty(&m[k], indent + 1)))
                .collect();
            format!("{{\n{}\n{pad}}}", parts.join(",\n"))
        }
        _ => scalar_json(v),
    }
}

/* ----------------------------- colored JSON ----------------------------- */

fn ansi(code: &str, s: &str) -> String {
    format!("\x1b[{code}m{s}\x1b[0m")
}

fn colorize_json(v: &Value) -> String {
    color_walk(v, 0, "")
}

fn color_walk(v: &Value, indent: usize, key: &str) -> String {
    let pad = "  ".repeat(indent);
    let pad1 = "  ".repeat(indent + 1);
    let comma = format!("{}\n", ansi("2", ","));
    match v {
        Value::Array(a) => {
            if a.is_empty() {
                return ansi("2", "[]");
            }
            let parts: Vec<String> = a
                .iter()
                .map(|x| format!("{pad1}{}", color_walk(x, indent + 1, key)))
                .collect();
            format!(
                "{}\n{}\n{pad}{}",
                ansi("2", "["),
                parts.join(&comma),
                ansi("2", "]")
            )
        }
        Value::Object(m) => {
            let ks = ordered_keys(m);
            if ks.is_empty() {
                return ansi("2", "{}");
            }
            let parts: Vec<String> = ks
                .into_iter()
                .map(|k| {
                    format!(
                        "{pad1}{}{}{}",
                        ansi("36", &json_string(k)),
                        ansi("2", ": "),
                        color_walk(&m[k], indent + 1, k)
                    )
                })
                .collect();
            format!(
                "{}\n{}\n{pad}{}",
                ansi("2", "{"),
                parts.join(&comma),
                ansi("2", "}")
            )
        }
        _ => color_scalar(v, key),
    }
}

fn color_scalar(v: &Value, key: &str) -> String {
    match v {
        Value::Null => ansi("90", "null"),
        Value::Bool(b) => ansi("35", if *b { "true" } else { "false" }),
        Value::Number(n) => ansi("33", &n.to_string()),
        Value::String(x) => {
            let s = json_string(x);
            if key == "outcome" {
                let code = match x.as_str() {
                    "registered" => Some("1;32"),
                    "free" => Some("1;94"),
                    "reserved" => Some("1;33"),
                    "premium" => Some("1;95"),
                    "invalid" => Some("31"),
                    "error" => Some("1;31"),
                    _ => None,
                };
                if let Some(c) = code {
                    return ansi(c, &s);
                }
            }
            if key == "source" {
                return ansi(if x == "rdap" { "36" } else { "33" }, &s);
            }
            if key == "error" {
                return ansi("31", &s);
            }
            ansi("32", &s)
        }
        _ => ansi("32", &json_string(&v.to_string())),
    }
}

/* ----------------------------- YAML ----------------------------- */

fn yaml_needs_quote(s: &str) -> bool {
    static RE_NUM: OnceLock<Regex> = OnceLock::new();
    static RE_SPEC: OnceLock<Regex> = OnceLock::new();
    let re_num = RE_NUM.get_or_init(|| Regex::new(r"^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$").unwrap());
    let re_spec = RE_SPEC.get_or_init(|| Regex::new(r#"[:#\[\]{}",&*!|>%@`?]"#).unwrap());

    if s.is_empty() || s.trim() != s || re_spec.is_match(s) || s.starts_with('-') || s.contains('\n') || s.contains('\t') {
        return true;
    }
    if matches!(
        s.to_ascii_lowercase().as_str(),
        "true" | "false" | "null" | "~" | "yes" | "no" | "on" | "off"
    ) {
        return true;
    }
    re_num.is_match(s)
}

fn yaml_scalar(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => if *b { "true" } else { "false" }.into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            if yaml_needs_quote(s) {
                json_string(s)
            } else {
                s.clone()
            }
        }
        _ => v.to_string(),
    }
}

fn to_yaml(v: &Value, indent: usize) -> String {
    let pad = "  ".repeat(indent);
    match v {
        Value::Array(a) => {
            if a.is_empty() {
                return format!("{pad}[]\n");
            }
            let mut out = String::new();
            for item in a {
                if is_container(item) && !is_empty_container(item) {
                    let child = to_yaml(item, indent + 1);
                    let child = child.trim_end_matches('\n');
                    let lines: Vec<&str> = child.split('\n').collect();
                    let skip = (indent + 1) * 2;
                    let first = if lines[0].len() >= skip {
                        &lines[0][skip..]
                    } else {
                        lines[0]
                    };
                    out.push_str(&format!("{pad}- {first}\n"));
                    for l in &lines[1..] {
                        out.push_str(l);
                        out.push('\n');
                    }
                } else {
                    out.push_str(&format!("{pad}- {}\n", yaml_scalar(item)));
                }
            }
            out
        }
        Value::Object(m) => {
            let ks = ordered_keys(m);
            if ks.is_empty() {
                return format!("{pad}{{}}\n");
            }
            let mut out = String::new();
            for k in ks {
                let val = &m[k];
                if is_container(val) && !is_empty_container(val) {
                    out.push_str(&format!("{pad}{k}:\n{}", to_yaml(val, indent + 1)));
                } else {
                    out.push_str(&format!("{pad}{k}: {}\n", yaml_scalar(val)));
                }
            }
            out
        }
        _ => format!("{pad}{}\n", yaml_scalar(v)),
    }
}

/* ----------------------------- XML ----------------------------- */

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn xml_tag(name: &str) -> &str {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[A-Za-z_][\w.-]*$").unwrap());
    if re.is_match(name) {
        name
    } else {
        "item"
    }
}

fn xml_node(tag: &str, v: &Value, indent: usize) -> String {
    let pad = "  ".repeat(indent);
    let t = xml_tag(tag);
    match v {
        Value::Null => format!("{pad}<{t}/>"),
        Value::Array(a) => {
            if a.is_empty() {
                return format!("{pad}<{t}/>");
            }
            a.iter()
                .map(|x| xml_node(t, x, indent))
                .collect::<Vec<_>>()
                .join("\n")
        }
        Value::Object(m) => {
            let inner = ordered_keys(m)
                .into_iter()
                .map(|k| xml_node(k, &m[k], indent + 1))
                .collect::<Vec<_>>()
                .join("\n");
            format!("{pad}<{t}>\n{inner}\n{pad}</{t}>")
        }
        _ => format!("{pad}<{t}>{}</{t}>", xml_esc(&scalar_string(v))),
    }
}

fn to_xml(v: &Value) -> String {
    let head = r#"<?xml version="1.0" encoding="UTF-8"?>"#;
    if let Value::Array(a) = v {
        let items = a
            .iter()
            .map(|x| xml_node("result", x, 1))
            .collect::<Vec<_>>()
            .join("\n");
        format!("{head}\n<results>\n{items}\n</results>")
    } else {
        format!("{head}\n{}", xml_node("result", v, 0))
    }
}

/* ----------------------------- Markdown ----------------------------- */

fn md_inline(v: &Value) -> String {
    if v.is_null() {
        return "`null`".into();
    }
    scalar_string(v).replace('|', r"\|")
}

fn md_title(m: &Map<String, Value>) -> String {
    for k in ["domain", "query", "handle", "objectType"] {
        if let Some(v) = m.get(k) {
            if !v.is_null() {
                return scalar_string(v);
            }
        }
    }
    "result".into()
}

fn all_scalars(a: &[Value]) -> bool {
    a.iter().all(|x| !is_container(x))
}

fn md_object(m: &Map<String, Value>, level: usize) -> String {
    let mut scalars = Vec::new();
    let mut sections = Vec::new();
    for k in ordered_keys(m) {
        let v = &m[k];
        match v {
            Value::Array(a) if all_scalars(a) => {
                let cells: Vec<String> = a.iter().map(md_inline).collect();
                scalars.push(format!("| {k} | {} |", cells.join(", ")));
            }
            Value::Array(a) => {
                let parts: Vec<String> = a
                    .iter()
                    .map(|x| match x {
                        Value::Object(mm) => md_object(mm, level + 1),
                        _ => md_inline(x),
                    })
                    .collect();
                sections.push(format!("{} {k}\n\n{}", "#".repeat(level + 1), parts.join("\n\n")));
            }
            Value::Object(mm) => {
                sections.push(format!("{} {k}\n\n{}", "#".repeat(level + 1), md_object(mm, level + 1)));
            }
            _ => {
                scalars.push(format!("| {k} | {} |", md_inline(v)));
            }
        }
    }
    let mut blocks = Vec::new();
    if !scalars.is_empty() {
        blocks.push(format!("| field | value |\n| --- | --- |\n{}", scalars.join("\n")));
    }
    blocks.extend(sections);
    blocks.join("\n\n")
}

fn to_markdown(v: &Value) -> String {
    match v {
        Value::Array(a) => a
            .iter()
            .map(|x| match x {
                Value::Object(mm) => format!("## {}\n\n{}", md_title(mm), md_object(mm, 2)),
                _ => md_inline(x),
            })
            .collect::<Vec<_>>()
            .join("\n\n---\n\n"),
        Value::Object(mm) => format!("# {}\n\n{}", md_title(mm), md_object(mm, 1)),
        _ => md_inline(v),
    }
}

/* ----------------------------- text ----------------------------- */

fn to_text(v: &Value, indent: usize) -> String {
    let pad = "  ".repeat(indent);
    match v {
        Value::Array(a) => {
            if a.is_empty() {
                return format!("{pad}(none)\n");
            }
            let mut out = String::new();
            for item in a {
                if is_container(item) {
                    out.push_str(&format!("{pad}-\n{}", to_text(item, indent + 1)));
                } else {
                    out.push_str(&format!("{pad}- {}\n", scalar_string(item)));
                }
            }
            out
        }
        Value::Object(m) => {
            let mut out = String::new();
            for k in ordered_keys(m) {
                let val = &m[k];
                if is_container(val) && !is_empty_container(val) {
                    out.push_str(&format!("{pad}{k}:\n{}", to_text(val, indent + 1)));
                } else {
                    out.push_str(&format!("{pad}{k}: {}\n", scalar_string(val)));
                }
            }
            out
        }
        _ => format!("{pad}{}\n", scalar_string(v)),
    }
}

/* ----------------------------- CSV ----------------------------- */

fn flatten(
    m: &Map<String, Value>,
    prefix: &str,
    out: &mut HashMap<String, String>,
    order: &mut Vec<String>,
) {
    for k in ordered_keys(m) {
        let v = &m[k];
        let key = if prefix.is_empty() {
            k.to_string()
        } else {
            format!("{prefix}.{k}")
        };
        match v {
            Value::Array(a) => {
                let s = if all_scalars(a) {
                    a.iter().map(scalar_string).collect::<Vec<_>>().join("; ")
                } else {
                    json_compact(v)
                };
                if !out.contains_key(&key) {
                    order.push(key.clone());
                }
                out.insert(key, s);
            }
            Value::Object(mm) => flatten(mm, &key, out, order),
            _ => {
                if !out.contains_key(&key) {
                    order.push(key.clone());
                }
                out.insert(key, scalar_string(v));
            }
        }
    }
}

fn csv_cell(s: &str) -> String {
    if s.contains('"') || s.contains(',') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn to_csv(rows: &[Value]) -> String {
    let mut flats = Vec::with_capacity(rows.len());
    let mut cols = Vec::new();
    let mut seen = HashSet::new();
    for r in rows {
        let mut f = HashMap::new();
        let mut order = Vec::new();
        if let Value::Object(m) = r {
            flatten(m, "", &mut f, &mut order);
        } else {
            f.insert("value".into(), scalar_string(r));
            order.push("value".into());
        }
        for c in order {
            if seen.insert(c.clone()) {
                cols.push(c);
            }
        }
        flats.push(f);
    }
    let header = cols.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(",");
    let mut lines = vec![header];
    for f in flats {
        let row = cols
            .iter()
            .map(|c| csv_cell(f.get(c).map(|s| s.as_str()).unwrap_or("")))
            .collect::<Vec<_>>()
            .join(",");
        lines.push(row);
    }
    lines.join("\n")
}
