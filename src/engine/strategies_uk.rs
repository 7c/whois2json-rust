//! Named strategies for .uk (Nominet) — the controlled escape hatch mirroring
//! `ts/src/engine/strategies/uk.ts` and `go/engine/strategies_uk.go`.

use std::collections::HashSet;
use std::sync::OnceLock;

use chrono::{Datelike, NaiveDate, TimeZone, Utc};
use regex::Regex;
use serde_json::{json, Map, Value};

use super::WhoisError;

fn uk_lines(raw: &str) -> Vec<String> {
    raw.split('\n')
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with("--"))
        .collect()
}

fn index_prefix(lines: &[String], prefix: &str) -> Option<usize> {
    lines.iter().position(|l| l.starts_with(prefix))
}

fn uk_month(mon: &str) -> Option<u32> {
    match mon {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn parse_uk_date(s: &str) -> Result<String, WhoisError> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 {
        return Err(WhoisError::new(format!("uk: bad date {s}")));
    }
    let day: u32 = parts[0]
        .parse()
        .map_err(|_| WhoisError::new(format!("uk: invalid date {s}")))?;
    let mon = uk_month(parts[1])
        .ok_or_else(|| WhoisError::new(format!("uk: unknown month {}", parts[1])))?;
    let year: i32 = parts[2]
        .parse()
        .map_err(|_| WhoisError::new(format!("uk: invalid date {s}")))?;
    let nd = NaiveDate::from_ymd_opt(year, mon, day)
        .ok_or_else(|| WhoisError::new(format!("uk: invalid date {s}")))?;
    if nd.year() != year || nd.month() != mon || nd.day() != day {
        return Err(WhoisError::new(format!("uk: invalid date {s}")));
    }
    let dt = Utc.from_utc_datetime(&nd.and_hms_opt(0, 0, 0).unwrap());
    Ok(dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
}

fn re_uk_date_line() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(Registered on|Expiry date|Last updated):(.*)$").unwrap())
}

fn re_uk_status_line() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^Registration status:\s*(.*)$").unwrap())
}

fn re_uk_status_header() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^Registration status:\s*").unwrap())
}

fn re_uk_ns() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([\w.-]+)\s*(.*)?$").unwrap())
}

fn re_uk_registrar() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^Registrar:\s*(.*)$").unwrap())
}

fn re_uk_tag() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[Tag\s*=\s*([\w-]+)\]$").unwrap())
}

fn re_uk_url() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^URL:\s*(.*)$").unwrap())
}

/// uk-dates: extract registered/expiry/lastUpdated from the "Relevant dates:" block.
pub fn uk_date(raw: &str, spec: &Map<String, Value>) -> Result<Value, WhoisError> {
    let field = spec.get("field").and_then(|v| v.as_str()).unwrap_or("");
    let want = match field {
        "registered" => "Registered on",
        "expiry" => "Expiry date",
        "lastUpdated" => "Last updated",
        _ => "",
    };
    let lines = uk_lines(raw);
    let Some(start) = index_prefix(&lines, "Relevant dates:") else {
        return Ok(Value::Null);
    };
    for line in &lines[start + 1..] {
        if line.starts_with("Registration status:") || line.starts_with("Name servers:") {
            break;
        }
        let Some(caps) = re_uk_date_line().captures(line) else {
            continue;
        };
        if caps.get(1).map(|m| m.as_str().trim()).unwrap_or("") != want {
            continue;
        }
        let date_str = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("");
        if date_str.eq_ignore_ascii_case("before aug-1996") {
            if field == "registered" {
                return Ok(Value::Null);
            }
            return Err(WhoisError::new("uk: unexpected \"before aug-1996\""));
        }
        return Ok(Value::String(parse_uk_date(date_str)?));
    }
    Ok(Value::Null)
}

/// uk-status: map Nominet's semantic "Registration status:" text to canonical codes.
pub fn uk_status(raw: &str, status_codes: &HashSet<String>) -> Result<Value, WhoisError> {
    let lines = uk_lines(raw);
    let Some(start) = index_prefix(&lines, "Registration status:") else {
        return Ok(Value::Null);
    };
    let mut items: Vec<String> = Vec::new();
    for line in &lines[start + 1..] {
        if line.starts_with("Name servers:") || line.starts_with("Registrar:") {
            break;
        }
        if line.contains("*** This registration has been SUSPENDED. ***") {
            items.push("serverHold".to_string());
            continue;
        }
        let Some(caps) = re_uk_status_line().captures(line) else {
            continue;
        };
        let text = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
        if text == "Registered until expiry date." {
            items.push("ok".to_string());
        } else if text == "No longer required" {
            items.push("pendingDelete".to_string());
        } else if text == "Renewal required." || text == "No registration status listed." {
            // not a technical status
        } else if status_codes.contains(text) {
            items.push(text.to_string());
        } else {
            return Err(WhoisError::new(format!(
                "uk: unrecognized registration status \"{text}\""
            )));
        }
    }
    let header_text = re_uk_status_header()
        .replace(&lines[start], "")
        .trim()
        .to_string();
    if header_text == "Registered until expiry date." {
        items.insert(0, "ok".to_string());
    } else if header_text == "No longer required" {
        items.insert(0, "pendingDelete".to_string());
    } else if header_text.contains("SUSPENDED") {
        items.insert(0, "serverHold".to_string());
    }

    let mut seen = HashSet::new();
    let mut codes = Vec::new();
    for c in items {
        if seen.insert(c.clone()) {
            codes.push(Value::String(c));
        }
    }
    if codes.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(Value::Array(codes))
    }
}

/// uk-nameservers: extract hostnames from the "Name servers:" block until footer.
pub fn uk_nameservers(raw: &str) -> Value {
    let lines = uk_lines(raw);
    let Some(start) = index_prefix(&lines, "Name servers:") else {
        return Value::Null;
    };
    let mut out = Vec::new();
    for line in &lines[start + 1..] {
        if line.starts_with("WHOIS lookup made at") {
            break;
        }
        if let Some(caps) = re_uk_ns().captures(line) {
            if let Some(m) = caps.get(1) {
                let s = m.as_str();
                if !s.is_empty() {
                    out.push(Value::String(s.to_string()));
                }
            }
        }
    }
    if out.is_empty() {
        Value::Null
    } else {
        Value::Array(out)
    }
}

/// uk-registrar: extract "Registrar:" with optional [Tag=ID] and following "URL:" line.
pub fn uk_registrar(raw: &str) -> Value {
    let lines = uk_lines(raw);
    let Some(i) = index_prefix(&lines, "Registrar:") else {
        return Value::Null;
    };
    if lines[i].contains("No registrar listed") {
        return Value::Null;
    }
    let Some(caps) = re_uk_registrar().captures(&lines[i]) else {
        return Value::Null;
    };
    let raw_name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    if raw_name.is_empty() {
        return Value::Null;
    }
    let mut name = raw_name.trim().to_string();
    let mut id: Value = Value::Null;
    if let Some(tcaps) = re_uk_tag().captures(&name) {
        if let Some(m) = tcaps.get(1) {
            id = Value::String(m.as_str().to_string());
        }
        if let Some(full) = tcaps.get(0) {
            name = name.replacen(full.as_str(), "", 1).trim().to_string();
        }
    }
    let mut url: Value = Value::Null;
    if i + 1 < lines.len() {
        if let Some(ucaps) = re_uk_url().captures(&lines[i + 1]) {
            if let Some(m) = ucaps.get(1) {
                let u = m.as_str().trim();
                if !u.is_empty() {
                    url = Value::String(u.to_string());
                }
            }
        }
    }
    json!({
        "name": name,
        "url": url,
        "id": id,
        "email": Value::Null,
        "phone": Value::Null,
    })
}
