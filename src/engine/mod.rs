//! Declarative per-TLD WHOIS rule engine — Rust port of `ts/src/engine/whoisEngine.ts`
//! and `go/engine/engine.go`. Interprets `data/rules.generated.json` identically.

pub mod strategies_uk;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use chrono::{DateTime, Duration, NaiveDate, TimeZone, Utc};
use regex::Regex;
use serde_json::{Map, Value};

/// Parse error equivalent to the TS engine throwing / Go `whoisErr`.
#[derive(Debug, Clone)]
pub struct WhoisError(pub String);

impl WhoisError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for WhoisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for WhoisError {}

/// Declarative per-suffix / delegated sub-registry server override from `rules/overrides.yaml`.
#[derive(Debug, Clone)]
pub struct ServerOverride {
    pub whois_server: Option<String>,
    pub rdap_server: Option<String>,
    pub rule: Option<String>,
    pub unsupported: bool,
    pub error_kind: Option<String>,
    pub note: Option<String>,
}

/// Compiled rule bundle loaded from `data/rules.generated.json`.
#[derive(Debug, Clone)]
pub struct RuleEngine {
    pub status_codes: HashSet<String>,
    pub status_maps: HashMap<String, HashMap<String, String>>,
    pub whois_rules: HashMap<String, Map<String, Value>>,
    pub overrides: HashMap<String, ServerOverride>,
}

impl RuleEngine {
    /// Load from raw JSON string (e.g. embedded `dataset::RULES_JSON`).
    pub fn from_json(json_str: &str) -> Result<Self, WhoisError> {
        let root: Value = serde_json::from_str(json_str)
            .map_err(|e| WhoisError::new(format!("invalid rules json: {e}")))?;

        let mut status_codes = HashSet::new();
        if let Some(arr) = root.pointer("/status/codes").and_then(|v| v.as_array()) {
            for c in arr {
                if let Some(s) = c.as_str() {
                    status_codes.insert(s.to_string());
                }
            }
        }

        let mut status_maps = HashMap::new();
        if let Some(maps) = root.pointer("/status/maps").and_then(|v| v.as_object()) {
            for (name, mval) in maps {
                let mut m = HashMap::new();
                if let Some(obj) = mval.as_object() {
                    for (k, v) in obj {
                        if let Some(s) = v.as_str() {
                            m.insert(k.clone(), s.to_string());
                        }
                    }
                }
                status_maps.insert(name.clone(), m);
            }
        }

        let mut whois_rules = HashMap::new();
        if let Some(whois) = root.get("whois").and_then(|v| v.as_object()) {
            for (tld, rval) in whois {
                if let Some(obj) = rval.as_object() {
                    whois_rules.insert(tld.clone(), obj.clone());
                }
            }
        }

        let mut overrides = HashMap::new();
        if let Some(ovs) = root.get("overrides").and_then(|v| v.as_object()) {
            for (suffix, val) in ovs {
                if let Some(obj) = val.as_object() {
                    overrides.insert(
                        suffix.to_lowercase(),
                        ServerOverride {
                            whois_server: obj.get("whoisServer").and_then(|v| v.as_str()).map(|s| s.to_string()),
                            rdap_server: obj.get("rdapServer").and_then(|v| v.as_str()).map(|s| s.to_string()),
                            rule: obj.get("rule").and_then(|v| v.as_str()).map(|s| s.to_string()),
                            unsupported: obj.get("unsupported").and_then(|v| v.as_bool()).unwrap_or(false),
                            error_kind: obj.get("errorKind").and_then(|v| v.as_str()).map(|s| s.to_string()),
                            note: obj.get("note").and_then(|v| v.as_str()).map(|s| s.to_string()),
                        },
                    );
                }
            }
        }

        Ok(Self {
            status_codes,
            status_maps,
            whois_rules,
            overrides,
        })
    }

    /// Longest-matching suffix override for `domain` (e.g. `ukserp.ac.uk` → `ac.uk`, `police.uk` → `police.uk`).
    pub fn find_override(&self, domain: &str) -> Option<&ServerOverride> {
        let low = domain.trim().trim_end_matches('.').to_lowercase();
        let labels: Vec<&str> = low.split('.').collect();
        for i in 0..labels.len() {
            let suffix = labels[i..].join(".");
            if let Some(ov) = self.overrides.get(&suffix) {
                return Some(ov);
            }
        }
        None
    }

    /// Load from a file path on disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, WhoisError> {
        let s = fs::read_to_string(path.as_ref())
            .map_err(|e| WhoisError::new(format!("read rules: {e}")))?;
        Self::from_json(&s)
    }

    pub fn has_rule(&self, tld: &str) -> bool {
        self.whois_rules.contains_key(tld)
    }

    /// Interpret the WHOIS rule for `tld` against `raw` → canonical JSON object.
    pub fn run(
        &self,
        domain: &str,
        tld: &str,
        whois_server: &str,
        raw: &str,
    ) -> Result<Map<String, Value>, WhoisError> {
        let rule = self
            .whois_rules
            .get(tld)
            .ok_or_else(|| WhoisError::new(format!("no rule for {tld}")))?;

        if let Some(ws) = rule.get("expectWhoisServer").and_then(|v| v.as_str()) {
            if ws != whois_server {
                return Err(WhoisError::new("unexpected whois server"));
            }
        }
        if let Some(rc) = rule.get("requireContains").and_then(|v| v.as_array()) {
            for m in rc {
                if let Some(s) = m.as_str() {
                    if !raw.contains(s) {
                        return Err(WhoisError::new("missing required marker"));
                    }
                }
            }
        }

        let det = detect(rule, raw, domain)?;
        match det.outcome.as_str() {
            "free" | "reserved" | "premium" | "invalid" => {
                let mut out = Map::new();
                out.insert("outcome".into(), Value::String(det.outcome));
                Ok(out)
            }
            "error" => {
                let mut out = Map::new();
                out.insert("outcome".into(), Value::String("error".into()));
                let msg = if det.message.is_empty() {
                    "server error".to_string()
                } else {
                    det.message
                };
                out.insert("error".into(), Value::String(msg));
                if let Some(kind) = det.error_kind {
                    out.insert("errorKind".into(), Value::String(kind));
                }
                Ok(out)
            }
            "registered" => self.build_registered(rule, raw, det.fixed_status),
            other => Err(WhoisError::new(format!("unhandled outcome {other}"))),
        }
    }

    fn build_registered(
        &self,
        rule: &Map<String, Value>,
        raw: &str,
        fixed: Option<Vec<String>>,
    ) -> Result<Map<String, Value>, WhoisError> {
        let ex = rule.get("extract").and_then(|v| v.as_object());
        let mut out = Map::new();
        out.insert("outcome".into(), Value::String("registered".into()));

        for k in ["created", "updated", "expiration"] {
            let d = self.field_date(raw, ex, k)?;
            out.insert(k.into(), d);
        }

        let ns_val = self.field_nameservers(raw, ex)?;
        let ns_norm = match ns_val {
            Value::Array(arr) => {
                // Canonical-model invariant: nameservers are lowercased.
                let lowered: Vec<Value> = arr
                    .into_iter()
                    .filter_map(|v| v.as_str().map(|s| Value::String(s.to_lowercase())))
                    .collect();
                if lowered.is_empty() {
                    Value::Null
                } else {
                    Value::Array(lowered)
                }
            }
            _ => Value::Null,
        };
        out.insert("nameservers".into(), ns_norm);

        let status_val = if let Some(codes) = fixed {
            self.map_fixed(&codes)?
        } else {
            self.field_status(raw, ex)?
        };
        out.insert("status".into(), status_val);

        let reg_val = self.field_registrar(raw, ex)?;
        out.insert("registrar".into(), reg_val);

        if let Some(ex_map) = ex {
            if let Some(hs) = ex_map.get("handle").and_then(|v| v.as_object()) {
                if let Some(k) = hs.get("kv").and_then(|v| v.as_str()) {
                    out.insert(
                        "handle".into(),
                        kv(raw, k).map(Value::String).unwrap_or(Value::Null),
                    );
                }
            }
            if let Some(ds) = ex_map.get("dnssec").and_then(|v| v.as_object()) {
                out.insert("dnssec".into(), field_dnssec(raw, ds));
            }
            if ex_map.get("transferred").and_then(|v| v.as_object()).is_some() {
                let d = self.field_date(raw, ex, "transferred")?;
                out.insert("transferred".into(), d);
            }
            if let Some(rs) = ex_map.get("registrant").and_then(|v| v.as_object()) {
                out.insert("registrant".into(), field_registrant(raw, rs));
            }
        }

        if is_required(ex, "created") && out.get("created") == Some(&Value::Null) {
            return Err(WhoisError::new("missing Creation Date"));
        }
        if is_required(ex, "expiration") && out.get("expiration") == Some(&Value::Null) {
            return Err(WhoisError::new("missing Expiry Date"));
        }
        if is_registrar_name_required(ex) && out.get("registrar") == Some(&Value::Null) {
            return Err(WhoisError::new("missing Registrar"));
        }
        Ok(out)
    }

    fn call_strategy(&self, raw: &str, spec: &Map<String, Value>) -> Result<Value, WhoisError> {
        let name = spec.get("strategy").and_then(|v| v.as_str()).unwrap_or("");
        match name {
            "uk-dates" => strategies_uk::uk_date(raw, spec),
            "uk-status" => strategies_uk::uk_status(raw, &self.status_codes),
            "uk-nameservers" => Ok(strategies_uk::uk_nameservers(raw)),
            "uk-registrar" => Ok(strategies_uk::uk_registrar(raw)),
            _ => Err(WhoisError::new(format!("unknown strategy {name}"))),
        }
    }

    fn field_date(
        &self,
        raw: &str,
        ex: Option<&Map<String, Value>>,
        key: &str,
    ) -> Result<Value, WhoisError> {
        let Some(spec) = ex.and_then(|m| m.get(key)).and_then(|v| v.as_object()) else {
            return Ok(Value::Null);
        };
        if spec.contains_key("strategy") {
            return self.call_strategy(raw, spec);
        }
        let Some(v) = date_value(raw, spec) else {
            return Ok(Value::Null);
        };
        let fmt = spec.get("date").and_then(|x| x.as_str()).unwrap_or("");
        parse_date_format(&v, fmt).map(Value::String)
    }

    fn field_nameservers(
        &self,
        raw: &str,
        ex: Option<&Map<String, Value>>,
    ) -> Result<Value, WhoisError> {
        let Some(spec) = ex
            .and_then(|m| m.get("nameservers"))
            .and_then(|v| v.as_object())
        else {
            return Ok(Value::Null);
        };
        if spec.contains_key("strategy") {
            return self.call_strategy(raw, spec);
        }
        let trans = str_vec(spec.get("transform"));
        let mut ns = Vec::new();
        if let Some(sec) = spec.get("section").and_then(|v| v.as_object()) {
            for l in section_lines(raw, sec) {
                let v = apply_transforms(l.trim(), &trans);
                if !v.is_empty() {
                    ns.push(Value::String(v));
                }
            }
        } else if let Some(pat) = spec.get("regex").and_then(|v| v.as_str()) {
            let re = cached_re(&format!("(?im){pat}"));
            for caps in re.captures_iter(raw) {
                if let Some(m) = caps.get(1) {
                    let v = apply_transforms(m.as_str().trim(), &trans);
                    if !v.is_empty() {
                        ns.push(Value::String(v));
                    }
                }
            }
        } else if let Some(k) = spec.get("kvMulti").and_then(|v| v.as_str()) {
            for v in kv_multi(raw, k) {
                ns.push(Value::String(apply_transforms(&v, &trans)));
            }
        }
        if ns.is_empty() {
            Ok(Value::Null)
        } else {
            Ok(Value::Array(ns))
        }
    }

    fn field_status(
        &self,
        raw: &str,
        ex: Option<&Map<String, Value>>,
    ) -> Result<Value, WhoisError> {
        let Some(spec) = ex.and_then(|m| m.get("status")).and_then(|v| v.as_object()) else {
            return Ok(Value::Null);
        };
        if spec.contains_key("strategy") {
            return self.call_strategy(raw, spec);
        }
        let k = spec.get("kvMulti").and_then(|v| v.as_str()).unwrap_or("");
        let trans = str_vec(spec.get("transform"));
        let map_name = spec.get("map").and_then(|v| v.as_str()).unwrap_or("epp");
        let mut values = if let Some(pat) = spec.get("regex").and_then(|v| v.as_str()) {
            let re = cached_re(&format!("(?im){pat}"));
            let mut v = Vec::new();
            for caps in re.captures_iter(raw) {
                if let Some(m) = caps.get(1) {
                    let s = m.as_str().trim();
                    if !s.is_empty() {
                        v.push(s.to_string());
                    }
                }
            }
            v
        } else if k.is_empty() {
            Vec::new()
        } else {
            kv_multi(raw, k)
        };
        if let Some(sep) = spec.get("split").and_then(|v| v.as_str()) {
            values = values
                .into_iter()
                .flat_map(|v| {
                    v.split(sep)
                        .map(|s| s.to_string())
                        .collect::<Vec<String>>()
                })
                .collect();
        }
        let mut items = Vec::new();
        for t in values {
            let tok = apply_transforms(&t, &trans);
            if let Some(canon) = self.map_status(&tok, map_name) {
                items.push(Value::String(canon));
            }
        }
        if items.is_empty() {
            Ok(Value::Null)
        } else {
            Ok(Value::Array(items))
        }
    }

    fn field_registrar(
        &self,
        raw: &str,
        ex: Option<&Map<String, Value>>,
    ) -> Result<Value, WhoisError> {
        let Some(spec) = ex
            .and_then(|m| m.get("registrar"))
            .and_then(|v| v.as_object())
        else {
            return Ok(Value::Null);
        };
        if spec.contains_key("strategy") {
            return self.call_strategy(raw, spec);
        }
        let owned_scope: String;
        let scope: &str = if let Some(sec) = spec.get("section").and_then(|v| v.as_object()) {
            let lines = section_lines(raw, sec);
            if spec.get("firstLine").and_then(|v| v.as_bool()) == Some(true) {
                for l in lines {
                    let t = l.trim();
                    if !t.is_empty() {
                        let mut m = Map::new();
                        m.insert("name".into(), Value::String(t.to_string()));
                        m.insert("url".into(), Value::Null);
                        m.insert("id".into(), Value::Null);
                        m.insert("email".into(), Value::Null);
                        m.insert("phone".into(), Value::Null);
                        return Ok(Value::Object(m));
                    }
                }
                return Ok(Value::Null);
            }
            owned_scope = lines.join("\n");
            &owned_scope
        } else {
            raw
        };

        let get_field = |fname: &str| -> Value {
            let Some(k) = spec
                .get(fname)
                .and_then(|v| v.as_object())
                .and_then(|o| o.get("kv"))
                .and_then(|v| v.as_str())
            else {
                return Value::Null;
            };
            kv(scope, k).map(Value::String).unwrap_or(Value::Null)
        };

        let n = get_field("name");
        let u = get_field("url");
        let id = get_field("id");
        let e = get_field("email");
        let p = get_field("phone");
        let ws = get_field("whoisServer");
        if n.is_null() && u.is_null() && id.is_null() && e.is_null() && p.is_null() && ws.is_null() {
            return Ok(Value::Null);
        }
        let mut m = Map::new();
        m.insert("name".into(), n);
        m.insert("url".into(), u);
        m.insert("id".into(), id);
        m.insert("email".into(), e);
        m.insert("phone".into(), p);
        if !ws.is_null() {
            m.insert("whoisServer".into(), ws);
        }
        Ok(Value::Object(m))
    }

    fn map_status(&self, token: &str, map_name: &str) -> Option<String> {
        let canonical = if let Some(m) = self.status_maps.get(map_name) {
            if !m.is_empty() {
                m.get(token).map(|s| s.as_str()).unwrap_or(token)
            } else {
                token
            }
        } else {
            token
        };
        if self.status_codes.contains(canonical) {
            Some(canonical.to_string())
        } else {
            None
        }
    }

    fn map_fixed(&self, codes: &[String]) -> Result<Value, WhoisError> {
        let mut out = Vec::new();
        for c in codes {
            if !self.status_codes.contains(c) {
                return Err(WhoisError::new(format!("unknown status code {c}")));
            }
            out.push(Value::String(c.clone()));
        }
        if out.is_empty() {
            Ok(Value::Null)
        } else {
            Ok(Value::Array(out))
        }
    }
}

/* ----------------------------- detection ----------------------------- */

struct Detected {
    outcome: String,
    message: String,
    error_kind: Option<String>,
    fixed_status: Option<Vec<String>>,
}

fn detect(rule: &Map<String, Value>, raw: &str, domain: &str) -> Result<Detected, WhoisError> {
    let steps = rule
        .get("detect")
        .and_then(|v| v.as_array())
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    for s in steps {
        let Some(step) = s.as_object() else { continue };
        if let Some(d) = step.get("default").and_then(|v| v.as_str()) {
            if d == "throw" {
                break;
            }
            return Ok(Detected {
                outcome: d.to_string(),
                message: step
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                error_kind: step
                    .get("errorKind")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                fixed_status: opt_str_vec(step.get("status")),
            });
        }
        if let Some(when) = step.get("when").and_then(|v| v.as_object()) {
            if eval_pred(when, raw, domain) {
                return Ok(Detected {
                    outcome: step
                        .get("outcome")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    message: step
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    error_kind: step
                        .get("errorKind")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    fixed_status: opt_str_vec(step.get("status")),
                });
            }
        }
    }
    Err(WhoisError::new("unrecognized WHOIS format"))
}

fn domain_value_matches(actual_raw: &str, domain: &str) -> bool {
    let Some(tok) = actual_raw.split_whitespace().next() else {
        return false;
    };
    let a = tok.trim_matches('.').to_lowercase();
    let d = domain.trim().trim_end_matches('.').to_lowercase();
    if a.is_empty() || d.is_empty() {
        return false;
    }
    if a == d {
        return true;
    }
    let a_labels: Vec<&str> = a.split('.').collect();
    let d_labels: Vec<&str> = d.split('.').collect();
    if a_labels.len() != d_labels.len() || a_labels.len() < 2 {
        return false;
    }
    for (al, dl) in a_labels.iter().zip(d_labels.iter()) {
        if al == dl {
            continue;
        }
        if !al.is_ascii() && dl.starts_with("xn--") {
            continue;
        }
        if !dl.is_ascii() && al.starts_with("xn--") {
            continue;
        }
        return false;
    }
    true
}

fn eval_pred(p: &Map<String, Value>, raw: &str, domain: &str) -> bool {
    let sub = |s: &str| s.replace("{domain}", domain);
    if let Some(v) = p.get("contains").and_then(|x| x.as_str()) {
        return raw.to_lowercase().contains(&sub(v).to_lowercase());
    }
    if let Some(arr) = p.get("containsAny").and_then(|x| x.as_array()) {
        let low = raw.to_lowercase();
        return arr
            .iter()
            .filter_map(|x| x.as_str())
            .any(|s| low.contains(&sub(s).to_lowercase()));
    }
    if let Some(pat) = p.get("matches").and_then(|x| x.as_str()) {
        return cached_re(&format!("(?im){pat}")).is_match(raw);
    }
    if let Some(k) = p.get("keyExists").and_then(|x| x.as_str()) {
        return kv(raw, k).is_some();
    }
    if let Some(k) = p.get("keyMatchesDomain").and_then(|x| x.as_str()) {
        return kv(raw, k)
            .map(|actual| domain_value_matches(&actual, domain))
            .unwrap_or(false);
    }
    if let Some(ke) = p.get("keyEquals").and_then(|x| x.as_object()) {
        let k = ke.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let Some(actual) = kv(raw, k) else {
            return false;
        };
        let expected = sub(ke.get("value").and_then(|v| v.as_str()).unwrap_or(""));
        let ci = ke.get("ci").and_then(|v| v.as_bool()).unwrap_or(false);
        return if ci {
            actual.eq_ignore_ascii_case(&expected)
        } else {
            actual == expected
        };
    }
    if let Some(arr) = p.get("allOf").and_then(|x| x.as_array()) {
        return arr
            .iter()
            .filter_map(|x| x.as_object())
            .all(|subp| eval_pred(subp, raw, domain));
    }
    if let Some(arr) = p.get("anyOf").and_then(|x| x.as_array()) {
        return arr
            .iter()
            .filter_map(|x| x.as_object())
            .any(|subp| eval_pred(subp, raw, domain));
    }
    false
}

/* ----------------------------- primitives ----------------------------- */

fn cached_re(pat: &str) -> Regex {
    static CACHE: OnceLock<Mutex<HashMap<String, Regex>>> = OnceLock::new();
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap();
    if let Some(r) = guard.get(pat) {
        return r.clone();
    }
    let r = Regex::new(pat).expect("valid rule regex");
    guard.insert(pat.to_string(), r.clone());
    r
}

fn kv_pattern(key: &str) -> String {
    format!(r"(?im)^[^\S\r\n]*{}[^\S\r\n]*:[^\S\r\n]*(.+)$", regex::escape(key))
}

fn kv(raw: &str, key: &str) -> Option<String> {
    let re = cached_re(&kv_pattern(key));
    let caps = re.captures(raw)?;
    let v = caps.get(1)?.as_str().trim();
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

fn kv_multi(raw: &str, key: &str) -> Vec<String> {
    let re = cached_re(&kv_pattern(key));
    let mut out = Vec::new();
    for caps in re.captures_iter(raw) {
        if let Some(m) = caps.get(1) {
            let v = m.as_str().trim();
            if !v.is_empty() {
                out.push(v.to_string());
            }
        }
    }
    out
}

fn apply_transforms(v: &str, ts: &[String]) -> String {
    let mut x = v.to_string();
    for t in ts {
        match t.as_str() {
            "trim" => x = x.trim().to_string(),
            "lower" => x = x.to_lowercase(),
            "upper" => x = x.to_uppercase(),
            "firstToken" => {
                if let Some(f) = x.split_whitespace().next() {
                    x = f.to_string();
                }
            }
            "stripTrailingDot" => {
                if let Some(s) = x.strip_suffix('.') {
                    x = s.to_string();
                }
            }
            "stripTrailingComma" => {
                if let Some(s) = x.strip_suffix(',') {
                    x = s.to_string();
                }
            }
            _ => {}
        }
    }
    x
}

fn date_value(raw: &str, spec: &Map<String, Value>) -> Option<String> {
    let scoped: String;
    let scope: &str = if let Some(sec) = spec.get("section").and_then(|v| v.as_object()) {
        scoped = section_lines(raw, sec).join("\n");
        &scoped
    } else {
        raw
    };
    if let Some(k) = spec.get("kv").and_then(|v| v.as_str()) {
        return kv(scope, k);
    }
    if let Some(pat) = spec.get("regex").and_then(|v| v.as_str()) {
        let re = cached_re(&format!("(?im){pat}"));
        let caps = re.captures(scope)?;
        let v = caps.get(1)?.as_str().trim();
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

pub fn clean_non_redacted(v: Option<&str>) -> Value {
    let Some(raw) = v else {
        return Value::Null;
    };
    let s = raw.trim();
    if s.is_empty() {
        return Value::Null;
    }
    let low = s.to_lowercase();
    if matches!(
        low.as_str(),
        "n/a"
            | "none"
            | "-"
            | "private"
            | "private person"
            | "private company"
            | "redacted"
            | "hidden"
            | "hidden!"
            | "not disclosed"
            | "not applicable"
    ) {
        return Value::Null;
    }
    const SUBS: &[&str] = &[
        "redacted",
        "not disclosed",
        "statutory masking",
        "gdpr masked",
        "data protected",
        "hidden personal data",
    ];
    if SUBS.iter().any(|sub| low.contains(sub)) {
        return Value::Null;
    }
    Value::String(s.to_string())
}

fn field_registrant(raw: &str, spec: &Map<String, Value>) -> Value {
    let get = |name: &str| -> Value {
        let Some(k) = spec
            .get(name)
            .and_then(|v| v.as_object())
            .and_then(|o| o.get("kv"))
            .and_then(|v| v.as_str())
        else {
            return Value::Null;
        };
        clean_non_redacted(kv(raw, k).as_deref())
    };
    let org = get("org");
    let country = get("country");
    let state = get("state");
    if org.is_null() && country.is_null() && state.is_null() {
        return Value::Null;
    }
    let mut m = Map::new();
    m.insert("org".into(), org);
    m.insert("country".into(), country);
    m.insert("state".into(), state);
    Value::Object(m)
}

fn field_dnssec(raw: &str, spec: &Map<String, Value>) -> Value {
    let Some(k) = spec.get("kv").and_then(|v| v.as_str()) else {
        return Value::Null;
    };
    let Some(v) = kv(raw, k) else {
        return Value::Null;
    };
    match v.trim().to_lowercase().as_str() {
        "signeddelegation" | "signed delegation" | "signed" | "yes" | "active" | "true"
        | "delegationsigned" | "서명" => Value::Bool(true),
        "unsigned" | "unsigned delegation" | "unsigneddelegation" | "no" | "inactive" | "false"
        | "not signed" | "미서명" => Value::Bool(false),
        _ => Value::Null,
    }
}

fn fmt_iso(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

fn month_index_ci(s: &str) -> Option<u32> {
    match s.to_ascii_lowercase().as_str() {
        "jan" | "january" => Some(1),
        "feb" | "february" => Some(2),
        "mar" | "march" => Some(3),
        "apr" | "april" => Some(4),
        "may" => Some(5),
        "jun" | "june" => Some(6),
        "jul" | "july" => Some(7),
        "aug" | "august" => Some(8),
        "sep" | "sept" | "september" => Some(9),
        "oct" | "october" => Some(10),
        "nov" | "november" => Some(11),
        "dec" | "december" => Some(12),
        _ => None,
    }
}

fn trailing_tz_minutes(tail: &str) -> i64 {
    if tail.is_empty() {
        return 0;
    }
    if let Some(c) = cached_re(r"(?i)(?:GMT|UTC)\s*([+-])([0-9]{1,2})(?::([0-9]{2}))?").captures(tail) {
        let sign: i64 = if &c[1] == "-" { -1 } else { 1 };
        let h: i64 = c[2].parse().unwrap_or(0);
        let m: i64 = c.get(3).and_then(|x| x.as_str().parse().ok()).unwrap_or(0);
        return sign * (h * 60 + m);
    }
    if let Some(c) = cached_re(r"([+-])([0-9]{2}):?([0-9]{2})\b").captures(tail) {
        let sign: i64 = if &c[1] == "-" { -1 } else { 1 };
        let h: i64 = c[2].parse().unwrap_or(0);
        let m: i64 = c[3].parse().unwrap_or(0);
        return sign * (h * 60 + m);
    }
    if let Some(c) = cached_re(r"(?i)\b(JST|KST|CLST|CLT|EEST|EET|CEST|CET|BRT|MSK|IST)\b").captures(tail) {
        return match c[1].to_ascii_uppercase().as_str() {
            "JST" | "KST" => 540,
            "CLST" | "BRT" => -180,
            "CLT" => -240,
            "EEST" | "MSK" => 180,
            "EET" | "CEST" => 120,
            "CET" => 60,
            "IST" => 330,
            _ => 0,
        };
    }
    0
}

fn parse_i32(s: &str, label: &str, v: &str) -> Result<i32, WhoisError> {
    s.parse::<i32>()
        .map_err(|_| WhoisError::new(format!("invalid {label} date {v}")))
}

fn parse_u32(s: &str, label: &str, v: &str) -> Result<u32, WhoisError> {
    s.parse::<u32>()
        .map_err(|_| WhoisError::new(format!("invalid {label} date {v}")))
}

fn parse_opt_u32(m: Option<regex::Match<'_>>, label: &str, v: &str) -> Result<u32, WhoisError> {
    match m {
        Some(x) => parse_u32(x.as_str(), label, v),
        None => Ok(0),
    }
}

fn parse_date_format(v: &str, fmt: &str) -> Result<String, WhoisError> {
    match fmt {
        "ymd-mon" => {
            let re = cached_re(r"^([0-9]{4})-([A-Za-z]{3})-([0-9]{2})");
            let caps = re
                .captures(v)
                .ok_or_else(|| WhoisError::new(format!("invalid ymd-mon date {v}")))?;
            let y = parse_i32(&caps[1], "ymd-mon", v)?;
            let mo = month_index_ci(&caps[2])
                .ok_or_else(|| WhoisError::new(format!("invalid ymd-mon date {v}")))?;
            let d = parse_u32(&caps[3], "ymd-mon", v)?;
            let ndt = NaiveDate::from_ymd_opt(y, mo, d)
                .and_then(|nd| nd.and_hms_opt(0, 0, 0))
                .ok_or_else(|| WhoisError::new(format!("invalid ymd-mon date {v}")))?;
            Ok(fmt_iso(Utc.from_utc_datetime(&ndt)))
        }
        "ymdhms-tz" => {
            let re = cached_re(
                r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}).*\(UTC([+-]?[0-9]{1,2})\)",
            );
            let caps = re
                .captures(v)
                .ok_or_else(|| WhoisError::new(format!("invalid ymdhms-tz date {v}")))?;
            let y = parse_i32(&caps[1], "ymdhms-tz", v)?;
            let mo = parse_u32(&caps[2], "ymdhms-tz", v)?;
            let d = parse_u32(&caps[3], "ymdhms-tz", v)?;
            let h = parse_u32(&caps[4], "ymdhms-tz", v)?;
            let mi = parse_u32(&caps[5], "ymdhms-tz", v)?;
            let s = parse_u32(&caps[6], "ymdhms-tz", v)?;
            let off: i64 = caps[7]
                .parse()
                .map_err(|_| WhoisError::new(format!("invalid ymdhms-tz date {v}")))?;
            let ndt = NaiveDate::from_ymd_opt(y, mo, d)
                .and_then(|nd| nd.and_hms_opt(h, mi, s))
                .ok_or_else(|| WhoisError::new(format!("invalid ymdhms-tz date {v}")))?;
            let dt = Utc.from_utc_datetime(&ndt) - Duration::hours(off);
            Ok(fmt_iso(dt))
        }
        "iso" => {
            if let Ok(dt) = DateTime::parse_from_rfc3339(v) {
                return Ok(fmt_iso(dt.with_timezone(&Utc)));
            }
            if let Ok(nd) = NaiveDate::parse_from_str(v, "%Y-%m-%d") {
                if let Some(ndt) = nd.and_hms_opt(0, 0, 0) {
                    return Ok(fmt_iso(Utc.from_utc_datetime(&ndt)));
                }
            }
            Err(WhoisError::new(format!("invalid date {v}")))
        }
        "ymdhms" => {
            let re = cached_re(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})(.*)$");
            let caps = re
                .captures(v)
                .ok_or_else(|| WhoisError::new(format!("invalid ymdhms date {v}")))?;
            let y = parse_i32(&caps[1], "ymdhms", v)?;
            let mo = parse_u32(&caps[2], "ymdhms", v)?;
            let d = parse_u32(&caps[3], "ymdhms", v)?;
            let h = parse_u32(&caps[4], "ymdhms", v)?;
            let mi = parse_u32(&caps[5], "ymdhms", v)?;
            let s = parse_u32(&caps[6], "ymdhms", v)?;
            let tz_min = trailing_tz_minutes(&caps[7]);
            let ndt = NaiveDate::from_ymd_opt(y, mo, d)
                .and_then(|nd| nd.and_hms_opt(h, mi, s))
                .ok_or_else(|| WhoisError::new(format!("invalid ymdhms date {v}")))?;
            Ok(fmt_iso(Utc.from_utc_datetime(&ndt) - Duration::minutes(tz_min)))
        }
        "ymd-compact" => {
            let re = cached_re(r"^([0-9]{4})([0-9]{2})([0-9]{2})");
            let caps = re
                .captures(v)
                .ok_or_else(|| WhoisError::new(format!("invalid ymd-compact date {v}")))?;
            let y = parse_i32(&caps[1], "ymd-compact", v)?;
            let mo = parse_u32(&caps[2], "ymd-compact", v)?;
            let d = parse_u32(&caps[3], "ymd-compact", v)?;
            let ndt = NaiveDate::from_ymd_opt(y, mo, d)
                .and_then(|nd| nd.and_hms_opt(0, 0, 0))
                .ok_or_else(|| WhoisError::new(format!("invalid ymd-compact date {v}")))?;
            Ok(fmt_iso(Utc.from_utc_datetime(&ndt)))
        }
        "ymd-dot" => {
            let re = cached_re(r"^([0-9]{4})\.\s*([0-9]{2})\.\s*([0-9]{2})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?");
            let caps = re
                .captures(v)
                .ok_or_else(|| WhoisError::new(format!("invalid ymd-dot date {v}")))?;
            let y = parse_i32(&caps[1], "ymd-dot", v)?;
            let mo = parse_u32(&caps[2], "ymd-dot", v)?;
            let d = parse_u32(&caps[3], "ymd-dot", v)?;
            let h = parse_opt_u32(caps.get(4), "ymd-dot", v)?;
            let mi = parse_opt_u32(caps.get(5), "ymd-dot", v)?;
            let s = parse_opt_u32(caps.get(6), "ymd-dot", v)?;
            let ndt = NaiveDate::from_ymd_opt(y, mo, d)
                .and_then(|nd| nd.and_hms_opt(h, mi, s))
                .ok_or_else(|| WhoisError::new(format!("invalid ymd-dot date {v}")))?;
            Ok(fmt_iso(Utc.from_utc_datetime(&ndt)))
        }
        "dmy" => {
            let re = cached_re(r"^([0-9]{2})[./-]([0-9]{2})[./-]([0-9]{4})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?(.*)$");
            let caps = re
                .captures(v)
                .ok_or_else(|| WhoisError::new(format!("invalid dmy date {v}")))?;
            let d = parse_u32(&caps[1], "dmy", v)?;
            let mo = parse_u32(&caps[2], "dmy", v)?;
            let y = parse_i32(&caps[3], "dmy", v)?;
            let h = parse_opt_u32(caps.get(4), "dmy", v)?;
            let mi = parse_opt_u32(caps.get(5), "dmy", v)?;
            let s = parse_opt_u32(caps.get(6), "dmy", v)?;
            let tz_min = if caps.get(4).is_some() { trailing_tz_minutes(&caps[7]) } else { 0 };
            let ndt = NaiveDate::from_ymd_opt(y, mo, d)
                .and_then(|nd| nd.and_hms_opt(h, mi, s))
                .ok_or_else(|| WhoisError::new(format!("invalid dmy date {v}")))?;
            Ok(fmt_iso(Utc.from_utc_datetime(&ndt) - Duration::minutes(tz_min)))
        }
        "dmy-mon" => {
            let re = cached_re(r"^([0-9]{1,2})[-\s]([A-Za-z]{3})[-\s]([0-9]{4})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?");
            let caps = re
                .captures(v)
                .ok_or_else(|| WhoisError::new(format!("invalid dmy-mon date {v}")))?;
            let d = parse_u32(&caps[1], "dmy-mon", v)?;
            let mo = month_index_ci(&caps[2])
                .ok_or_else(|| WhoisError::new(format!("invalid dmy-mon date {v}")))?;
            let y = parse_i32(&caps[3], "dmy-mon", v)?;
            let h = parse_opt_u32(caps.get(4), "dmy-mon", v)?;
            let mi = parse_opt_u32(caps.get(5), "dmy-mon", v)?;
            let s = parse_opt_u32(caps.get(6), "dmy-mon", v)?;
            let ndt = NaiveDate::from_ymd_opt(y, mo, d)
                .and_then(|nd| nd.and_hms_opt(h, mi, s))
                .ok_or_else(|| WhoisError::new(format!("invalid dmy-mon date {v}")))?;
            Ok(fmt_iso(Utc.from_utc_datetime(&ndt)))
        }
        "ymd-slash" => {
            let re = cached_re(r"^([0-9]{4})/([0-9]{2})/([0-9]{2})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?(.*)$");
            let caps = re
                .captures(v)
                .ok_or_else(|| WhoisError::new(format!("invalid ymd-slash date {v}")))?;
            let y = parse_i32(&caps[1], "ymd-slash", v)?;
            let mo = parse_u32(&caps[2], "ymd-slash", v)?;
            let d = parse_u32(&caps[3], "ymd-slash", v)?;
            let h = parse_opt_u32(caps.get(4), "ymd-slash", v)?;
            let mi = parse_opt_u32(caps.get(5), "ymd-slash", v)?;
            let s = parse_opt_u32(caps.get(6), "ymd-slash", v)?;
            let tz_min = if caps.get(4).is_some() { trailing_tz_minutes(&caps[7]) } else { 0 };
            let ndt = NaiveDate::from_ymd_opt(y, mo, d)
                .and_then(|nd| nd.and_hms_opt(h, mi, s))
                .ok_or_else(|| WhoisError::new(format!("invalid ymd-slash date {v}")))?;
            Ok(fmt_iso(Utc.from_utc_datetime(&ndt) - Duration::minutes(tz_min)))
        }
        "en-date" => {
            let re1 = cached_re(r"^(?:[A-Za-z]{3},?\s+)?([A-Za-z]{3,9})\s+([0-9]{1,2})(?:st|nd|rd|th)?,?\s+(?:([0-9]{2}):([0-9]{2}):([0-9]{2})\s+)?([0-9]{4})");
            if let Some(caps) = re1.captures(v) {
                if let Some(mo) = month_index_ci(&caps[1]) {
                    let d = parse_u32(&caps[2], "en-date", v)?;
                    let h = parse_opt_u32(caps.get(3), "en-date", v)?;
                    let mi = parse_opt_u32(caps.get(4), "en-date", v)?;
                    let s = parse_opt_u32(caps.get(5), "en-date", v)?;
                    let y = parse_i32(&caps[6], "en-date", v)?;
                    let ndt = NaiveDate::from_ymd_opt(y, mo, d)
                        .and_then(|nd| nd.and_hms_opt(h, mi, s))
                        .ok_or_else(|| WhoisError::new(format!("invalid en-date {v}")))?;
                    return Ok(fmt_iso(Utc.from_utc_datetime(&ndt)));
                }
            }
            let re2 = cached_re(r"^(?:[A-Za-z]{3,9},?\s+)?([0-9]{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]{3,9})\s+([0-9]{4})(?:\s+(?:at\s+)?([0-9]{2}):([0-9]{2}):([0-9]{2}))?");
            if let Some(caps) = re2.captures(v) {
                if let Some(mo) = month_index_ci(&caps[2]) {
                    let d = parse_u32(&caps[1], "en-date", v)?;
                    let y = parse_i32(&caps[3], "en-date", v)?;
                    let h = parse_opt_u32(caps.get(4), "en-date", v)?;
                    let mi = parse_opt_u32(caps.get(5), "en-date", v)?;
                    let s = parse_opt_u32(caps.get(6), "en-date", v)?;
                    let ndt = NaiveDate::from_ymd_opt(y, mo, d)
                        .and_then(|nd| nd.and_hms_opt(h, mi, s))
                        .ok_or_else(|| WhoisError::new(format!("invalid en-date {v}")))?;
                    return Ok(fmt_iso(Utc.from_utc_datetime(&ndt)));
                }
            }
            Err(WhoisError::new(format!("invalid en-date {v}")))
        }
        _ => Err(WhoisError::new(format!("unsupported date format {fmt}"))),
    }
}

fn section_lines(raw: &str, sec: &Map<String, Value>) -> Vec<String> {
    let lines: Vec<&str> = raw.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    let start = sec.get("start").and_then(|v| v.as_str()).unwrap_or("");
    let re_matcher = cached_re(r"^/(.*)/([a-z]*)$");
    let start_idx = if let Some(caps) = re_matcher.captures(start) {
        let pat = if !caps[2].is_empty() {
            format!("(?{}){}", &caps[2], &caps[1])
        } else {
            caps[1].to_string()
        };
        let r = cached_re(&pat);
        lines.iter().position(|l| r.is_match(l))
    } else {
        lines.iter().position(|l| l.contains(start))
    };

    let Some(idx) = start_idx else {
        return Vec::new();
    };
    let end_mode = sec.get("end").and_then(|v| v.as_str()).unwrap_or("blank");
    let end_re = if end_mode != "blank" && end_mode != "dedent" {
        Some(cached_re(end_mode))
    } else {
        None
    };

    let mut out = Vec::new();
    for line in &lines[idx + 1..] {
        if line.trim().is_empty() {
            break;
        }
        if end_mode == "dedent" && !line.starts_with(' ') && !line.starts_with('\t') {
            break;
        }
        if let Some(ref re) = end_re {
            if re.is_match(line) {
                break;
            }
        }
        out.push((*line).to_string());
    }
    out
}

fn is_required(ex: Option<&Map<String, Value>>, key: &str) -> bool {
    ex.and_then(|m| m.get(key))
        .and_then(|v| v.as_object())
        .and_then(|o| o.get("required"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn is_registrar_name_required(ex: Option<&Map<String, Value>>) -> bool {
    ex.and_then(|m| m.get("registrar"))
        .and_then(|v| v.as_object())
        .and_then(|r| r.get("name"))
        .and_then(|v| v.as_object())
        .and_then(|o| o.get("required"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn str_vec(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn opt_str_vec(v: Option<&Value>) -> Option<Vec<String>> {
    v.and_then(|x| x.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|e| e.as_str().map(|s| s.to_string()))
            .collect()
    })
}
