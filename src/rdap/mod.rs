//! Standardized RDAP (RFC 7483) mappers for Domain, IP network, and ASN objects.
//! Faithful Rust port of `go/rdap/{mapdomain,mapip,mapasn}.go` and `ts/src/rdap/*`.

use std::collections::HashSet;
use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde_json::{Map, Value};

fn re_scheme() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(tel|mailto|fax):").unwrap())
}

fn re_iana() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)iana").unwrap())
}

fn is_ignored_status(s: &str) -> bool {
    matches!(
        s,
        "reserved"
            | "associated"
            | "obscured"
            | "private"
            | "removed"
            | "ds automation disabled"
            | "ns automation disabled"
    )
}

/// Inspect an RDAP HTTP 404 JSON body for registry-blocked / reserved notices
/// (e.g. Identity Digital GlobalBlock), preventing false-free outcomes.
pub fn is_blocked_rdap_404(doc: &Map<String, Value>) -> bool {
    const MARKERS: &[&str] = &[
        "blocked domain",
        "globalblock",
        "blocked by",
        "reserved domain",
        "domain is reserved",
        "prohibited string",
    ];
    let mut texts: Vec<&str> = Vec::new();
    if let Some(t) = doc.get("title").and_then(|v| v.as_str()) {
        texts.push(t);
    }
    if let Some(arr) = doc.get("description").and_then(|v| v.as_array()) {
        for d in arr {
            if let Some(s) = d.as_str() {
                texts.push(s);
            }
        }
    }
    if let Some(notices) = doc.get("notices").and_then(|v| v.as_array()) {
        for n in notices {
            if let Some(nm) = n.as_object() {
                if let Some(t) = nm.get("title").and_then(|v| v.as_str()) {
                    texts.push(t);
                }
                if let Some(arr) = nm.get("description").and_then(|v| v.as_array()) {
                    for d in arr {
                        if let Some(s) = d.as_str() {
                            texts.push(s);
                        }
                    }
                }
            }
        }
    }
    let joined = texts.join("\n").to_ascii_lowercase();
    MARKERS.iter().any(|m| joined.contains(m))
}

/// Parse a numeric HTTP `Retry-After` header value (seconds).
pub fn parse_retry_after_header(hdr: Option<&str>) -> Option<u64> {
    let s = hdr?.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn collapse_ws(s: &str, max_chars: usize) -> String {
    let joined = s.split_whitespace().collect::<Vec<_>>().join(" ");
    joined.chars().take(max_chars).collect()
}

/// Extract a concise human-readable message from an RDAP HTTP 429 body (JSON or plain text).
pub fn extract_429_detail(raw_body: &str) -> String {
    let trimmed = raw_body.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(Value::Object(doc)) = serde_json::from_str::<Value>(trimmed) {
        let mut parts: Vec<String> = Vec::new();
        if let Some(t) = doc.get("title").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            parts.push(t.to_string());
        }
        if let Some(arr) = doc.get("description").and_then(|v| v.as_array()) {
            for d in arr {
                if let Some(s) = d.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    parts.push(s.to_string());
                }
            }
        }
        if parts.is_empty() {
            if let Some(notices) = doc.get("notices").and_then(|v| v.as_array()) {
                for n in notices {
                    if let Some(nm) = n.as_object() {
                        if let Some(t) = nm.get("title").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                            parts.push(t.to_string());
                        }
                        if let Some(arr) = nm.get("description").and_then(|v| v.as_array()) {
                            for d in arr {
                                if let Some(s) = d.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                    parts.push(s.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        if !parts.is_empty() {
            return collapse_ws(&parts.join(" — "), 200);
        }
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("<!doctype") || low.starts_with("<html") || low.starts_with("<head") {
        return String::new();
    }
    let first_line = trimmed.lines().next().unwrap_or("");
    collapse_ws(first_line, 200)
}

/// Offline HTTP 429 attribution: returns `"registry"` when the body reports
/// server-wide overload/busyness without mentioning client/IP limits, and
/// `"caller"` otherwise (safe default). Available without the `network` feature.
pub fn error_kind_429(raw_body: &str) -> &'static str {
    const CALLER_MARKERS: &[&str] = &[
        "your ip", "rate limit", "quota", "too many requests from", "client limit", "per-ip", "single ip",
    ];
    const REGISTRY_MARKERS: &[&str] = &[
        "high volume of requests", "server is busy", "temporarily unavailable", "service unavailable", "overloaded", "try again later",
    ];
    let detail = extract_429_detail(raw_body);
    let check = if detail.is_empty() { raw_body } else { &detail };
    let low = check.to_ascii_lowercase();
    if CALLER_MARKERS.iter().any(|m| low.contains(m)) {
        "caller"
    } else if REGISTRY_MARKERS.iter().any(|m| low.contains(m)) {
        "registry"
    } else {
        "caller"
    }
}

/// Build a structured RDAP HTTP 429 error result preserving the response body,
/// numeric `Retry-After` seconds, and `caller` vs `registry` attribution.
/// Available without the `network` feature.
pub fn rate_limited_result(raw_body: &str, retry_after: Option<u64>) -> Map<String, Value> {
    let detail = extract_429_detail(raw_body);
    let error_kind = error_kind_429(raw_body);
    let msg = if detail.is_empty() {
        "rate limited (HTTP 429)".to_string()
    } else if error_kind == "registry" {
        format!("registry busy (HTTP 429): {detail}")
    } else {
        format!("rate limited (HTTP 429): {detail}")
    };
    let raw = if raw_body.trim().is_empty() {
        "{\"status\":429}".to_string()
    } else {
        raw_body.to_string()
    };
    let mut m = Map::new();
    m.insert("outcome".into(), Value::String("error".into()));
    m.insert("error".into(), Value::String(msg));
    m.insert("errorKind".into(), Value::String(error_kind.into()));
    if let Some(ra) = retry_after {
        m.insert("retryAfter".into(), Value::Number(ra.into()));
    }
    m.insert("raw".into(), Value::String(raw));
    m
}

fn remarks_indicate_reserved(rdap: &Map<String, Value>) -> bool {
    const MARKERS: &[&str] = &[
        "domain reserved by",
        "reserved by the registry",
        "reserved name",
        "domain is reserved",
    ];
    if rdap
        .get("events")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        return false;
    }
    if rdap
        .get("nameservers")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        return false;
    }
    let Some(remarks) = rdap.get("remarks").and_then(|v| v.as_array()) else {
        return false;
    };
    let mut texts: Vec<&str> = Vec::new();
    for r in remarks {
        if let Some(rm) = r.as_object() {
            if let Some(t) = rm.get("title").and_then(|v| v.as_str()) {
                texts.push(t);
            }
            if let Some(arr) = rm.get("description").and_then(|v| v.as_array()) {
                for d in arr {
                    if let Some(s) = d.as_str() {
                        texts.push(s);
                    }
                }
            }
        }
    }
    let joined = texts.join("\n").to_ascii_lowercase();
    MARKERS.iter().any(|m| joined.contains(m))
}

/// Map a parsed RDAP domain JSON object to a canonical result map.
pub fn map_domain(
    _domain: &str,
    _tld: &str,
    _rdap_server: &str,
    rdap: &Map<String, Value>,
    canonical_codes: &HashSet<String>,
) -> Map<String, Value> {
    if status_has_reserved(rdap) || remarks_indicate_reserved(rdap) {
        let mut out = Map::new();
        out.insert("outcome".into(), Value::String("reserved".into()));
        return out;
    }
    let mut out = Map::new();
    out.insert("outcome".into(), Value::String("registered".into()));
    out.insert(
        "status".into(),
        map_statuses(rdap.get("status"), canonical_codes),
    );
    out.insert("nameservers".into(), map_nameservers(rdap));
    out.insert("created".into(), event_date(rdap, "registration"));
    out.insert("updated".into(), event_date(rdap, "last changed"));
    out.insert("expiration".into(), event_date(rdap, "expiration"));
    out.insert("transferred".into(), event_date(rdap, "transfer"));
    out.insert("registrar".into(), map_registrar(rdap));
    out.insert("registrant".into(), map_registrant(rdap));
    out.insert("handle".into(), str_or_null(rdap.get("handle")));
    out.insert("dnssec".into(), map_dnssec(rdap));
    let redacted = match rdap.get("redacted").and_then(|v| v.as_array()) {
        Some(arr) => Value::Bool(!arr.is_empty()),
        None => Value::Null,
    };
    out.insert("redacted".into(), redacted);
    out
}

/// Map a parsed RDAP IP-network JSON object to a canonical IP result map.
pub fn map_ip(query: &str, raw: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("objectType".into(), Value::String("ip".into()));
    out.insert("source".into(), Value::String("rdap".into()));
    out.insert("query".into(), Value::String(query.to_string()));
    out.insert("handle".into(), str_or_null(raw.get("handle")));
    out.insert("startAddress".into(), str_or_null(raw.get("startAddress")));
    out.insert("endAddress".into(), str_or_null(raw.get("endAddress")));
    out.insert("cidr".into(), ip_cidr(raw));
    out.insert("ipVersion".into(), str_or_null(raw.get("ipVersion")));
    out.insert("name".into(), str_or_null(raw.get("name")));
    out.insert("type".into(), str_or_null(raw.get("type")));
    out.insert("country".into(), str_or_null(raw.get("country")));
    out.insert("parentHandle".into(), str_or_null(raw.get("parentHandle")));
    out.insert("status".into(), status_array(raw.get("status")));
    out.insert("contacts".into(), Value::Array(map_contacts(raw)));
    out.insert("events".into(), Value::Array(map_events(raw)));
    out
}

/// Map a parsed RDAP autnum JSON object to a canonical ASN result map.
pub fn map_asn(query: &str, raw: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("objectType".into(), Value::String("asn".into()));
    out.insert("source".into(), Value::String("rdap".into()));
    out.insert("query".into(), Value::String(query.to_string()));
    out.insert("handle".into(), str_or_null(raw.get("handle")));
    out.insert("startAutnum".into(), num_or_null(raw.get("startAutnum")));
    out.insert("endAutnum".into(), num_or_null(raw.get("endAutnum")));
    out.insert("name".into(), str_or_null(raw.get("name")));
    out.insert("type".into(), str_or_null(raw.get("type")));
    out.insert("country".into(), str_or_null(raw.get("country")));
    out.insert("status".into(), status_array(raw.get("status")));
    out.insert("contacts".into(), Value::Array(map_contacts(raw)));
    out.insert("events".into(), Value::Array(map_events(raw)));
    out
}

/* ----------------------------- status (RFC 8056) ----------------------------- */

fn to_camel(s: &str) -> String {
    let words: Vec<String> = s
        .trim()
        .to_lowercase()
        .split_whitespace()
        .map(|w| w.to_string())
        .collect();
    if words.is_empty() {
        return String::new();
    }
    let mut out = words[0].clone();
    for w in &words[1..] {
        let mut chars = w.chars();
        if let Some(first) = chars.next() {
            out.push_str(&first.to_uppercase().to_string());
            out.push_str(chars.as_str());
        }
    }
    out
}

fn map_statuses(raw: Option<&Value>, canonical_codes: &HashSet<String>) -> Value {
    let Some(arr) = raw.and_then(|v| v.as_array()) else {
        return Value::Null;
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for x in arr {
        let Some(s) = x.as_str() else { continue };
        let norm = s.trim().to_lowercase();
        if is_ignored_status(&norm) {
            continue;
        }
        let mut code = if norm == "active" {
            "ok".to_string()
        } else {
            to_camel(s)
        };
        if !canonical_codes.contains(&code) {
            let low = code.to_lowercase();
            if let Some(canon) = canonical_codes.iter().find(|c| c.to_lowercase() == low) {
                code = canon.clone();
            }
        }
        if code.is_empty() || seen.contains(&code) || !canonical_codes.contains(&code) {
            continue;
        }
        seen.insert(code.clone());
        out.push(Value::String(code));
    }
    if out.is_empty() {
        Value::Null
    } else {
        Value::Array(out)
    }
}

fn status_has_reserved(rdap: &Map<String, Value>) -> bool {
    rdap.get("status")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .any(|s| s.eq_ignore_ascii_case("reserved"))
        })
        .unwrap_or(false)
}

/* ----------------------------- domain helpers ----------------------------- */

fn event_date(rdap: &Map<String, Value>, action: &str) -> Value {
    let Some(evs) = rdap.get("events").and_then(|v| v.as_array()) else {
        return Value::Null;
    };
    for e in evs {
        let Some(em) = e.as_object() else { continue };
        if em.get("eventAction").and_then(|v| v.as_str()) == Some(action) {
            let Some(d) = em.get("eventDate").and_then(|v| v.as_str()) else {
                return Value::Null;
            };
            if let Ok(dt) = DateTime::parse_from_rfc3339(d.trim()) {
                return Value::String(
                    dt.with_timezone(&Utc)
                        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                        .to_string(),
                );
            }
            return Value::Null;
        }
    }
    Value::Null
}

fn map_nameservers(rdap: &Map<String, Value>) -> Value {
    let Some(ns) = rdap.get("nameservers").and_then(|v| v.as_array()) else {
        return Value::Null;
    };
    let mut out = Vec::new();
    for n in ns {
        if let Some(l) = n
            .as_object()
            .and_then(|o| o.get("ldhName"))
            .and_then(|v| v.as_str())
        {
            if !l.is_empty() {
                out.push(Value::String(l.to_lowercase()));
            }
        }
    }
    if out.is_empty() {
        Value::Null
    } else {
        Value::Array(out)
    }
}

fn map_dnssec(rdap: &Map<String, Value>) -> Value {
    let Some(sd) = rdap.get("secureDNS").and_then(|v| v.as_object()) else {
        return Value::Null;
    };
    let ds = sd
        .get("delegationSigned")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Value::Bool(ds)
}

fn map_registrar(rdap: &Map<String, Value>) -> Value {
    let Some(ents) = rdap.get("entities").and_then(|v| v.as_array()) else {
        return Value::Null;
    };
    let Some(reg) = find_entity_by_role(ents, "registrar") else {
        return Value::Null;
    };
    let mut id = Value::Null;
    if let Some(pids) = reg.get("publicIds").and_then(|v| v.as_array()) {
        for p in pids {
            if let Some(pm) = p.as_object() {
                if let Some(t) = pm.get("type").and_then(|v| v.as_str()) {
                    if re_iana().is_match(t) {
                        id = pm.get("identifier").cloned().unwrap_or(Value::Null);
                        break;
                    }
                }
            }
        }
    }
    if id.is_null() {
        if let Some(h) = reg.get("handle").and_then(|v| v.as_str()) {
            id = Value::String(h.to_string());
        }
    }

    let name = entity_name(reg);
    let mut url = vcard_field(reg, "url");
    if url.is_null() {
        if let Some(links) = reg.get("links").and_then(|v| v.as_array()) {
            for l in links {
                if let Some(lm) = l.as_object() {
                    if matches!(
                        lm.get("rel").and_then(|v| v.as_str()),
                        Some("about") | Some("self")
                    ) {
                        url = lm.get("href").cloned().unwrap_or(Value::Null);
                        break;
                    }
                }
            }
        }
    }

    let single = vec![Value::Object(reg.clone())];
    let src = find_entity_by_role(&single, "abuse").unwrap_or(reg);
    let mut m = Map::new();
    m.insert("name".into(), name);
    m.insert("url".into(), url);
    m.insert("id".into(), id);
    m.insert("email".into(), strip_scheme(vcard_field(src, "email")));
    m.insert("phone".into(), strip_scheme(vcard_field(src, "tel")));
    let p43 = rdap
        .get("port43")
        .or_else(|| reg.get("port43"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    if let Some(ws) = p43 {
        m.insert("whoisServer".into(), Value::String(ws.to_string()));
    }
    Value::Object(m)
}

fn map_registrant(rdap: &Map<String, Value>) -> Value {
    let Some(ents) = rdap.get("entities").and_then(|v| v.as_array()) else {
        return Value::Null;
    };
    let Some(ent) = find_entity_by_role(ents, "registrant") else {
        return Value::Null;
    };
    let org = crate::engine::clean_non_redacted(vcard_field(ent, "org").as_str());
    let mut country = Value::Null;
    let mut state = Value::Null;
    if let Some(props) = ent
        .get("vcardArray")
        .and_then(|v| v.as_array())
        .and_then(|va| va.get(1))
        .and_then(|v| v.as_array())
    {
        for p in props {
            let Some(pr) = p.as_array() else { continue };
            if pr.len() >= 4 && pr[0].as_str() == Some("adr") {
                if let Some(cc) = pr[1]
                    .as_object()
                    .and_then(|o| o.get("cc"))
                    .and_then(|v| v.as_str())
                {
                    country = crate::engine::clean_non_redacted(Some(cc));
                }
                if let Some(arr) = pr[3].as_array() {
                    if country.is_null() {
                        country = crate::engine::clean_non_redacted(
                            arr.get(6).and_then(|v| v.as_str()),
                        );
                    }
                    state = crate::engine::clean_non_redacted(
                        arr.get(4).and_then(|v| v.as_str()),
                    );
                }
                break;
            }
        }
    }
    if org.is_null() && country.is_null() && state.is_null() {
        return Value::Null;
    }
    let mut m = Map::new();
    m.insert("org".into(), org);
    m.insert("country".into(), country);
    m.insert("state".into(), state);
    Value::Object(m)
}

/* ----------------------------- IP / ASN helpers ----------------------------- */

fn ip_cidr(raw: &Map<String, Value>) -> Value {
    let Some(arr) = raw.get("cidr0_cidrs").and_then(|v| v.as_array()) else {
        return Value::Null;
    };
    let Some(c) = arr.first().and_then(|v| v.as_object()) else {
        return Value::Null;
    };
    let prefix = c
        .get("v4prefix")
        .or_else(|| c.get("v6prefix"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let length = c
        .get("length")
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
        .map(|n| n.to_string())
        .unwrap_or_default();
    Value::String(format!("{prefix}/{length}"))
}

fn status_array(v: Option<&Value>) -> Value {
    let Some(arr) = v.and_then(|x| x.as_array()) else {
        return Value::Null;
    };
    let out: Vec<Value> = arr
        .iter()
        .filter_map(|x| x.as_str().map(|s| Value::String(s.to_string())))
        .collect();
    Value::Array(out)
}

fn map_contacts(raw: &Map<String, Value>) -> Vec<Value> {
    let Some(ents) = raw.get("entities").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    ents.iter()
        .filter_map(|e| e.as_object().map(|em| Value::Object(to_contact(em))))
        .collect()
}

fn to_contact(e: &Map<String, Value>) -> Map<String, Value> {
    let single = vec![Value::Object(e.clone())];
    let src = find_entity_by_role(&single, "abuse").unwrap_or(e);
    let roles: Vec<Value> = e
        .get("roles")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r.as_str().map(|s| Value::String(s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let mut m = Map::new();
    m.insert("handle".into(), str_or_null(e.get("handle")));
    m.insert("name".into(), entity_name(e));
    m.insert("email".into(), strip_scheme(vcard_field(src, "email")));
    m.insert("phone".into(), strip_scheme(vcard_field(src, "tel")));
    m.insert("roles".into(), Value::Array(roles));
    m
}

fn map_events(raw: &Map<String, Value>) -> Vec<Value> {
    let Some(evs) = raw.get("events").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    evs.iter()
        .filter_map(|e| e.as_object())
        .map(|em| {
            let date = em
                .get("eventDate")
                .and_then(|v| v.as_str())
                .and_then(|d| DateTime::parse_from_rfc3339(d.trim()).ok())
                .map(|dt| {
                    Value::String(
                        dt.with_timezone(&Utc)
                            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                            .to_string(),
                    )
                })
                .unwrap_or(Value::Null);
            let mut m = Map::new();
            m.insert(
                "action".into(),
                em.get("eventAction").cloned().unwrap_or(Value::Null),
            );
            m.insert("date".into(), date);
            Value::Object(m)
        })
        .collect()
}

/* ----------------------------- vcard / entities ----------------------------- */

fn vcard_field(entity: &Map<String, Value>, field: &str) -> Value {
    let Some(va) = entity.get("vcardArray").and_then(|v| v.as_array()) else {
        return Value::Null;
    };
    if va.len() < 2 {
        return Value::Null;
    }
    let Some(props) = va[1].as_array() else {
        return Value::Null;
    };
    for p in props {
        let Some(pr) = p.as_array() else { continue };
        if pr.len() >= 4 && pr[0].as_str() == Some(field) {
            if let Some(s) = pr[3].as_str() {
                if !s.is_empty() {
                    return Value::String(s.to_string());
                }
            }
            if let Some(arr) = pr[3].as_array() {
                let parts: Vec<&str> = arr
                    .iter()
                    .filter_map(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !parts.is_empty() {
                    return Value::String(parts.join(", "));
                }
            }
            return Value::Null;
        }
    }
    Value::Null
}

fn entity_name(e: &Map<String, Value>) -> Value {
    let f = vcard_field(e, "fn");
    if !f.is_null() {
        return f;
    }
    let o = vcard_field(e, "org");
    if !o.is_null() {
        return o;
    }
    str_or_null(e.get("handle"))
}

fn find_entity_by_role<'a>(entities: &'a [Value], role: &str) -> Option<&'a Map<String, Value>> {
    for e in entities {
        let Some(em) = e.as_object() else { continue };
        if let Some(roles) = em.get("roles").and_then(|v| v.as_array()) {
            if roles.iter().any(|r| r.as_str() == Some(role)) {
                return Some(em);
            }
        }
        if let Some(nested) = em.get("entities").and_then(|v| v.as_array()) {
            if let Some(found) = find_entity_by_role(nested, role) {
                return Some(found);
            }
        }
    }
    None
}

fn strip_scheme(v: Value) -> Value {
    let Some(s) = v.as_str() else {
        return Value::Null;
    };
    let clean = re_scheme().replace(s, "").trim().to_string();
    if clean.is_empty() {
        Value::Null
    } else {
        Value::String(clean)
    }
}

fn str_or_null(v: Option<&Value>) -> Value {
    match v.and_then(|x| x.as_str()) {
        Some(s) => Value::String(s.to_string()),
        None => Value::Null,
    }
}

fn num_or_null(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Number(n)) => Value::Number(n.clone()),
        _ => Value::Null,
    }
}
