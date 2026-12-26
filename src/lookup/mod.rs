//! Network lookup, domain reduction (eTLD+1 + IDN), dispatch planning (`--dry`),
//! RDAP-first + port-43 WHOIS fallback, IP/ASN queries, and `--verify`.

pub mod proxy;
pub mod verify;

pub use proxy::{get_parsed_proxy, get_proxy, parse_proxy, set_proxy, ProxyConfig, ProxyScheme};

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NETWORK_TIMEOUT_MS: AtomicU64 = AtomicU64::new(15_000);

/// Configure the per-query network timeout used by WHOIS TCP and RDAP HTTP lookups.
pub fn set_timeout_ms(ms: u64) {
    if ms > 0 {
        NETWORK_TIMEOUT_MS.store(ms, Ordering::Relaxed);
    }
}

fn current_timeout() -> Duration {
    Duration::from_millis(NETWORK_TIMEOUT_MS.load(Ordering::Relaxed))
}

use serde::Deserialize;
use serde_json::{Map, Value};
use url::Url;

use crate::dataset;
use crate::engine::RuleEngine;
use crate::rdap;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TldEntry {
    #[serde(default)]
    pub whois_server: Vec<String>,
    #[serde(default)]
    pub rdap_servers: Vec<String>,
    #[serde(default)]
    pub r#type: String,
    #[serde(default, rename = "isIDN")]
    pub is_idn: bool,
    #[serde(default)]
    pub suffixes: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
struct TldsDataset {
    tlds: HashMap<String, TldEntry>,
}

/// Runtime context holding compiled WHOIS rules and TLD server/suffix metadata.
pub struct LookupContext {
    pub engine: RuleEngine,
    pub tlds: HashMap<String, TldEntry>,
    suffix_sets: HashMap<String, HashSet<String>>,
}

impl LookupContext {
    /// Load embedded datasets (or override `rules.generated.json` from `data_dir`).
    pub fn init(data_dir: Option<&str>) -> Result<Self, String> {
        let rules_json = if let Some(dir) = data_dir.filter(|s| !s.is_empty()) {
            fs::read_to_string(Path::new(dir).join("rules.generated.json"))
                .map_err(|e| format!("read rules.generated.json: {e}"))?
        } else {
            dataset::RULES_JSON.to_string()
        };
        let engine = RuleEngine::from_json(&rules_json).map_err(|e| e.0)?;
        let tlds_ds: TldsDataset =
            serde_json::from_str(dataset::TLDS_JSON).map_err(|e| format!("parse tlds.json: {e}"))?;
        let mut suffix_sets = HashMap::new();
        for (tld, entry) in &tlds_ds.tlds {
            if let Some(ref sufs) = entry.suffixes {
                suffix_sets.insert(tld.clone(), sufs.iter().cloned().collect());
            }
        }
        Ok(Self {
            engine,
            tlds: tlds_ds.tlds,
            suffix_sets,
        })
    }

    /// Reduce a hostname to its registrable domain (eTLD+1) mirroring
    /// `whoisserver-world`'s `parseDomain` + `sanitizedReturn` algorithm.
    pub fn registrable_domain(&self, host: &str) -> Option<(String, String)> {
        let trimmed = host.trim();
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() < 2 {
            return None;
        }
        let n = parts.len();
        let last1 = parts[n - 1].to_lowercase();
        let suffixes = self.suffix_sets.get(&last1)?;
        let last2 = format!("{}.{}", parts[n - 2], last1).to_lowercase();

        let candidate = if n > 3 {
            let last3 = format!("{}.{}", parts[n - 3], last2).to_lowercase();
            if suffixes.contains(&last3) {
                format!("{}.{}.{}", parts[n - 4], parts[n - 3], last2)
            } else if suffixes.contains(&last2) {
                format!("{}.{}", parts[n - 3], last2)
            } else {
                last2.clone()
            }
        } else if n > 2 && suffixes.contains(&last2) {
            format!("{}.{}", parts[n - 3], last2)
        } else if suffixes.contains(&last2) {
            return None;
        } else {
            last2.clone()
        };

        let ascii = if candidate.is_ascii() {
            candidate.to_lowercase()
        } else {
            idna::domain_to_ascii(&candidate).ok()?
        };

        if !valid_hostname(&ascii) {
            return None;
        }
        if ascii.starts_with("xn--") {
            let (_, res) = idna::domain_to_unicode(&ascii);
            if res.is_err() {
                return None;
            }
        }
        Some((ascii, last1))
    }

    /// Deterministic dispatch plan without network I/O (`--dry`).
    pub fn plan(&self, query: &str) -> Map<String, Value> {
        let host = host_from_query(query);
        match query_type(&host) {
            "ip" => {
                let mut m = Map::new();
                m.insert("query".into(), Value::String(query.into()));
                m.insert("kind".into(), Value::String("ip".into()));
                m.insert("host".into(), Value::String(host));
                m.insert("source".into(), Value::String("rdap".into()));
                return m;
            }
            "asn" => {
                let mut m = Map::new();
                m.insert("query".into(), Value::String(query.into()));
                m.insert("kind".into(), Value::String("asn".into()));
                m.insert("host".into(), Value::String(host));
                m.insert("source".into(), Value::String("rdap".into()));
                return m;
            }
            _ => {}
        }
        let Some((dom, tld)) = self.registrable_domain(&host) else {
            let mut m = Map::new();
            m.insert("query".into(), Value::String(query.into()));
            m.insert("kind".into(), Value::String("invalid".into()));
            m.insert("host".into(), Value::String(host));
            return m;
        };
        let mut p = Map::new();
        p.insert("query".into(), Value::String(query.into()));
        p.insert("kind".into(), Value::String("domain".into()));
        p.insert("host".into(), Value::String(host));
        p.insert("domain".into(), Value::String(dom.clone()));
        p.insert("tld".into(), Value::String(tld.clone()));
        if let Some(ov) = self.engine.find_override(&dom) {
            if ov.unsupported {
                p.insert("source".into(), Value::String("none".into()));
                return p;
            }
            if let Some(rdap) = &ov.rdap_server {
                p.insert("source".into(), Value::String("rdap".into()));
                p.insert("server".into(), Value::String(rdap.clone()));
                return p;
            }
            if let Some(ws) = &ov.whois_server {
                let rk = ov.rule.as_deref().unwrap_or(&tld);
                if self.engine.has_rule(rk) {
                    p.insert("source".into(), Value::String("whois".into()));
                    p.insert("server".into(), Value::String(ws.clone()));
                    return p;
                }
            }
        }
        if let Some(td) = self.tlds.get(&tld) {
            if let Some(rdap) = td.rdap_servers.first() {
                p.insert("source".into(), Value::String("rdap".into()));
                p.insert("server".into(), Value::String(rdap.clone()));
                return p;
            }
            if let Some(ws) = td.whois_server.first() {
                if self.engine.has_rule(&tld) {
                    p.insert("source".into(), Value::String("whois".into()));
                    p.insert("server".into(), Value::String(ws.clone()));
                    return p;
                }
            }
        }
        p.insert("source".into(), Value::String("none".into()));
        p
    }

    /// Return slim TLD metadata for `--tld`.
    pub fn tld_record(&self, tld: &str) -> Option<Map<String, Value>> {
        let td = self.tlds.get(tld)?;
        let mut m = Map::new();
        m.insert("tld".into(), Value::String(tld.into()));
        m.insert(
            "whoisServer".into(),
            Value::Array(
                td.whois_server
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "rdapServers".into(),
            Value::Array(
                td.rdap_servers
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert("type".into(), Value::String(td.r#type.clone()));
        m.insert("isIDN".into(), Value::Bool(td.is_idn));
        Some(m)
    }

    /// Resolve a domain: RDAP-first with classic WHOIS engine fallback.
    pub fn perform(&self, domain: &str) -> Result<Map<String, Value>, String> {
        let tld = extract_tld(domain);
        let td = self
            .tlds
            .get(&tld)
            .ok_or_else(|| format!("unknown tld: {tld}"))?;

        if let Some(ov) = self.engine.find_override(domain) {
            if ov.unsupported {
                let msg = ov
                    .note
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("unsupported TLD or sub-registry");
                let ek = ov.error_kind.as_deref().unwrap_or("domain");
                let mut m = Map::new();
                m.insert("outcome".into(), Value::String("error".into()));
                m.insert("error".into(), Value::String(msg.into()));
                m.insert("errorKind".into(), Value::String(ek.into()));
                m.insert("raw".into(), Value::String(String::new()));
                return Ok(annotate(m, domain, &tld, "", "none"));
            }
            let mut ov_rate_limited: Option<(&str, String, Option<u64>)> = None;
            if let Some(base) = &ov.rdap_server {
                match rdap_lookup(domain, base) {
                    Ok(resp) if resp.code == 200 => {
                        if let Some(obj) = resp.obj {
                            let mut r = rdap::map_domain(domain, &tld, base, &obj, &self.engine.status_codes);
                            r.insert("raw".into(), Value::String(raw_json(&obj)));
                            return Ok(annotate(r, domain, &tld, base, "rdap"));
                        }
                    }
                    Ok(resp) if resp.code == 404 => {
                        return Ok(annotate(not_found_result(resp.obj.as_ref()), domain, &tld, base, "rdap"));
                    }
                    Ok(resp) if resp.code == 429 => {
                        ov_rate_limited = Some((base.as_str(), resp.raw_body, resp.retry_after));
                    }
                    _ => {}
                }
            }
            if let Some(ws) = &ov.whois_server {
                let rk = ov.rule.as_deref().unwrap_or(&tld);
                if self.engine.has_rule(rk) {
                    match whois_lookup(domain, ws).and_then(|raw| {
                        self.engine.run(domain, rk, ws, &raw).map_err(|e| e.0).map(|mut r| {
                            r.insert("raw".into(), Value::String(raw));
                            annotate(r, domain, &tld, ws, "whois")
                        })
                    }) {
                        Ok(r) => return Ok(r),
                        Err(e) => {
                            if let Some((base, raw_body, retry_after)) = ov_rate_limited {
                                return Ok(annotate(rate_limited_result(&raw_body, retry_after), domain, &tld, base, "rdap"));
                            }
                            return Err(e);
                        }
                    }
                }
            }
            if let Some((base, raw_body, retry_after)) = ov_rate_limited {
                return Ok(annotate(rate_limited_result(&raw_body, retry_after), domain, &tld, base, "rdap"));
            }
        }

        let mut rdap_rate_limited: Option<(&str, String, Option<u64>)> = None;
        let mut rdap_stub_result: Option<Map<String, Value>> = None;
        if let Some(base) = td.rdap_servers.first() {
            match rdap_lookup(domain, base) {
                Ok(resp) if resp.code == 200 => {
                    if let Some(obj) = resp.obj {
                        let mut r = rdap::map_domain(domain, &tld, base, &obj, &self.engine.status_codes);
                        r.insert("raw".into(), Value::String(raw_json(&obj)));
                        let annotated = annotate(r, domain, &tld, base, "rdap");
                        if is_empty_rdap_stub(&annotated)
                            && !td.whois_server.is_empty()
                            && self.engine.has_rule(&tld)
                        {
                            rdap_stub_result = Some(annotated);
                        } else {
                            return Ok(annotated);
                        }
                    }
                }
                Ok(resp) if resp.code == 404 => {
                    return Ok(annotate(not_found_result(resp.obj.as_ref()), domain, &tld, base, "rdap"));
                }
                Ok(resp) if resp.code == 429 => {
                    rdap_rate_limited = Some((base.as_str(), resp.raw_body, resp.retry_after));
                }
                _ => {} // transient → fall through to WHOIS
            }
        }

        if let Some(ws) = td.whois_server.first() {
            if self.engine.has_rule(&tld) {
                match whois_lookup(domain, ws).and_then(|raw| {
                    self.engine.run(domain, &tld, ws, &raw).map_err(|e| e.0).map(|mut r| {
                        r.insert("raw".into(), Value::String(raw));
                        annotate(r, domain, &tld, ws, "whois")
                    })
                }) {
                    Ok(r) => return Ok(r),
                    Err(e) => {
                        if let Some(stub) = rdap_stub_result {
                            return Ok(stub);
                        }
                        if let Some((base, raw_body, retry_after)) = rdap_rate_limited {
                            return Ok(annotate(rate_limited_result(&raw_body, retry_after), domain, &tld, base, "rdap"));
                        }
                        return Err(e);
                    }
                }
            }
        }
        if let Some(stub) = rdap_stub_result {
            return Ok(stub);
        }
        if let Some((base, raw_body, retry_after)) = rdap_rate_limited {
            return Ok(annotate(rate_limited_result(&raw_body, retry_after), domain, &tld, base, "rdap"));
        }
        Err(format!("no RDAP/WHOIS support for: {domain}"))
    }

    /// Force a specific RDAP base URL or WHOIS host (`--server`).
    pub fn perform_server(&self, domain: &str, server: &str) -> Result<Map<String, Value>, String> {
        let tld = extract_tld(domain);
        if server.starts_with("http://") || server.starts_with("https://") {
            let resp = rdap_lookup(domain, server)?;
            if resp.code == 404 {
                return Ok(annotate(not_found_result(resp.obj.as_ref()), domain, &tld, server, "rdap"));
            }
            if resp.code == 429 {
                return Ok(annotate(rate_limited_result(&resp.raw_body, resp.retry_after), domain, &tld, server, "rdap"));
            }
            if resp.code != 200 {
                return Err(format!("rdap lookup failed ({}) for {domain}", resp.code));
            }
            let obj = resp.obj.ok_or_else(|| format!("empty rdap body for {domain}"))?;
            let mut r = rdap::map_domain(domain, &tld, server, &obj, &self.engine.status_codes);
            r.insert("raw".into(), Value::String(raw_json(&obj)));
            return Ok(annotate(r, domain, &tld, server, "rdap"));
        }
        if !self.engine.has_rule(&tld) {
            return Err(format!("no WHOIS rule for .{tld} (cannot parse {domain})"));
        }
        let raw = whois_lookup(domain, server)?;
        let mut r = self
            .engine
            .run(domain, &tld, server, &raw)
            .map_err(|e| e.0)?;
        r.insert("raw".into(), Value::String(raw));
        Ok(annotate(r, domain, &tld, server, "whois"))
    }
}

/// Resolve an IPv4/IPv6 network via rdap.org bootstrap redirector.
pub fn perform_ip(ip: &str) -> Result<Map<String, Value>, String> {
    let resp = rdap_get(&format!("https://rdap.org/ip/{ip}"))?;
    if resp.code != 200 {
        return Err(format!("rdap ip lookup failed ({}) for {ip}", resp.code));
    }
    let obj = resp.obj.ok_or_else(|| format!("empty rdap ip response for {ip}"))?;
    let mut r = rdap::map_ip(ip, &obj);
    r.insert("raw".into(), Value::String(raw_json(&obj)));
    Ok(r)
}

/// Resolve an ASN via rdap.org bootstrap redirector.
pub fn perform_asn(asn: &str) -> Result<Map<String, Value>, String> {
    let up = asn.trim().to_uppercase();
    let num = up.strip_prefix("AS").unwrap_or(&up);
    let resp = rdap_get(&format!("https://rdap.org/autnum/{num}"))?;
    if resp.code != 200 {
        return Err(format!("rdap asn lookup failed ({}) for {asn}", resp.code));
    }
    let obj = resp.obj.ok_or_else(|| format!("empty rdap asn response for {asn}"))?;
    let mut r = rdap::map_asn(asn, &obj);
    r.insert("raw".into(), Value::String(raw_json(&obj)));
    Ok(r)
}

/// Strip URL/path/port down to bare host (mirrors TS `hostFromQuery` & Go `HostFromQuery`).
pub fn host_from_query(q: &str) -> String {
    let s = q.trim();
    if s.contains("://") {
        if let Ok(u) = Url::parse(s) {
            if let Some(h) = u.host_str() {
                return h.trim_start_matches('[').trim_end_matches(']').to_string();
            }
        }
    }
    let mut h = match s.find(['/', '?', '#']) {
        Some(i) => &s[..i],
        None => s,
    };
    if h.contains(':') && !h.contains("::") && h.matches(':').count() == 1 {
        if let Some(i) = h.rfind(':') {
            h = &h[..i];
        }
    }
    h.to_string()
}

/// Auto-detect query kind: `"ip" | "asn" | "domain"`.
pub fn query_type(q: &str) -> &'static str {
    if q.parse::<IpAddr>().is_ok() {
        return "ip";
    }
    let s = q.trim().to_uppercase();
    if let Some(rest) = s.strip_prefix("AS") {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return "asn";
        }
    }
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
        return "asn";
    }
    "domain"
}

fn valid_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || s.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn extract_tld(domain: &str) -> String {
    domain
        .trim_end_matches('.')
        .to_lowercase()
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_string()
}

struct RdapResponse {
    obj: Option<Map<String, Value>>,
    code: u16,
    raw_body: String,
    retry_after: Option<u64>,
}

fn parse_retry_after_header(hdr: Option<&str>) -> Option<u64> {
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

fn extract_429_detail(raw_body: &str) -> String {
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

fn rate_limited_result(raw_body: &str, retry_after: Option<u64>) -> Map<String, Value> {
    const CALLER_MARKERS: &[&str] = &[
        "your ip", "rate limit", "quota", "too many requests from", "client limit", "per-ip", "single ip",
    ];
    const REGISTRY_MARKERS: &[&str] = &[
        "high volume of requests", "server is busy", "temporarily unavailable", "service unavailable", "overloaded", "try again later",
    ];
    let detail = extract_429_detail(raw_body);
    let check = if detail.is_empty() { raw_body } else { &detail };
    let low = check.to_ascii_lowercase();
    let error_kind = if CALLER_MARKERS.iter().any(|m| low.contains(m)) {
        "caller"
    } else if REGISTRY_MARKERS.iter().any(|m| low.contains(m)) {
        "registry"
    } else {
        "caller"
    };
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

fn is_empty_rdap_stub(r: &Map<String, Value>) -> bool {
    if r.get("outcome").and_then(|v| v.as_str()) != Some("registered") {
        return false;
    }
    ["status", "nameservers", "created", "updated", "expiration", "registrar"]
        .iter()
        .all(|k| matches!(r.get(*k), None | Some(Value::Null)))
}

fn free_result() -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("outcome".into(), Value::String("free".into()));
    m.insert("raw".into(), Value::String(r#"{"notFound":true}"#.into()));
    m
}

fn not_found_result(obj: Option<&Map<String, Value>>) -> Map<String, Value> {
    if let Some(doc) = obj {
        if rdap::is_blocked_rdap_404(doc) {
            let mut m = Map::new();
            m.insert("outcome".into(), Value::String("reserved".into()));
            m.insert("raw".into(), Value::String(raw_json(doc)));
            return m;
        }
    }
    free_result()
}

fn raw_json(obj: &Map<String, Value>) -> String {
    serde_json::to_string(obj).unwrap_or_default()
}

fn annotate(
    mut r: Map<String, Value>,
    domain: &str,
    tld: &str,
    server: &str,
    source: &str,
) -> Map<String, Value> {
    r.insert("domain".into(), Value::String(domain.into()));
    r.insert("tld".into(), Value::String(tld.into()));
    r.insert("whoisServer".into(), Value::String(server.into()));
    r.insert("source".into(), Value::String(source.into()));
    r
}

/* ----------------------------- network clients ----------------------------- */

fn whois_lookup(domain: &str, server: &str) -> Result<String, String> {
    let timeout = current_timeout();
    let dial_timeout = timeout.min(Duration::from_secs(10));
    let (host, port) = proxy::split_host_port(server, 43);

    if let Some(p) = proxy::get_parsed_proxy() {
        let mut stream = proxy::connect_via_proxy(&p, &host, port, dial_timeout)?;
        stream
            .write_all(format!("{domain}\r\n").as_bytes())
            .map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        return Ok(String::from_utf8_lossy(&buf).into_owned());
    }

    let addr = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("cannot resolve whois server {server}"))?;
    let mut stream =
        TcpStream::connect_timeout(&addr, dial_timeout).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(dial_timeout))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(format!("{domain}\r\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn rdap_lookup(domain: &str, base: &str) -> Result<RdapResponse, String> {
    let url = format!("{}/domain/{domain}", base.trim_end_matches('/'));
    rdap_get(&url)
}

fn rdap_get(url: &str) -> Result<RdapResponse, String> {
    if let Some(p) = proxy::get_parsed_proxy() {
        let mut last_err = String::new();
        for attempt in 0..2 {
            match proxy::proxied_http_get(url, &p, current_timeout(), 5) {
                Ok((code, body, retry_hdr)) => {
                    if code == 429 {
                        if attempt == 0 {
                            std::thread::sleep(Duration::from_secs(1));
                            continue;
                        }
                        return Ok(RdapResponse {
                            obj: None,
                            code: 429,
                            raw_body: body,
                            retry_after: parse_retry_after_header(retry_hdr.as_deref()),
                        });
                    }
                    if code >= 500 {
                        last_err = format!("rdap {url}: HTTP {code}");
                        if attempt == 0 {
                            std::thread::sleep(Duration::from_secs(1));
                        }
                        continue;
                    }
                    if code == 404 {
                        let trimmed = body.trim_start().to_ascii_lowercase();
                        if trimmed.starts_with("<!doctype") || trimmed.starts_with("<html") || trimmed.starts_with("<head") {
                            return Err(format!("rdap {url}: HTML 404 (server misconfigured)"));
                        }
                        let obj = serde_json::from_str::<Value>(&body)
                            .ok()
                            .and_then(|v| v.as_object().cloned());
                        return Ok(RdapResponse { obj, code: 404, raw_body: String::new(), retry_after: None });
                    }
                    if code != 200 {
                        return Ok(RdapResponse { obj: None, code, raw_body: String::new(), retry_after: None });
                    }
                    let val: Value =
                        serde_json::from_str(&body).map_err(|e| format!("rdap json parse: {e}"))?;
                    let obj = val
                        .as_object()
                        .cloned()
                        .ok_or_else(|| "rdap response is not an object".to_string())?;
                    return Ok(RdapResponse { obj: Some(obj), code: 200, raw_body: String::new(), retry_after: None });
                }
                Err(e) => {
                    last_err = e;
                    continue;
                }
            }
        }
        return Err(last_err);
    }

    let agent = ureq::AgentBuilder::new()
        .timeout(current_timeout())
        .build();
    let mut last_err = String::new();
    for attempt in 0..2 {
        match agent
            .get(url)
            .set("Accept", "application/rdap+json")
            .set("User-Agent", "whois2json/3")
            .call()
        {
            Ok(resp) => {
                let code = resp.status();
                let body = resp.into_string().map_err(|e| e.to_string())?;
                if code != 200 {
                    return Ok(RdapResponse { obj: None, code, raw_body: String::new(), retry_after: None });
                }
                let val: Value =
                    serde_json::from_str(&body).map_err(|e| format!("rdap json parse: {e}"))?;
                let obj = val
                    .as_object()
                    .cloned()
                    .ok_or_else(|| "rdap response is not an object".to_string())?;
                return Ok(RdapResponse { obj: Some(obj), code: 200, raw_body: String::new(), retry_after: None });
            }
            Err(ureq::Error::Status(code, resp)) => {
                if code == 429 {
                    let retry_after = parse_retry_after_header(resp.header("retry-after"));
                    let body = resp.into_string().unwrap_or_default();
                    if attempt == 0 {
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                    return Ok(RdapResponse { obj: None, code: 429, raw_body: body, retry_after });
                }
                if code >= 500 {
                    last_err = format!("rdap {url}: HTTP {code}");
                    if attempt == 0 {
                        std::thread::sleep(Duration::from_secs(1));
                    }
                    continue;
                }
                if code == 404 {
                    let body = resp.into_string().unwrap_or_default();
                    let trimmed = body.trim_start().to_ascii_lowercase();
                    if trimmed.starts_with("<!doctype") || trimmed.starts_with("<html") || trimmed.starts_with("<head") {
                        return Err(format!("rdap {url}: HTML 404 (server misconfigured)"));
                    }
                    let obj = serde_json::from_str::<Value>(&body)
                        .ok()
                        .and_then(|v| v.as_object().cloned());
                    return Ok(RdapResponse { obj, code: 404, raw_body: String::new(), retry_after: None });
                }
                return Ok(RdapResponse { obj: None, code, raw_body: String::new(), retry_after: None });
            }
            Err(ureq::Error::Transport(e)) => {
                last_err = e.to_string();
                continue;
            }
        }
    }
    Err(last_err)
}
