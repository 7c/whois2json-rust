//! whois2json (Rust) — RDAP-first domain/IP/ASN lookup CLI with full flag,
//! format, and exit-code parity across TypeScript, Go, Rust, and Python.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::process;
use std::sync::Mutex;
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use whois2json::format;
use whois2json::lookup::{self, verify, LookupContext};

fn render_usage() -> String {
    let no_color = env::var_os("NO_COLOR").map(|v| !v.is_empty()).unwrap_or(false);
    let c = |code: &str, s: &str| -> String {
        if no_color {
            s.to_string()
        } else {
            format!("\x1b[{code}m{s}\x1b[0m")
        }
    };
    let title = |s: &str| c("1;36", s);
    let head = |s: &str| c("1;33", s);
    let flag = |s: &str| c("32", s);
    let cmd = |s: &str| c("36", s);
    let dim = |s: &str| c("2", s);
    let ex = |line: &str| -> String {
        if let Some(i) = line.find('#') {
            format!("  {} {}", cmd(line[..i].trim_end()), dim(&line[i..]))
        } else {
            format!("  {}", cmd(line.trim()))
        }
    };

    format!(
        "{title} {sub}\n\n\
{desc_h}\n  Resolves domains, IP addresses and ASNs to structured JSON. Each argument is\n  auto-detected and routed:\n\n\
    {f_dom}   queried over RDAP first; falls back to classic port-43 WHOIS when\n             the TLD has no RDAP server or RDAP fails transiently. A 404 means\n             the domain is available (\"free\"). ~1200 TLDs are covered via RDAP,\n             plus 188 via the declarative WHOIS engine for the fallback path.\n\
    {f_ip}  queried over RDAP (RIR data: network range, type, country, abuse).\n\
    {f_asn}      queried over RDAP (\"AS15169\" or bare \"15169\").\n\n\
  Output is JSON: a single object for one argument, or an array for several.\n  Every successful result carries a \"source\" field: \"rdap\" or \"whois\".\n\n\
{usage_h}\n  {u1}\n  {u2}      {u2d}\n  {u3}\n\n\
{args_h}\n  {f_q}   one or more of: domain (example.com), IPv4 (8.8.8.8),\n            IPv6 (2001:4860:4860::8888), or ASN (AS15169 / 15169)\n\n\
{opts_h}\n  {o_srv}  override the server: an http(s) URL → RDAP base, else a classic\n                  WHOIS host. Forces that server (no RDAP↔WHOIS fallback).\n\
  {o_tld}     print the TLD record (whois/RDAP servers, type, IDN)\n\
  {o_data}    load rules.generated.json from this dir (default: embedded)\n\
  {o_col}         colorize JSON output (keys, values, outcome/source)\n\
  {o_raw}           include the raw RDAP/WHOIS payload under \"raw\"\n\
  {o_ver}        cross-check the outcome against DNS NS delegation\n\
  {o_dry}           print the resolved operation per query without network I/O\n\
  {o_stdin}         read queries from stdin (auto-enabled when piped; ignores # comments)\n\
  {o_conc} run up to N lookups concurrently (default: 1, streams --ndjson)\n\
  {o_only}  filter results by outcome, EPP status, kind, or source (e.g. free,pendingDelete)\n\
  {o_exp} annotate ageDays/expiresInDays/expiringSoon; exit 4 if any <= days\n\
  {o_to}  per-query network timeout in ms (default: 15000, range 500..120000)\n\
  {o_cdir}  on-disk shared JSON cache dir (reusable across TS/Go/Rust/Python CLIs)\n\
  {o_cttl} cache TTL in seconds (default: 3600)\n\
  {o_proxy}   route RDAP & WHOIS via socks4/socks4a/socks5/socks5h/http/https proxy\n\
  {o_stats}         print a 1-line colored batch summary to stderr\n\
  {o_json}          output JSON, pretty-printed (default)\n\
  {o_cmp}    output JSON, single line (minified)\n\
  {o_nd}  output newline-delimited JSON\n\
  {o_csv}           output CSV\n\
  {o_yml}    output YAML\n\
  {o_xml}           output XML\n\
  {o_md} output Markdown\n\
  {o_txt}    output plain indented text\n\
  {o_hlp}      show this help\n\n\
{exit_h}\n  {e0}  all lookups succeeded\n  {e1}  partial — some queries succeeded, some errored\n  {e2}  usage error (no arguments, unknown --tld)\n  {e3}  all queries errored\n  {e4}  expiry alert — one or more domains expire within --expiring <days>\n\n\
{fields_h}\n  {f_dom2}   outcome (registered|reserved|free|premium|invalid|error), status[],\n           nameservers[], created/updated/expiration, registrar{{...}}, source,\n           and for RDAP: handle, dnssec\n\
  {f_ip2}       handle, startAddress/endAddress, cidr, ipVersion, name, type,\n           country, status[], contacts[], events[]\n\
  {f_asn2}      handle, startAutnum/endAutnum, name, type, status[], contacts[], events[]\n\n\
{ex_h}\n{ex1}\n{ex2}\n{ex3}\n{ex4}\n{ex5}\n{ex6}\n{ex7}\n{ex8}\n",
        title = title("whois2json"),
        sub = dim("— registration data as JSON, RDAP-first (Rust)"),
        desc_h = head("DESCRIPTION"),
        f_dom = flag("domain"),
        f_ip = flag("IPv4/v6"),
        f_asn = flag("ASN"),
        usage_h = head("USAGE"),
        u1 = cmd("whois2json <query> [more ...] [--yaml|--xml|--md|--text|--csv|--compact|--ndjson]"),
        u2 = cmd("whois2json --tld <tld>"),
        u2d = dim("show the TLD record (whois + RDAP servers, type, IDN)"),
        u3 = cmd("whois2json --help"),
        args_h = head("ARGUMENTS"),
        f_q = flag("<query>"),
        opts_h = head("OPTIONS"),
        o_srv = flag("--server <uri>"),
        o_tld = flag("--tld <tld>"),
        o_data = flag("--data <dir>"),
        o_col = flag("--color"),
        o_raw = flag("--raw"),
        o_ver = flag("--verify"),
        o_dry = flag("--dry"),
        o_stdin = flag("--stdin"),
        o_conc = flag("-j, --concurrency <N>"),
        o_only = flag("--only <csv>"),
        o_exp = flag("--expiring <days>"),
        o_to = flag("--timeout <ms>"),
        o_cdir = flag("--cache <dir>"),
        o_cttl = flag("--cache-ttl <sec>"),
        o_proxy = flag("--proxy <url>"),
        o_stats = flag("--stats"),
        o_json = flag("--json"),
        o_cmp = flag("--compact|-c"),
        o_nd = flag("--ndjson|--jsonl"),
        o_csv = flag("--csv"),
        o_yml = flag("--yaml|--yml"),
        o_xml = flag("--xml"),
        o_md = flag("--md|--markdown"),
        o_txt = flag("--text|--txt"),
        o_hlp = flag("-h, --help"),
        exit_h = head("EXIT CODES"),
        e0 = flag("0"),
        e1 = flag("1"),
        e2 = flag("2"),
        e3 = flag("3"),
        e4 = flag("4"),
        fields_h = head("OUTPUT FIELDS"),
        f_dom2 = flag("domain"),
        f_ip2 = flag("ip"),
        f_asn2 = flag("asn"),
        ex_h = head("EXAMPLES"),
        ex1 = ex("whois2json example.com                  # one domain (RDAP)"),
        ex2 = ex("whois2json nic.shop                     # RDAP-only TLD"),
        ex3 = ex("whois2json google.de                    # no RDAP → WHOIS engine fallback"),
        ex4 = ex("whois2json 8.8.8.8                      # IPv4 network"),
        ex5 = ex("whois2json 2001:4860:4860::8888         # IPv6 network"),
        ex6 = ex("whois2json AS15169                      # ASN"),
        ex7 = ex("whois2json --yaml nic.shop              # YAML output"),
        ex8 = ex("whois2json --verify example.com         # DNS NS cross-check"),
    )
}

fn read_stdin_queries() -> Vec<String> {
    let stdin = io::stdin();
    let mut out = Vec::new();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let stripped = match line.find('#') {
            Some(idx) => &line[..idx],
            None => &line,
        };
        let clean = stripped.trim();
        if !clean.is_empty() {
            out.push(clean.to_string());
        }
    }
    out
}

fn matches_only(rec: &Map<String, Value>, only: &HashSet<String>) -> bool {
    if only.is_empty() {
        return true;
    }
    for k in ["outcome", "kind", "source"] {
        if let Some(s) = rec.get(k).and_then(|v| v.as_str()) {
            if only.contains(&s.to_lowercase()) {
                return true;
            }
        }
    }
    if rec.contains_key("error") && only.contains("error") {
        return true;
    }
    if let Some(arr) = rec.get("status").and_then(|v| v.as_array()) {
        for x in arr {
            if let Some(s) = x.as_str() {
                if only.contains(&s.to_lowercase()) {
                    return true;
                }
            }
        }
    }
    false
}

fn apply_expiring(rec: &mut Map<String, Value>, threshold_days: i64, now: DateTime<Utc>) -> bool {
    if rec.get("outcome").and_then(|v| v.as_str()) != Some("registered") {
        return false;
    }
    let Some(exp_str) = rec.get("expiration").and_then(|v| v.as_str()).map(String::from) else {
        return false;
    };
    let Ok(exp_dt) = DateTime::parse_from_rfc3339(&exp_str) else {
        return false;
    };
    let exp_utc = exp_dt.with_timezone(&Utc);
    let expires_in_days = ((exp_utc - now).num_milliseconds() as f64 / 86_400_000.0).floor() as i64;
    if let Some(cr_str) = rec.get("created").and_then(|v| v.as_str()) {
        if let Ok(cr_dt) = DateTime::parse_from_rfc3339(cr_str) {
            let age_days =
                ((now - cr_dt.with_timezone(&Utc)).num_milliseconds() as f64 / 86_400_000.0).floor()
                    as i64;
            rec.insert("ageDays".into(), Value::Number(age_days.into()));
        }
    }
    rec.insert("expiresInDays".into(), Value::Number(expires_in_days.into()));
    let soon = expires_in_days <= threshold_days;
    rec.insert("expiringSoon".into(), Value::Bool(soon));
    if soon {
        let dom = rec.get("domain").and_then(|v| v.as_str()).unwrap_or("");
        if expires_in_days < 0 {
            eprintln!("expiring: {dom} — EXPIRED {}d ago ({exp_str})", -expires_in_days);
        } else {
            eprintln!("expiring: {dom} — expires in {expires_in_days}d ({exp_str})");
        }
    }
    soon
}

/// Minimal zero-dependency FIPS 180-4 SHA-256 for the cross-language disk cache key.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

fn cache_hash(input: &str, server: &str, raw: bool, verify: bool) -> String {
    let key = format!(
        "v1|{}|{}|{}|{}",
        input.trim().to_lowercase(),
        server,
        if raw { "1" } else { "0" },
        if verify { "1" } else { "0" },
    );
    sha256_hex(key.as_bytes())
}

fn cache_read(dir: &str, hash: &str, ttl_sec: i64) -> Option<Map<String, Value>> {
    let p = Path::new(dir).join(format!("{hash}.json"));
    let text = fs::read_to_string(p).ok()?;
    let doc: Value = serde_json::from_str(&text).ok()?;
    let cached_at = doc.get("cachedAt")?.as_i64()?;
    let now_sec = Utc::now().timestamp();
    if now_sec - cached_at > ttl_sec {
        return None;
    }
    doc.get("result")?.as_object().cloned()
}

fn cache_write(dir: &str, hash: &str, ttl_sec: i64, result: &Map<String, Value>) {
    let _ = fs::create_dir_all(dir);
    let p = Path::new(dir).join(format!("{hash}.json"));
    let mut env = Map::new();
    env.insert("cachedAt".into(), Value::Number(Utc::now().timestamp().into()));
    env.insert("ttlSec".into(), Value::Number(ttl_sec.into()));
    env.insert("result".into(), Value::Object(result.clone()));
    if let Ok(s) = serde_json::to_string(&Value::Object(env)) {
        let _ = fs::write(p, s);
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut queries = Vec::new();
    let mut data_dir: Option<String> = None;
    let mut server: Option<String> = None;
    let mut tld_flag: Option<String> = None;
    let mut color = false;
    let mut raw = false;
    let mut do_verify = false;
    let mut dry = false;
    let mut use_stdin = false;
    let mut stats = false;
    let mut concurrency: usize = 1;
    let mut only_raw: Option<String> = None;
    let mut expiring_days: Option<i64> = None;
    let mut timeout_ms: u64 = 15_000;
    let mut cache_dir: Option<String> = None;
    let mut cache_ttl: i64 = 3600;
    let mut proxy_url: Option<String> = None;
    let mut help = false;
    let mut fmt_flags: HashMap<&str, bool> = HashMap::new();

    let parse_conc = |v: &str| -> usize {
        match v.parse::<usize>() {
            Ok(n) if (1..=64).contains(&n) => n,
            _ => {
                eprintln!("Invalid --concurrency/-j value: {v} (must be integer 1..64)");
                process::exit(2);
            }
        }
    };
    let parse_exp = |v: &str| -> i64 {
        match v.parse::<i64>() {
            Ok(n) if n >= 0 => n,
            _ => {
                eprintln!("Invalid --expiring value: {v} (must be integer >= 0)");
                process::exit(2);
            }
        }
    };
    let parse_to = |v: &str| -> u64 {
        match v.parse::<u64>() {
            Ok(n) if (500..=120_000).contains(&n) => n,
            _ => {
                eprintln!("Invalid --timeout value: {v} (must be integer 500..120000)");
                process::exit(2);
            }
        }
    };
    let parse_ttl = |v: &str| -> i64 {
        match v.parse::<i64>() {
            Ok(n) if n >= 1 => n,
            _ => {
                eprintln!("Invalid --cache-ttl value: {v} (must be integer >= 1)");
                process::exit(2);
            }
        }
    };

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => help = true,
            "--color" => color = true,
            "--raw" => raw = true,
            "--verify" => do_verify = true,
            "--dry" => dry = true,
            "--stdin" | "-" => use_stdin = true,
            "--stats" => stats = true,
            "--json" => {
                fmt_flags.insert("json", true);
            }
            "--yaml" | "--yml" => {
                fmt_flags.insert("yaml", true);
            }
            "--xml" => {
                fmt_flags.insert("xml", true);
            }
            "--md" | "--markdown" => {
                fmt_flags.insert("md", true);
            }
            "--text" | "--txt" => {
                fmt_flags.insert("text", true);
            }
            "--ndjson" | "--jsonl" => {
                fmt_flags.insert("ndjson", true);
            }
            "--compact" | "-c" => {
                fmt_flags.insert("compact", true);
            }
            "--csv" => {
                fmt_flags.insert("csv", true);
            }
            "--data" | "--server" | "--tld" | "-j" | "--concurrency" | "--only" | "--expiring"
            | "--timeout" | "--cache" | "--cache-ttl" | "--proxy" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for {a}");
                    process::exit(2);
                }
                let v = args[i].clone();
                match a {
                    "--data" => data_dir = Some(v),
                    "--server" => server = Some(v),
                    "--tld" => tld_flag = Some(v),
                    "-j" | "--concurrency" => concurrency = parse_conc(&v),
                    "--only" => only_raw = Some(v),
                    "--expiring" => expiring_days = Some(parse_exp(&v)),
                    "--timeout" => timeout_ms = parse_to(&v),
                    "--cache" => cache_dir = Some(v),
                    "--cache-ttl" => cache_ttl = parse_ttl(&v),
                    "--proxy" => proxy_url = Some(v),
                    _ => {}
                }
            }
            s if s.starts_with("--data=") => data_dir = Some(s["--data=".len()..].to_string()),
            s if s.starts_with("--server=") => server = Some(s["--server=".len()..].to_string()),
            s if s.starts_with("--tld=") => tld_flag = Some(s["--tld=".len()..].to_string()),
            s if s.starts_with("--concurrency=") => concurrency = parse_conc(&s["--concurrency=".len()..]),
            s if s.starts_with("--only=") => only_raw = Some(s["--only=".len()..].to_string()),
            s if s.starts_with("--expiring=") => expiring_days = Some(parse_exp(&s["--expiring=".len()..])),
            s if s.starts_with("--timeout=") => timeout_ms = parse_to(&s["--timeout=".len()..]),
            s if s.starts_with("--cache=") => cache_dir = Some(s["--cache=".len()..].to_string()),
            s if s.starts_with("--cache-ttl=") => cache_ttl = parse_ttl(&s["--cache-ttl=".len()..]),
            s if s.starts_with("--proxy=") => proxy_url = Some(s["--proxy=".len()..].to_string()),
            s if s.starts_with('-') => {
                eprintln!("unknown flag: {s}");
                process::exit(2);
            }
            _ => queries.push(args[i].clone()),
        }
        i += 1;
    }

    if help {
        print!("{}", render_usage());
        process::exit(0);
    }

    let only_set: HashSet<String> = only_raw
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    if let Some(ref p_url) = proxy_url {
        if let Err(e) = lookup::set_proxy(Some(p_url)) {
            eprintln!("Invalid --proxy value: {e}");
            process::exit(2);
        }
    }

    let ctx = match LookupContext::init(data_dir.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("init: {e}");
            process::exit(2);
        }
    };

    let out_fmt = format::pick_format(&fmt_flags);

    if let Some(t) = tld_flag {
        let tld = t.trim().trim_start_matches('.').to_lowercase();
        match ctx.tld_record(&tld) {
            Some(rec) => {
                println!("{}", format::format_output(&[Value::Object(rec)], out_fmt, color));
                process::exit(0);
            }
            None => {
                eprintln!("Unknown TLD: {tld}");
                process::exit(2);
            }
        }
    }

    if use_stdin || (queries.is_empty() && !io::stdin().is_terminal()) {
        queries.extend(read_stdin_queries());
    }

    if queries.is_empty() {
        eprint!("{}", render_usage());
        process::exit(2);
    }

    lookup::set_timeout_ms(timeout_ms);
    let cache_dir = cache_dir.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    let started = Instant::now();
    let stream_ndjson = out_fmt == "ndjson";
    let total = queries.len();

    let eval_one = |q: &str| -> (Map<String, Value>, bool, bool, bool) {
        if dry {
            let mut plan = ctx.plan(q);
            if let Some(p) = lookup::get_parsed_proxy() {
                plan.insert("proxy".into(), Value::String(p.redacted_url()));
            }
            return (plan, false, false, false);
        }
        let now = Utc::now();
        let srv_str = server.as_deref().unwrap_or("");
        if let Some(ref cdir) = cache_dir {
            let h = cache_hash(q, srv_str, raw, do_verify);
            if let Some(mut cached) = cache_read(cdir, &h, cache_ttl) {
                let exp_hit = expiring_days
                    .map(|d| apply_expiring(&mut cached, d, now))
                    .unwrap_or(false);
                return (cached, false, exp_hit, true);
            }
        }
        let now_iso = now.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
        let host = lookup::host_from_query(q);
        let res = match lookup::query_type(&host) {
            "ip" => lookup::perform_ip(&host),
            "asn" => lookup::perform_asn(&host),
            _ => match ctx.registrable_domain(&host) {
                None => Err(format!("invalid domain: {q}")),
                Some((dom, _tld)) => {
                    let mut r = if let Some(ref srv) = server {
                        ctx.perform_server(&dom, srv)
                    } else {
                        ctx.perform(&dom)
                    };
                    if let Ok(ref mut map) = r {
                        if do_verify {
                            let outcome = map
                                .get("outcome")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let v = verify::verify(&dom, outcome);
                            if v.get("conflict").and_then(|x| x.as_bool()) == Some(true) {
                                let note = v.get("note").and_then(|x| x.as_str()).unwrap_or("");
                                eprintln!("verify: {dom} — {note}");
                            }
                            map.insert("verify".into(), Value::Object(v));
                        }
                    }
                    r
                }
            },
        };
        match res {
            Ok(mut m) => {
                if !raw {
                    m.remove("raw");
                }
                m.insert("time".into(), Value::String(now_iso));
                if let Some(ref cdir) = cache_dir {
                    if m.get("outcome").and_then(|v| v.as_str()) != Some("error") {
                        let h = cache_hash(q, srv_str, raw, do_verify);
                        cache_write(cdir, &h, cache_ttl, &m);
                    }
                }
                let exp_hit = expiring_days
                    .map(|d| apply_expiring(&mut m, d, now))
                    .unwrap_or(false);
                (m, false, exp_hit, false)
            }
            Err(e) => {
                let mut m = Map::new();
                m.insert("query".into(), Value::String(q.to_string()));
                m.insert("error".into(), Value::String(e));
                (m, true, false, false)
            }
        }
    };

    let results_mu: Mutex<Vec<Option<Map<String, Value>>>> = Mutex::new(vec![None; total]);
    let state_mu: Mutex<(usize, usize, usize, usize, usize)> = Mutex::new((0, 0, 0, 0, 0)); // (next_idx, errs, exp_hits, shown, cache_hits)
    let workers = concurrency.min(total);

    if workers <= 1 {
        let mut stdout = io::stdout();
        for (idx, q) in queries.iter().enumerate() {
            let (rec, is_err, exp_hit, was_cached) = eval_one(q);
            let mut st = state_mu.lock().unwrap();
            if is_err {
                st.1 += 1;
            }
            if exp_hit {
                st.2 += 1;
            }
            if was_cached {
                st.4 += 1;
            }
            if stream_ndjson && matches_only(&rec, &only_set) {
                st.3 += 1;
                let line = format::format_output(&[Value::Object(rec.clone())], "ndjson", color);
                let _ = writeln!(stdout, "{line}");
                let _ = stdout.flush();
            }
            results_mu.lock().unwrap()[idx] = Some(rec);
        }
    } else {
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    let idx = {
                        let mut st = state_mu.lock().unwrap();
                        let i = st.0;
                        if i >= total {
                            return;
                        }
                        st.0 += 1;
                        i
                    };
                    let (rec, is_err, exp_hit, was_cached) = eval_one(&queries[idx]);
                    let mut st = state_mu.lock().unwrap();
                    if is_err {
                        st.1 += 1;
                    }
                    if exp_hit {
                        st.2 += 1;
                    }
                    if was_cached {
                        st.4 += 1;
                    }
                    if stream_ndjson && matches_only(&rec, &only_set) {
                        st.3 += 1;
                        let line =
                            format::format_output(&[Value::Object(rec.clone())], "ndjson", color);
                        let mut stdout = io::stdout().lock();
                        let _ = writeln!(stdout, "{line}");
                        let _ = stdout.flush();
                    }
                    results_mu.lock().unwrap()[idx] = Some(rec);
                });
            }
        });
    }

    let results: Vec<Map<String, Value>> = results_mu
        .into_inner()
        .unwrap()
        .into_iter()
        .flatten()
        .collect();
    let (_, errs, expiring_hits, mut shown_count, cache_hits) = state_mu.into_inner().unwrap();

    if !stream_ndjson {
        let filtered: Vec<Value> = results
            .iter()
            .filter(|m| matches_only(m, &only_set))
            .cloned()
            .map(Value::Object)
            .collect();
        shown_count = filtered.len();
        if !filtered.is_empty() {
            println!("{}", format::format_output(&filtered, out_fmt, color));
        } else if out_fmt == "json" || out_fmt == "compact" {
            println!("[]");
        }
    }

    if stats {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for m in &results {
            let k = m
                .get("outcome")
                .or_else(|| m.get("kind"))
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| {
                    if m.contains_key("error") {
                        "error".to_string()
                    } else {
                        "ok".to_string()
                    }
                });
            *counts.entry(k).or_insert(0) += 1;
        }
        let breakdown: Vec<String> = counts.iter().map(|(k, v)| format!("{k}:{v}")).collect();
        let mut parts = vec![format!("{total} queried ({})", breakdown.join(" "))];
        if !only_set.is_empty() {
            parts.push(format!("{shown_count} shown"));
        }
        if cache_dir.is_some() {
            parts.push(format!("{cache_hits} cached"));
        }
        if let Some(d) = expiring_days {
            parts.push(format!("{expiring_hits} expiring <={d}d"));
        }
        parts.push(format!("{}ms", started.elapsed().as_millis()));
        let no_color = env::var_os("NO_COLOR").map(|v| !v.is_empty()).unwrap_or(false);
        let lbl = if no_color { "stats:" } else { "\x1b[1;33mstats:\x1b[0m" };
        eprintln!("{lbl} {}", parts.join(" · "));
    }

    if errs == 0 {
        if expiring_hits > 0 {
            process::exit(4);
        }
        process::exit(0);
    } else if errs == total {
        process::exit(3);
    } else {
        process::exit(1);
    }
}
