//! Cross-language conformance test suite for Rust — replays ALL shared static
//! fixtures (`tests/conformance/{whois,rdap,ip,asn,format}`) and asserts
//! byte-identical canonical JSON / formatted output vs TypeScript and Go.

use std::fs;
use std::path::Path;

use serde_json::{Map, Value};
use whois2json::engine::RuleEngine;
use whois2json::format;
use whois2json::rdap;

/// Canonical compact JSON with sorted object keys for deep equality comparison.
fn canon_json(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut ks: Vec<&String> = m.keys().collect();
            ks.sort();
            let parts: Vec<String> = ks
                .into_iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canon_json(&m[k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(canon_json).collect();
            format!("[{}]", parts.join(","))
        }
        _ => serde_json::to_string(v).unwrap(),
    }
}

#[test]
fn test_whois_conformance() {
    let eng = RuleEngine::from_file("data/rules.generated.json").expect("load rules");
    let base = Path::new("tests/conformance/whois");
    let mut tld_dirs: Vec<_> = fs::read_dir(base)
        .expect("read conformance/whois")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .collect();
    tld_dirs.sort_by_key(|e| e.file_name());

    let mut grand_total = 0usize;
    let mut failures = Vec::new();

    for td in tld_dirs {
        let tld = td.file_name().to_string_lossy().to_string();
        let files: Vec<_> = fs::read_dir(td.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        for f in files {
            let Ok(text) = fs::read_to_string(f.path()) else {
                continue;
            };
            let Ok(fix) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            let domain = fix["domain"].as_str().unwrap_or("");
            let server = fix["whoisServer"].as_str().unwrap_or("");
            let raw = fix["raw"].as_str().unwrap_or("");
            let expected = &fix["expected"];
            grand_total += 1;

            let actual = match eng.run(domain, &tld, server, raw) {
                Ok(m) => Value::Object(m),
                Err(_) => {
                    let mut m = Map::new();
                    m.insert("threw".into(), Value::Bool(true));
                    Value::Object(m)
                }
            };

            if canon_json(expected) != canon_json(&actual) {
                if failures.len() < 15 {
                    failures.push(format!(
                        ".{tld} {domain}\n  expected: {}\n  got:      {}",
                        canon_json(expected),
                        canon_json(&actual)
                    ));
                }
            }
        }
    }

    assert!(grand_total > 0, "no WHOIS fixtures found");
    assert!(
        failures.is_empty(),
        "WHOIS conformance mismatches (checked {grand_total} fixtures):\n{}",
        failures.join("\n")
    );
    eprintln!("WHOIS conformance: {grand_total} fixtures passed");
}

#[test]
fn test_rdap_conformance() {
    let eng = RuleEngine::from_file("data/rules.generated.json").expect("load rules");
    let base = Path::new("tests/conformance/rdap");
    let mut total = 0usize;
    let mut failures = Vec::new();

    for td in fs::read_dir(base).expect("read conformance/rdap").flatten() {
        if !td.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        for f in fs::read_dir(td.path()).unwrap().flatten() {
            let Ok(text) = fs::read_to_string(f.path()) else {
                continue;
            };
            let Ok(fix) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            let domain = fix["domain"].as_str().unwrap_or("");
            let tld = fix["tld"].as_str().unwrap_or("");
            let server = fix["rdapServer"].as_str().unwrap_or("");
            let Some(rdap_obj) = fix["rdap"].as_object() else {
                continue;
            };
            let expected = &fix["expected"];
            total += 1;

            let actual = Value::Object(rdap::map_domain(
                domain,
                tld,
                server,
                rdap_obj,
                &eng.status_codes,
            ));
            if canon_json(expected) != canon_json(&actual) {
                failures.push(format!(
                    ".{tld} {domain}\n  expected: {}\n  got:      {}",
                    canon_json(expected),
                    canon_json(&actual)
                ));
            }
        }
    }
    assert!(total > 0, "no RDAP fixtures found");
    assert!(
        failures.is_empty(),
        "RDAP conformance mismatches:\n{}",
        failures.join("\n")
    );
    eprintln!("RDAP conformance: {total} fixtures passed");
}

#[test]
fn test_ip_asn_conformance() {
    for kind in ["ip", "asn"] {
        let dir = Path::new("tests/conformance").join(kind);
        let mut total = 0usize;
        for f in fs::read_dir(&dir).expect("read ip/asn dir").flatten() {
            let Ok(text) = fs::read_to_string(f.path()) else {
                continue;
            };
            let Ok(fix) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            let query = fix["query"].as_str().unwrap_or("");
            let Some(raw) = fix["raw"].as_object() else {
                continue;
            };
            let expected = &fix["expected"];
            total += 1;
            let actual = if kind == "ip" {
                Value::Object(rdap::map_ip(query, raw))
            } else {
                Value::Object(rdap::map_asn(query, raw))
            };
            assert_eq!(
                canon_json(expected),
                canon_json(&actual),
                "{kind} mismatch for {query}"
            );
        }
        assert!(total > 0, "no {kind} fixtures found");
    }
}

#[test]
fn test_format_conformance() {
    let dir = Path::new("tests/conformance/format");
    let raw = fs::read_to_string(dir.join("input.json")).expect("read format input.json");
    let rows: Vec<Value> = serde_json::from_str(&raw).expect("parse format input.json");
    for fmt in ["json", "yaml", "xml", "md", "text", "ndjson", "compact", "csv"] {
        let want = fs::read_to_string(dir.join(format!("{fmt}.txt"))).expect("read fmt fixture");
        let got = format::format_output(&rows, fmt, false);
        assert_eq!(got, want, "format {fmt} mismatch");
    }
}

#[test]
fn test_no_rule_guesses_on_garbage_or_panics_on_unicode_dates() {
    let eng = RuleEngine::from_file("data/rules.generated.json").expect("load rules");
    let raw_bundle: Value =
        serde_json::from_str(&fs::read_to_string("data/rules.generated.json").unwrap()).unwrap();
    let garbage = [
        "Too many requests, please try again later.\n",
        "502 Bad Gateway\n",
        "Too busy server\n",
        "-\n",
        "",
    ];
    for (tld, rule) in raw_bundle["whois"].as_object().unwrap() {
        let srv = rule
            .get("expectWhoisServer")
            .and_then(|v| v.as_str())
            .unwrap_or("whois.example");
        for raw in garbage {
            if let Ok(res) = eng.run(&format!("example.{tld}"), tld, srv, raw) {
                let outcome = res.get("outcome").and_then(|v| v.as_str()).unwrap_or("");
                assert!(
                    outcome != "free" && outcome != "registered",
                    "rule .{tld} guessed {outcome:?} on garbage input {raw:?}"
                );
            }
        }
    }

    // A6: Arabic-Indic digits must return Err, never panic.
    assert!(eng
        .run("a.kr", "kr", "whois.kr", "Domain Name : a.kr\nRegistered Date : ٢٠٠٦. ٠٤. ٠٣.\n")
        .is_err());
    // A7: Multi-byte UTF-8 character across byte index 8/19 must return Err, never panic.
    assert!(eng
        .run("a.at", "at", "whois.nic.at", "domain: a.at\nchanged: 2024111é 19:36:02\n")
        .is_err());
    // A13 / B6: Domain names containing marker words & terms-of-use boilerplate must stay registered.
    let a13_cases = [
        ("globalblock.ac", "ac", "whois.nic.ac", "Domain Name: globalblock.ac\r\nCreation Date: 2020-01-01T00:00:00Z\r\nRegistry Expiry Date: 2027-01-01T00:00:00Z\r\n"),
        ("55000000002.de", "de", "whois.denic.de", "Domain: 55000000002.de\nStatus: connect\n"),
        ("exceeded.kr", "kr", "whois.kr", "Domain Name                 : exceeded.kr\nRegistered Date             : 2020. 01. 01.\n"),
        ("timeout.tr", "tr", "whois.trabis.gov.tr", "** Domain Name: timeout.tr\r\nCreated on..............: 2020-Jan-01.\r\n"),
        ("invalid.tw", "tw", "whois.twnic.net.tw", "Domain Name: invalid.tw\r\nRecord created on 2020-01-01 00:00:00 (UTC+8)\r\n"),
        ("erreur.tn", "tn", "whois.ati.tn", "Domain name.........: erreur.tn\nCreation date.......: 01-01-2020 00:00:00 GMT+1\n"),
        ("example.dk", "dk", "whois.punktum.dk", "Domain: example.dk\nStatus: Active\n# Terms: sending too many queries or exceeding rate limit is forbidden.\n"),
        ("example.ro", "ro", "whois.rotld.ro", "Domain Name: example.ro\nDomain Status: OK\n% Too many queries may result in a block.\n"),
        ("example.mx", "mx", "whois.mx", "Domain Name: example.mx\nCreated On: 2020-01-01\n% Too many queries may be rate limited.\n"),
    ];
    for (dom, tld, srv, raw) in a13_cases {
        let res = eng.run(dom, tld, srv, raw).expect(dom);
        assert_eq!(
            res.get("outcome").and_then(|v| v.as_str()),
            Some("registered"),
            "A13/B6 regression for {dom}: {res:?}"
        );
    }

    // A3: WHOIS answer for a different domain must never be classified as registered.
    let a3_mismatches = [
        ("a.ac", "ac", "whois.nic.ac", "Domain Name: b.ac\r\nCreation Date: 2020-01-01T00:00:00Z\r\nRegistry Expiry Date: 2027-01-01T00:00:00Z\r\n"),
        ("a.de", "de", "whois.denic.de", "Domain: b.de\nStatus: connect\n"),
        ("a.tr", "tr", "whois.trabis.gov.tr", "** Domain Name: b.tr\r\nCreated on..............: 2020-Jan-01.\r\n"),
        ("a.jp", "jp", "whois.jprs.jp", "[Domain Name]                   B.JP\n"),
        ("a.cl", "cl", "whois.nic.cl", "Domain name: b.cl\nCreation date: 2020-01-01 00:00:00 CLST\n"),
        ("a.gg", "gg", "whois.gg", "Domain:\n     b.gg\n\nDomain Status:\n     Active\n"),
        ("a.kg", "kg", "whois.kg", "Domain B.KG (ACTIVE)\n"),
        ("other.xn--90a3ac", "xn--90a3ac", "whois.rnids.rs", "Domain name: 656.срб\n"),
    ];
    for (dom, tld, srv, raw) in a3_mismatches {
        if let Ok(res) = eng.run(dom, tld, srv, raw) {
            assert_ne!(
                res.get("outcome").and_then(|v| v.as_str()),
                Some("registered"),
                "A3 regression: {dom} matched wrong domain response: {res:?}"
            );
        }
    }
    let idn = eng
        .run("656.xn--90a3ac", "xn--90a3ac", "whois.rnids.rs", "Domain name: 656.срб\n")
        .expect("IDN echo");
    assert_eq!(idn.get("outcome").and_then(|v| v.as_str()), Some("registered"));

    // A4: RDAP 404 GlobalBlock detection.
    let blocked: Map<String, Value> = serde_json::from_str(
        r#"{"errorCode":404,"notices":[{"title":"Blocked Domain","description":["This name has been blocked by a GlobalBlock service."]}]}"#,
    )
    .unwrap();
    assert!(rdap::is_blocked_rdap_404(&blocked));
    let normal: Map<String, Value> =
        serde_json::from_str(r#"{"errorCode":404,"title":"Not Found"}"#).unwrap();
    assert!(!rdap::is_blocked_rdap_404(&normal));

    // B9: Offline HTTP 429 attribution & result builder (available without `network` feature).
    assert_eq!(
        rdap::error_kind_429(r#"{"title":"Too Many Requests","description":["We are currently experiencing a high volume of requests. Please try again later."]}"#),
        "registry"
    );
    assert_eq!(
        rdap::error_kind_429(r#"{"description":["Server is busy now, please try again later."]}"#),
        "registry"
    );
    assert_eq!(rdap::error_kind_429(r#"{"title":"Rate limit exceeded"}"#), "caller");
    assert_eq!(
        rdap::error_kind_429(r#"{"description":["Too many requests from your IP address. Please try again later."]}"#),
        "caller"
    );
    assert_eq!(rdap::error_kind_429(""), "caller");
    assert_eq!(rdap::parse_retry_after_header(Some("0")), Some(0));
    assert_eq!(rdap::parse_retry_after_header(Some("3600")), Some(3600));
    assert_eq!(rdap::parse_retry_after_header(Some("bad")), None);
    let busy = rdap::rate_limited_result(
        r#"{"description":["Server is busy now, please try again later."]}"#,
        Some(0),
    );
    assert_eq!(busy.get("errorKind").and_then(|v| v.as_str()), Some("registry"));
    assert_eq!(busy.get("retryAfter").and_then(|v| v.as_u64()), Some(0));
}
