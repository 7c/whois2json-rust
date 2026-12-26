# whois2json (Rust) — Library Guide & API Examples

← Back to [README.md](README.md) · See also [CLI.md](CLI.md) · [CAPABILITIES.md](CAPABILITIES.md)

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
whois2json = { git = "https://github.com/7c/whois2json-rust", tag = "v3.10.0" }
serde_json = "1"

# For offline-only RuleEngine/RDAP-mapper usage with ZERO network/TLS/crypto deps
# (avoids pulling ureq/rustls/ring into downstream binaries):
# whois2json = { git = "https://github.com/7c/whois2json-rust", tag = "v3.10.0", default-features = false }
```

> Both `data/rules.generated.json` and `data/tlds.json` are compiled into the crate via `include_str!`, so binaries using this crate require **zero external data files**.

## 1. Domain, IP & ASN Lookups (RDAP-first + WHOIS Fallback)

```rust
use whois2json::lookup::{self, LookupContext};

fn main() -> Result<(), String> {
    // Configure per-query network timeout (ms) and optional native proxy (socks4/4a/5/5h/http/https):
    lookup::set_timeout_ms(10_000);
    // lookup::set_proxy(Some("socks5://user:pass@127.0.0.1:1080"))?;

    // Initialize with embedded DSL rules & TLD dataset (pass Some("/path") to override rules):
    let ctx = LookupContext::init(None)?;

    // 1. Domain lookup (RDAP-first, automatic WHOIS fallback):
    let dom = ctx.perform("nic.de")?;
    println!("domain: {}", serde_json::to_string_pretty(&dom).unwrap());

    // 2. Force a specific WHOIS server or RDAP base URL:
    let forced = ctx.perform_server("example.com", "whois.verisign-grs.com")?;
    println!("source: {}", forced["source"]);

    // 3. IPv4 / IPv6 and ASN lookups (RDAP):
    let ip = lookup::perform_ip("8.8.8.8")?;
    let asn = lookup::perform_asn("AS15169")?;
    println!("ip={} asn={}", ip["cidr"], asn["name"]);
    Ok(())
}
```

## 2. Dry-Run Planning, URL Reduction, TLD Info & DNS Verification

```rust
use whois2json::lookup::{self, verify, LookupContext};

fn main() -> Result<(), String> {
    let ctx = LookupContext::init(None)?;

    let host = lookup::host_from_query("https://www.bbc.co.uk/news");
    println!("registrable: {:?}", ctx.registrable_domain(&host)); // Some(("bbc.co.uk", "uk"))
    println!("query_type:  {}", lookup::query_type("AS15169"));   // "asn"

    // Zero-network dispatch plan:
    let plan = ctx.plan("https://www.bbc.co.uk/news");
    println!("plan: {}", serde_json::to_string(&plan).unwrap());

    // Inspect TLD metadata:
    if let Some(tld) = ctx.tld_record("de") {
        println!("de servers: {}", tld["whoisServer"]);
    }

    // DNS NS cross-check (detects false-free when NS records are delegated):
    let check = verify::verify("example.com", "free");
    println!("conflict={} note={}", check["conflict"], check["note"]);
    Ok(())
}
```

## 3. Offline Parsing (WHOIS DSL Engine & RDAP Mappers — Zero Network)

```rust
use serde_json::Value;
use whois2json::{dataset, engine::RuleEngine, format, rdap};

fn main() {
    let eng = RuleEngine::from_json(dataset::RULES_JSON).expect("valid embedded rules");

    if eng.has_rule("de") {
        let parsed = eng
            .run("nic.de", "de", "whois.denic.de", "Domain: nic.de\nStatus: connect\n")
            .expect("parse ok");
        let yaml = format::format_output(&[Value::Object(parsed)], "yaml", false);
        println!("{yaml}");
    }

    // Offline RFC 7483 RDAP mapping:
    // let dom = rdap::map_domain("example.com", "com", "https://rdap.verisign.com/com/v1/", &raw_obj, &eng.status_codes);
    // let ip  = rdap::map_ip("8.8.8.8", &raw_ip_obj);
    // let asn = rdap::map_asn("AS15169", &raw_asn_obj);
}
```

## Crate Module Reference

| Module | Key Exports |
| --- | --- |
| `whois2json::lookup` | `LookupContext::{init, perform, perform_server, plan, registrable_domain, tld_record}`, `perform_ip`, `perform_asn`, `set_timeout_ms`, `host_from_query`, `query_type` |
| `whois2json::lookup::verify` | `verify`, `verdict` |
| `whois2json::engine` | `RuleEngine::{from_json, from_file, has_rule, run}`, `WhoisError` |
| `whois2json::rdap` | `map_domain`, `map_ip`, `map_asn` |
| `whois2json::format` | `format_output`, `pick_format`, `ordered_keys`, `json_compact` |
| `whois2json::dataset` | `RULES_JSON`, `TLDS_JSON` (compile-time embedded DSL & TLD datasets) |

## Canonical Result Schema

All 4 language implementations produce byte-identical JSON structures conforming to `spec/output.schema.json`:

- **Domain outcomes:** `registered`, `free`, `reserved`, `premium`, `invalid`, `error`
- **Core domain fields:** `domain`, `tld`, `outcome`, `source` (`"rdap"` | `"whois"`), `whoisServer` / `rdapServer`, `status[]` (canonical RFC 8056 EPP codes), `nameservers[]`, `created`, `updated`, `expiration`, `registrar {name, url, id, email, phone, whoisServer}`
- **Extended fields (#1–#5, omitted when unavailable):** `dnssec` (bool), `handle` (registry ROID), `registrant {org, country, state}`, `registrar.whoisServer`, `transferred` (ISO-8601), `redacted` (bool)
- **IP network fields:** `objectType: "ip"`, `query`, `handle`, `name`, `cidr`, `startAddress`, `endAddress`, `ipVersion`, `type`, `country`, `status[]`, `contacts[]`, `events[]`, `source: "rdap"`
- **ASN fields:** `objectType: "asn"`, `query`, `handle`, `name`, `startAutnum`, `endAutnum`, `type`, `country`, `status[]`, `contacts[]`, `events[]`, `source: "rdap"`
