# whois2json (Rust)

[![Version](https://img.shields.io/badge/version-v3.5.2-blue)](#)
[![Supported TLDs](https://img.shields.io/badge/TLDs-1353%2F1437-brightgreen)](CAPABILITIES.md)
[![License: ISC](https://img.shields.io/badge/license-ISC-lightgrey)](LICENSE)

Resolve **domains, IPv4/IPv6 addresses, and ASNs** to structured JSON — **RDAP-first** (RFC 7483),
with a **declarative port-43 WHOIS fallback engine** for ccTLDs and registries that still require it.

Part of the 4-language byte-identical **whois2json** client family:
[TypeScript](https://github.com/7c/whois2json-ts) · [Go](https://github.com/7c/whois2json-go) · **Rust** (this repo) · [Python](https://github.com/7c/whois2json-python)

## Documentation

| Guide | Contents |
| --- | --- |
| **[CLI.md](CLI.md)** | Full `--help` output, every flag, all 8 output formats, stdin/concurrency pipelines, `--only` filtering, `--expiring` alerts, shared `--cache`, exit codes |
| **[LIBRARY.md](LIBRARY.md)** | Complete Rust package API reference, domain/IP/ASN lookups, timeouts, DNS verification, offline WHOIS DSL engine & RDAP mappers, and formatters |
| **[CAPABILITIES.md](CAPABILITIES.md)** | Full per-TLD capabilities table for all 1353 supported TLDs (outcomes, core fields, extended fields #1–#5, EPP lifecycle) |
| **`dsl/` & `spec/`** | Language-neutral declarative WHOIS rules (191 TLDs), EPP status map, and JSON Schemas |

## Quick Start — CLI

```bash
cargo install --git https://github.com/7c/whois2json-rust
# or pin this release:
cargo install --git https://github.com/7c/whois2json-rust --tag v3.5.2
```

Or download prebuilt self-contained binaries (Linux/macOS/Windows) from **[GitHub Releases](https://github.com/7c/whois2json-rust/releases/tag/v3.5.2)**.

```bash
whois2json example.com nic.de 8.8.8.8 AS15169
whois2json --yaml nic.shop
cat domains.txt | whois2json -j 8 --only free --ndjson
```

See **[CLI.md](CLI.md)** for the full `--help` reference, all flags, and real-world pipeline examples.

## Quick Start — Library

```toml
[dependencies]
whois2json = { git = "https://github.com/7c/whois2json-rust", tag = "v3.5.2" }
```

```rust
use whois2json::lookup::LookupContext;

fn main() {
    let ctx = LookupContext::init(None).expect("embedded DSL rules");
    let res = ctx.perform("nic.de").expect("lookup failed");
    println!("{}", serde_json::to_string_pretty(&res).unwrap());
}
```

See **[LIBRARY.md](LIBRARY.md)** for the complete Rust API reference and offline DSL/RDAP usage examples.

## Declarative DSL & Conformance Tests

This repository bundles the complete language-neutral WHOIS DSL, JSON Schemas, and curated cross-language conformance fixtures:

- `dsl/rules.generated.json` — compiled declarative rule bundle (191 WHOIS TLDs + EPP status map)
- `dsl/tlds/<tld>/rule.yaml` — human-readable declarative WHOIS rules (191 TLDs)
- `dsl/status/epp.yaml` — canonical EPP status normalization map
- `spec/` — JSON Schemas (`whois-rule.schema.json`, `output.schema.json`, `status.schema.json`)
- `tests/conformance/` — 1,100+ curated WHOIS, RDAP, IP, ASN, and 8-format golden fixtures

Run the full offline test suite:

```bash
cargo test --release      # unit + 1,100+ WHOIS/RDAP/IP/ASN/format conformance fixtures
```

## Capabilities Summary

| Metric | Count |
| --- | ---: |
| TLD dataset | `whoisserver-world 1.1.36` (1437 known TLDs) |
| **Total supported TLDs** | **1353 / 1437** |
| RDAP-only TLDs | 1162 |
| Dual-protocol (RDAP + WHOIS fallback) | 37 |
| WHOIS-only TLDs (declarative DSL) | 154 |
| Total declarative WHOIS rules | 191 |
| IP & ASN lookups | IPv4, IPv6, ASN (RDAP) |
| Extended structured fields (#1–#5) | `dnssec`, `handle`, `registrant {org,country,state}`, `registrar.whoisServer`, `transferred`, `redacted` |

→ See **[CAPABILITIES.md](CAPABILITIES.md)** for the **Full Per-TLD Capabilities Table (1353 Supported TLDs)**.

## License

[ISC](LICENSE)
