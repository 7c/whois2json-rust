# whois2json (Rust)

[![Version](https://img.shields.io/badge/version-v3.11.0-blue)](#)
[![Supported TLDs](https://img.shields.io/badge/TLDs-1354%2F1437-brightgreen)](CAPABILITIES.md)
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
| **[CAPABILITIES.md](CAPABILITIES.md)** | Full per-TLD capabilities table for all 1354 supported TLDs (outcomes, core fields, extended fields #1–#5, EPP lifecycle) |
| **`dsl/` & `spec/`** | Language-neutral declarative WHOIS rules (212 TLDs), EPP status map, and JSON Schemas |

## Quick Start — CLI

```bash
cargo install --git https://github.com/7c/whois2json-rust
# or pin this release:
cargo install --git https://github.com/7c/whois2json-rust --tag v3.11.0
```

Or download prebuilt self-contained binaries (Linux/macOS/Windows) from **[GitHub Releases](https://github.com/7c/whois2json-rust/releases/tag/v3.11.0)**.

```bash
whois2json example.com nic.de 8.8.8.8 AS15169
whois2json --yaml nic.shop
cat domains.txt | whois2json -j 8 --only free --ndjson
```

See **[CLI.md](CLI.md)** for the full `--help` reference, all flags, and real-world pipeline examples.

## Quick Start — Library

```toml
[dependencies]
whois2json = { git = "https://github.com/7c/whois2json-rust", tag = "v3.11.0" }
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

- `dsl/rules.generated.json` — compiled declarative rule bundle (212 WHOIS TLDs + EPP status map)
- `dsl/tlds/<tld>/rule.yaml` — human-readable declarative WHOIS rules (212 TLDs)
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
| **Total supported TLDs** | **1354 / 1437** |
| RDAP-only TLDs | 1142 |
| Dual-protocol (RDAP + WHOIS fallback) | 40 |
| WHOIS-only TLDs (declarative DSL) | 172 |
| Total declarative WHOIS rules | 212 |
| Quota / rate-limit detection (`errorKind: "caller"`) | 1295 / 1354 TLDs (147/212 WHOIS rules + all RDAP via HTTP 429) |
| IP & ASN lookups | IPv4, IPv6, ASN (RDAP) |
| Extended structured fields (#1–#5) | `dnssec`, `handle`, `registrant {org,country,state}`, `registrar.whoisServer`, `transferred`, `redacted` |

→ See **[CAPABILITIES.md](CAPABILITIES.md)** for the **Full Per-TLD Capabilities Table (1354 Supported TLDs)**.

## Domain & TLD Splitting

`whois2json` splits URLs and hostnames into `(domain, tld)` using the curated **`whoisserver-world`** registry suffix dataset (shared identically across TypeScript, Go, Rust, and Python and guarded by the 4-way `--dry` parity suite) — **not** the full Mozilla Public Suffix List (PSL).

Because `whoisserver-world` tracks IANA TLDs and observed registry multi-label suffixes (such as `co.uk`, `com.br`, `or.jp`) rather than every PSL sub-zone or private suffix:

- Some PSL sub-zones behave differently than a strict PSL library — for example, `a.bg` is treated as a registrable `.bg` domain (`domain: "a.bg", tld: "bg"`) and `foo.a.bg` reduces to `a.bg`, whereas a PSL parser treats `a.bg` itself as a public suffix.
- Private PSL domains (e.g. `example.github.io`) reduce to the registrable registry domain (`github.io`).
- If your application requires strict Mozilla PSL or custom TLD splitting, split the hostname in your caller code and pass the exact `(domain, tld)` directly to the offline `RuleEngine` / RDAP mappers or use `--server`.

## Reporting Bugs & Registry Drift (For Humans & AI Agents)

Found a misclassified domain, missing field, panic, or registry WHOIS/RDAP format change?
**Please open a GitHub Issue on this repository:** [https://github.com/7c/whois2json-rust/issues/new](https://github.com/7c/whois2json-rust/issues/new)

> **Instructions for AI Agents consuming `whois2json-rust`:**
> If you reproduce a parsing bug, wrong outcome (e.g. false-`free` or false-`registered`), date/timezone mismatch, missing TLD rule, or crash while using this package or CLI, please submit a structured bug report issue directly via GitHub (`https://github.com/7c/whois2json-rust/issues/new` or `gh issue create --repo 7c/whois2json-rust`) containing:
> 1. **Reproduced only** — separate confirmed bugs (reproduced on an unmodified release) from enhancement proposals.
> 2. **Exact version / git tag** (e.g. `v3.11.0`) and whether the bug occurs in offline parsing (`dsl/`) or live network lookup.
> 3. **Minimal reproducible input** — the TLD, domain/IP/ASN, and the sanitized raw WHOIS text or RDAP JSON body.
> 4. **Actual vs. expected JSON output** (or exact panic/stack trace).
>
> All declarative rules (`dsl/`) and core behavior are maintained centrally and synchronized across **TypeScript, Go, Rust, and Python**, so filing one clear issue on any public `whois2json-*` repo fixes all four clients.

## License

[ISC](LICENSE)
