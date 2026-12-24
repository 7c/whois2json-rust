# whois2json (Rust)

[![Version](https://img.shields.io/badge/version-v3.5.1-blue)](#)
[![Supported TLDs](https://img.shields.io/badge/TLDs-1353%2F1437-brightgreen)](#capabilities)
[![License: ISC](https://img.shields.io/badge/license-ISC-lightgrey)](LICENSE)

Resolve **domains, IPv4/IPv6 addresses, and ASNs** to structured JSON — **RDAP-first** (RFC 7483),
with a **declarative port-43 WHOIS fallback engine** for ccTLDs and registries that still require it.

Part of the 4-language byte-identical **whois2json** client family:
[TypeScript](https://github.com/7c/whois2json-ts) · [Go](https://github.com/7c/whois2json-go) · **Rust** (this repo) · [Python](https://github.com/7c/whois2json-python)

## Install as CLI Tool

```bash
# Install self-contained release binary directly with cargo:
cargo install --git https://github.com/7c/whois2json-rust

# Or pin a specific release tag:
cargo install --git https://github.com/7c/whois2json-rust --tag v3.5.1
```

## Use as a Library Package

```toml
# Cargo.toml
[dependencies]
whois2json = { git = "https://github.com/7c/whois2json-rust", tag = "v3.5.1" }
```

```rust
use whois2json::lookup::LookupContext;

fn main() {
    let ctx = LookupContext::embedded().expect("embedded DSL rules");
    let res = ctx.lookup("nic.de", None, false);
    println!("{}", serde_json::to_string_pretty(&res).unwrap());
}
```

## CLI Usage & Features

Auto-detects domains (reducing URLs, subdomains, and IDNs to eTLD+1), IPv4/IPv6, and ASNs:

```bash
whois2json example.com nic.de 8.8.8.8 AS15169
whois2json --yaml nic.shop
whois2json --verify --raw example.com
whois2json --dry https://www.bbc.co.uk/news 8.8.8.8 AS15169

# Pipeline & monitoring mode (shared across all 4 clients):
cat domains.txt | whois2json -j 8 --ndjson
cat ideas.txt   | whois2json -j 6 --only free --ndjson
cat fleet.txt   | whois2json -j 8 --expiring 30 --stats

# Resilience & cross-language shared on-disk SHA-256 cache:
whois2json --timeout 10000 --cache /tmp/w2j-cache --cache-ttl 3600 --stats nic.de
```

- **Output formats:** `--json` (default), `--compact`/`-c`, `--ndjson`, `--csv`, `--yaml`/`--yml`, `--xml`, `--md`, `--text`, plus `--color`.
- **Flags:** `--server <uri>`, `--tld <tld>`, `--raw`, `--verify` (DNS NS cross-check flagging false-`free`), `--dry` (pure dispatch plan, zero network), `--stdin`/`-`, `-j/--concurrency <1..64>`, `--only <csv>`, `--expiring <days>`, `--stats`, `--timeout <500..120000>`, `--cache <dir>`, `--cache-ttl <sec>`.
- **Exit codes:** `0` all ok · `1` partial · `2` usage error · `3` all queries errored · `4` expiry alert (`--expiring`).


## Declarative DSL & Tests

This repository bundles the complete language-neutral WHOIS DSL, JSON Schemas, and curated cross-language conformance fixtures:

- `dsl/rules.generated.json` — compiled declarative rule bundle (191 WHOIS TLDs + EPP status map)
- `dsl/tlds/<tld>/rule.yaml` — human-readable declarative WHOIS rules (191 TLDs)
- `dsl/status/epp.yaml` — canonical EPP status normalization map
- `spec/` — JSON Schemas (`whois-rule.schema.json`, `output.schema.json`, `status.schema.json`)
- `tests/conformance/` — curated WHOIS, RDAP, IP, ASN, and 8-format golden fixtures

Run the full offline test suite:

```bash
cargo test --release      # unit + 1,100+ WHOIS/RDAP/IP/ASN/format conformance fixtures
```

## Capabilities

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

<details>
<summary>Full Per-TLD Capabilities Matrix (191 Declarative WHOIS TLDs — Outcomes, Core, Fields #1–#5, EPP Lifecycle)</summary>

- **Legend:** `UPPER` = declared & fixture-proven · `lower` = declared (not yet observed in snapshots) · `.` = unsupported
- **Outcomes:** `R` registered · `F` free · `V` reserved · `P` premium · `I` invalid · `E` error
- **Core:** `C` created · `U` updated · `X` expiration · `N` nameservers · `S` status · `G` registrar
- **Extended (#1-#5):** `D` dnssec · `H` handle · `R` registrant · `W` registrar.whoisServer · `T` transferred · `X` redacted

| TLD | Mode | Outcomes (RFVPIE) | Core (CUXNSG) | Ext #1-#5 (DHRWTX) | EPP Lifecycle |
| --- | --- | :---: | :---: | :---: | --- |
| .ac | whois-only | `RFVPie` | `CUXNSG` | `DHRW..` | clientHold, inactive, redemptionPeriod, serverHold |
| .academy | rdap+whois | `RFVPie` | `CUXNSG` | `DHRWtx` | autoRenewPeriod, clientHold, pendingDelete, redemptionPeriod |
| .ae | whois-only | `RF...e` | `...NSG` | `......` | inactive, pendingDelete |
| .af | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | inactive, serverHold |
| .ag | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | autoRenewPeriod, clientHold, redemptionPeriod |
| .ai | rdap+whois | `RFVPiE` | `CUXNSG` | `DHRWTx` | inactive, pendingDelete, serverHold |
| .am | whois-only | `RFV.I.` | `CUXNsG` | `......` | supported (unobserved) |
| .app | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | clientHold, inactive |
| .arpa | whois-only | `RF....` | `CU.Ns.` | `......` | supported (unobserved) |
| .at | whois-only | `RF....` | `.U.N.G` | `......` | - |
| .aw | whois-only | `RFV..E` | `C..NSG` | `D.....` | supported (unobserved) |
| .ax | whois-only | `RF...E` | `CUX.SG` | `......` | supported (unobserved) |
| .be | whois-only | `RF..IE` | `.....G` | `......` | - |
| .bf | whois-only | `RFvpie` | `CUXNSG` | `DHRw..` | inactive, serverHold |
| .bg | whois-only | `RF..IE` | `...NS.` | `D.....` | inactive |
| .bh | whois-only | `RFvpiE` | `CUXNSG` | `DHRW..` | inactive, pendingDelete, redemptionPeriod, serverHold |
| .bi | whois-only | `RFVpie` | `CUXNSG` | `DHRw..` | inactive, pendingDelete, serverHold |
| .biz | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtX` | inactive, pendingDelete |
| .bj | whois-only | `RFVpie` | `CUXNSG` | `DHRw..` | inactive, serverHold |
| .bn | whois-only | `RF....` | `CUX.SG` | `......` | supported (unobserved) |
| .bo | whois-only | `RF....` | `C.X...` | `..R...` | - |
| .br | rdap+whois | `RFv...` | `CUXNsg` | `dhrwtx` | supported (unobserved) |
| .buzz | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete, serverHold |
| .bw | whois-only | `RFVpie` | `CUXNSG` | `DHrW..` | pendingDelete |
| .by | whois-only | `RFVP..` | `CUXn.G` | `......` | - |
| .bz | whois-only | `RFvpie` | `CUXNSG` | `DHrW..` | clientHold, pendingDelete, redemptionPeriod |
| .ca | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | autoRenewPeriod, clientHold, inactive |
| .cc | rdap+whois | `RFvpie` | `CUXnSG` | `DHrWtx` | pendingDelete, redemptionPeriod |
| .cd | whois-only | `RFvpie` | `CUXNSG` | `DHRw..` | supported (unobserved) |
| .ci | whois-only | `RFvpie` | `CUXNSG` | `DHRw..` | inactive, pendingDelete, serverHold |
| .cl | whois-only | `RF...E` | `C.XNSG` | `..R...` | pendingDelete, redemptionPeriod |
| .club | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | autoRenewPeriod, clientHold, pendingDelete |
| .cm | rdap+whois | `RFVpie` | `CUXNSG` | `dHrwtx` | inactive, serverHold |
| .cn | whois-only | `RF..I.` | `C.XnSG` | `DH....` | inactive, pendingDelete |
| .co | whois-only | `RFVpie` | `CUXNSG` | `DHRW..` | autoRenewPeriod, clientHold, inactive |
| .com | rdap+whois | `RFv...` | `CUXNSG` | `DHrWtx` | redemptionPeriod |
| .cx | rdap+whois | `RFVpiE` | `CUXNSG` | `DHrwtx` | clientHold, inactive, pendingDelete, serverHold |
| .de | whois-only | `RF..IE` | `....S.` | `......` | redemptionPeriod |
| .design | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete, redemptionPeriod |
| .dk | whois-only | `RF...e` | `C.XNS.` | `D.....` | supported (unobserved) |
| .dm | whois-only | `RFVPIe` | `CUXNSG` | `DHRW..` | inactive |
| .do | whois-only | `RFvpie` | `CUXNSG` | `DhRw..` | clientHold, pendingDelete, redemptionPeriod, serverHold |
| .dz | whois-only | `RF....` | `.....G` | `......` | - |
| .edu | whois-only | `RF....` | `CUXN..` | `......` | - |
| .ee | whois-only | `RF..I.` | `CUXNSG` | `......` | serverHold |
| .eu | whois-only | `RF..I.` | `...N.G` | `......` | - |
| .fr | rdap+whois | `RFv...` | `CUXNSG` | `dhrwtx` | clientHold, inactive, pendingDelete |
| .ge | whois-only | `RF....` | `C.XNSG` | `......` | inactive |
| .gf | whois-only | `RF..i.` | `.U.N..` | `..R...` | - |
| .gg | whois-only | `RF....` | `...N.G` | `......` | - |
| .gh | whois-only | `RFvpie` | `CUXNSG` | `DHRw..` | clientHold |
| .gi | whois-only | `RFvpie` | `CUXNSG` | `DHrw..` | redemptionPeriod |
| .gl | whois-only | `RFvpiE` | `CUXNSG` | `DHrW..` | autoRenewPeriod, clientHold, inactive |
| .gn | whois-only | `RFvpie` | `CUXNSG` | `DHrW..` | supported (unobserved) |
| .hk | whois-only | `RFV..E` | `C.XnSG` | `......` | supported (unobserved) |
| .hr | whois-only | `RF....` | `CUXNsG` | `......` | supported (unobserved) |
| .hu | whois-only | `RF....` | `C.....` | `......` | - |
| .icu | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWtx` | clientHold, inactive |
| .ie | whois-only | `RFVpie` | `CUXNSG` | `DHrW..` | clientHold, pendingDelete, redemptionPeriod, serverHold |
| .il | whois-only | `RF....` | `C.XN..` | `D.....` | - |
| .im | whois-only | `RF....` | `..XN..` | `......` | - |
| .in | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete, redemptionPeriod |
| .inc | rdap+whois | `RFvpiE` | `CUXNSG` | `DHRWtx` | clientHold, inactive |
| .info | rdap+whois | `RFvPie` | `CUXNSG` | `DHRWtx` | autoRenewPeriod, clientHold, inactive |
| .io | whois-only | `RFVPiE` | `CUXNSG` | `DHRW..` | clientHold, inactive, redemptionPeriod |
| .ir | whois-only | `RF....` | `..xN..` | `......` | - |
| .it | whois-only | `RF...E` | `CUXNSG` | `D.....` | inactive, pendingDelete |
| .je | whois-only | `RF....` | `...N.G` | `......` | - |
| .jp | whois-only | `RF....` | `CUX...` | `......` | - |
| .ki | whois-only | `RFvpiE` | `CUXNSG` | `DHrw..` | supported (unobserved) |
| .kr | whois-only | `RF...E` | `CUXNSG` | `D.....` | supported (unobserved) |
| .kz | whois-only | `RF....` | `CU..SG` | `..R...` | supported (unobserved) |
| .la | whois-only | `RFvpie` | `CUXNSG` | `DHrW..` | autoRenewPeriod, clientHold, inactive, pendingDelete, redemptionPeriod, serverHold |
| .lc | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | autoRenewPeriod, clientHold, inactive |
| .loan | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete, redemptionPeriod, serverHold |
| .lol | rdap+whois | `RFvpiE` | `CUXNSG` | `DHRWtx` | inactive, serverHold |
| .ls | whois-only | `RF...E` | `CUXN.G` | `......` | - |
| .lt | whois-only | `RF....` | `C.XNSG` | `......` | pendingDelete |
| .lu | whois-only | `RF...E` | `...NSG` | `......` | supported (unobserved) |
| .lv | whois-only | `RF..I.` | `....SG` | `......` | supported (unobserved) |
| .ma | whois-only | `RFvpie` | `CUXNSG` | `dhrw..` | pendingDelete, serverHold |
| .mc | whois-only | `RF....` | `CUXNSG` | `D.....` | supported (unobserved) |
| .md | whois-only | `RF....` | `C.XNS.` | `D.....` | inactive, redemptionPeriod |
| .me | whois-only | `RFvPie` | `CUXNSG` | `DHRW..` | pendingDelete, redemptionPeriod |
| .mk | whois-only | `RF...e` | `CUXN.G` | `......` | - |
| .mm | whois-only | `RFvpiE` | `CUXNSG` | `DHRw..` | pendingDelete, redemptionPeriod |
| .mn | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | inactive, pendingDelete, redemptionPeriod |
| .mo | whois-only | `RF....` | `C.X...` | `......` | - |
| .mq | whois-only | `RF..i.` | `.U.N..` | `..r...` | - |
| .mr | whois-only | `RFvpie` | `CUXNSG` | `DHrw..` | inactive, serverHold |
| .mw | whois-only | `RF...E` | `CUXN.G` | `......` | - |
| .mx | whois-only | `RF...e` | `CUXN.G` | `......` | - |
| .my | whois-only | `RFVpie` | `CUXNSG` | `DHRW..` | clientHold, pendingDelete, redemptionPeriod, serverHold |
| .mz | whois-only | `RFvpie` | `CUXNSG` | `DHrW..` | clientHold, inactive, pendingDelete, serverHold |
| .nu | whois-only | `RF...e` | `CUXNSG` | `D.....` | clientHold, pendingDelete, serverHold |
| .nz | whois-only | `RFVpie` | `CUxNSG` | `Dhrw..` | autoRenewPeriod, inactive |
| .om | whois-only | `RFVpie` | `cuxNsG` | `dHRw..` | supported (unobserved) |
| .one | rdap+whois | `RFVpie` | `CUXnSG` | `DHRWtx` | inactive, pendingDelete, redemptionPeriod |
| .online | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWTX` | clientHold, inactive, serverHold |
| .pe | whois-only | `RF....` | `...NSG` | `......` | inactive, serverHold |
| .pics | rdap+whois | `RFvpiE` | `CUXNSG` | `DHRWtx` | inactive, serverHold |
| .pk | whois-only | `RF....` | `C.X...` | `......` | - |
| .pl | rdap+whois | `RFv..E` | `CUXnsG` | `Dhrwtx` | supported (unobserved) |
| .pr | whois-only | `RFVpie` | `CUXNSG` | `DHRw..` | inactive |
| .pro | rdap+whois | `RFvPiE` | `CUXNSG` | `DHrWtx` | clientHold, inactive, pendingDelete |
| .pt | whois-only | `RF....` | `C.XNS.` | `......` | pendingDelete |
| .qa | whois-only | `RFV...` | `.U.NSG` | `......` | serverHold |
| .ro | whois-only | `RF...e` | `C.xNSG` | `D.....` | supported (unobserved) |
| .rs | whois-only | `RF..i.` | `CUXNSG` | `D.....` | inactive, serverHold |
| .ru | whois-only | `RF..I.` | `C.XNSG` | `......` | supported (unobserved) |
| .sa | whois-only | `RF....` | `......` | `D.....` | - |
| .sb | whois-only | `RFvPiE` | `CUXNSG` | `DHrw..` | clientHold, inactive, pendingDelete, serverHold |
| .sc | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | clientHold, redemptionPeriod, serverHold |
| .se | whois-only | `RF...e` | `CUXNSG` | `D.....` | inactive, pendingDelete, serverHold |
| .sh | whois-only | `RFvPie` | `CUXNSG` | `DHRW..` | clientHold, inactive, redemptionPeriod |
| .shop | rdap+whois | `RFV..E` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete |
| .site | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWtX` | autoRenewPeriod, clientHold, inactive, pendingDelete, redemptionPeriod, serverHold |
| .sk | whois-only | `RF...E` | `CUXNSG` | `D.....` | clientHold, inactive, pendingDelete, redemptionPeriod, serverHold |
| .sl | whois-only | `RFVpie` | `CuXNsG` | `dhrw..` | supported (unobserved) |
| .sm | whois-only | `RFV.IE` | `C..NS.` | `......` | supported (unobserved) |
| .so | whois-only | `RFVpie` | `CUXNSG` | `DHrw..` | clientHold, inactive, pendingDelete, redemptionPeriod, serverHold |
| .space | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWtx` | clientHold, inactive, serverHold |
| .st | whois-only | `RF....` | `CUXNSG` | `......` | clientHold, pendingDelete, redemptionPeriod, serverHold |
| .su | whois-only | `RF...e` | `C.XNSG` | `......` | supported (unobserved) |
| .sx | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | clientHold, inactive, pendingDelete, redemptionPeriod, serverHold |
| .sy | whois-only | `RFVpie` | `CuXNSG` | `DHRw..` | clientHold, inactive, serverHold |
| .tc | whois-only | `RFvpie` | `CuXNSG` | `DhRw..` | pendingDelete, serverHold |
| .td | whois-only | `RFvpie` | `CUXNSG` | `DHrw..` | clientHold, inactive |
| .tech | rdap+whois | `RFVpiE` | `CUXnSG` | `DHRWtx` | inactive |
| .tg | whois-only | `RF....` | `C.X...` | `......` | - |
| .tl | whois-only | `RFVpiE` | `CUXNSG` | `DHRw..` | inactive, pendingDelete, serverHold |
| .tm | whois-only | `RFV...` | `..X.S.` | `......` | pendingDelete |
| .tn | whois-only | `RF...E` | `C...sG` | `......` | supported (unobserved) |
| .top | rdap+whois | `RFvpie` | `CUXNSG` | `DHRWtX` | autoRenewPeriod, inactive, serverHold |
| .tr | whois-only | `RF..IE` | `C.XNSG` | `......` | supported (unobserved) |
| .tv | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive |
| .tw | rdap+whois | `RFv.IE` | `CuXNSG` | `DHrwtx` | clientHold, inactive, pendingDelete |
| .ug | whois-only | `RFv.I.` | `CUXNS.` | `..R...` | supported (unobserved) |
| .uk | rdap+whois | `rFv.I.` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .us | whois-only | `RFVpie` | `CUXNSG` | `DHRW..` | autoRenewPeriod, clientHold, pendingDelete, serverHold |
| .vc | whois-only | `RFvpie` | `CUXNSG` | `DHrW..` | pendingDelete |
| .ve | whois-only | `RF...E` | `CUXN.G` | `......` | - |
| .vip | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete |
| .vu | whois-only | `RFVpIe` | `CUXNSG` | `DHRW..` | autoRenewPeriod, clientHold, inactive |
| .website | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWtx` | inactive, serverHold |
| .work | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete |
| .ws | whois-only | `RF...e` | `CUXNSG` | `.HRw..` | clientHold, inactive, pendingDelete, serverHold |
| .xn--2scrj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--3e0b707e | whois-only | `rf...e` | `cuxnsg` | `d.....` | supported (unobserved) |
| .xn--3hcrj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--45br5cyl | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--45brj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--4dbrk0ce | whois-only | `rf....` | `c.xn..` | `d.....` | - |
| .xn--80ao21a | whois-only | `rf....` | `cu..sg` | `......` | supported (unobserved) |
| .xn--90a3ac | whois-only | `RF..I.` | `CUXNSG` | `D.....` | inactive, serverHold |
| .xn--90ae | whois-only | `RF..Ie` | `...ns.` | `d.....` | supported (unobserved) |
| .xn--90ais | whois-only | `rFvPI.` | `cuxn.g` | `......` | - |
| .xn--d1alf | whois-only | `rF...e` | `cuxn.g` | `......` | - |
| .xn--e1a4c | whois-only | `RF..I.` | `...N.G` | `......` | - |
| .xn--fiqs8s | whois-only | `RF..i.` | `C.XNSG` | `DH....` | clientHold, pendingDelete |
| .xn--fiqz9s | whois-only | `RF..i.` | `C.XNSG` | `DH....` | supported (unobserved) |
| .xn--fpcrj9c3d | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--gecrj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--h2breg3eve | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--h2brj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--h2brj9c8c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--j1amh | whois-only | `RF....` | `CUXnSG` | `.H....` | inactive |
| .xn--j6w193g | whois-only | `rfv..e` | `c.xnsg` | `......` | supported (unobserved) |
| .xn--kprw13d | whois-only | `rf..ie` | `c.xnsg` | `......` | supported (unobserved) |
| .xn--lgbbat1ad8j | whois-only | `rf....` | `.....g` | `......` | - |
| .xn--mgb9awbf | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mgba3a4f16a | whois-only | `rf....` | `..xn..` | `......` | - |
| .xn--mgbaam7a8h | whois-only | `rf...e` | `...nsg` | `......` | supported (unobserved) |
| .xn--mgbah1a3hjkrd | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mgbbh1a | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mgbbh1a71e | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mgberp4a5d4ar | whois-only | `rf....` | `......` | `d.....` | - |
| .xn--mgbgu82a | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mgbx4cd0ab | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mix891f | whois-only | `rf....` | `c.x...` | `......` | - |
| .xn--ogbpf8fl | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--p1ai | whois-only | `RF..i.` | `C.XNSG` | `......` | supported (unobserved) |
| .xn--pgbs0dh | whois-only | `rf..ie` | `c...sg` | `......` | supported (unobserved) |
| .xn--q7ce6a | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--qxa6a | whois-only | `rf..i.` | `...n.g` | `......` | - |
| .xn--rvc1e0am3e | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--s9brj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--wgbl6a | whois-only | `rfv...` | `.u.nsg` | `......` | supported (unobserved) |
| .xn--xkc2dl3a5ee0h | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--y9a3aq | whois-only | `rFv.I.` | `cuxnsg` | `......` | supported (unobserved) |
| .xyz | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWTx` | autoRenewPeriod, inactive, pendingDelete, redemptionPeriod, serverHold |

</details>

## License

[ISC](LICENSE)
