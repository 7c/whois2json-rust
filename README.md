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

## License

[ISC](LICENSE)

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

### Full Per-TLD Capabilities Table (1353 Supported TLDs)

- **Legend:** `UPPER` = declared & fixture-proven · `lower` = declared (not yet observed in snapshots) · `.` = unsupported
- **Outcomes:** `R` registered · `F` free · `V` reserved · `P` premium · `I` invalid · `E` error
- **Core:** `C` created · `U` updated · `X` expiration · `N` nameservers · `S` status · `G` registrar
- **Extended (#1-#5):** `D` dnssec · `H` handle · `R` registrant · `W` registrar.whoisServer · `T` transferred · `X` redacted

| TLD | Mode | Outcomes (RFVPIE) | Core (CUXNSG) | Ext #1-#5 (DHRWTX) | EPP Lifecycle |
| --- | --- | :---: | :---: | :---: | --- |
| .aaa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .aarp | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .abb | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .abbott | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .abbvie | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .abc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .able | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .abogado | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .abudhabi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ac | whois-only | `RFVPie` | `CUXNSG` | `DHRW..` | clientHold, inactive, redemptionPeriod, serverHold |
| .academy | rdap+whois | `RFVPie` | `CUXNSG` | `DHRWtx` | autoRenewPeriod, clientHold, pendingDelete, redemptionPeriod |
| .accenture | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .accountant | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .accountants | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .aco | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .actor | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ad | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ads | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .adult | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ae | whois-only | `RF...e` | `...NSG` | `......` | inactive, pendingDelete |
| .aeg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .aero | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .aetna | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .af | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | inactive, serverHold |
| .afl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .africa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ag | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | autoRenewPeriod, clientHold, redemptionPeriod |
| .agakhan | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .agency | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ai | rdap+whois | `RFVPiE` | `CUXNSG` | `DHRWTx` | inactive, pendingDelete, serverHold |
| .aig | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .airbus | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .airforce | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .airtel | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .akdn | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .alibaba | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .alipay | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .allfinanz | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .allstate | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ally | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .alsace | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .alstom | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .am | whois-only | `RFV.I.` | `CUXNsG` | `......` | supported (unobserved) |
| .amazon | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .americanexpress | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .americanfamily | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .amex | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .amfam | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .amica | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .amsterdam | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .analytics | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .android | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .anquan | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .anz | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .aol | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .apartments | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .app | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | clientHold, inactive |
| .apple | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .aquarelle | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ar | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .arab | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .aramco | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .archi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .army | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .arpa | whois-only | `RF....` | `CU.Ns.` | `......` | supported (unobserved) |
| .art | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .arte | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .as | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .asda | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .asia | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .associates | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .at | whois-only | `RF....` | `.U.N.G` | `......` | - |
| .athleta | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .attorney | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .au | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .auction | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .audi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .audible | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .audio | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .auspost | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .author | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .auto | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .autos | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .aw | whois-only | `RFV..E` | `C..NSG` | `D.....` | supported (unobserved) |
| .aws | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ax | whois-only | `RF...E` | `CUX.SG` | `......` | supported (unobserved) |
| .axa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .azure | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .baby | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .baidu | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .banamex | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .band | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bank | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bar | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .barcelona | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .barclaycard | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .barclays | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .barefoot | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bargains | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .baseball | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .basketball | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bauhaus | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bayern | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bbc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bbt | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bbva | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bcg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bcn | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .be | whois-only | `RF..IE` | `.....G` | `......` | - |
| .beats | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .beauty | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .beer | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .berlin | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .best | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bestbuy | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bet | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bf | whois-only | `RFvpie` | `CUXNSG` | `DHRw..` | inactive, serverHold |
| .bg | whois-only | `RF..IE` | `...NS.` | `D.....` | inactive |
| .bh | whois-only | `RFvpiE` | `CUXNSG` | `DHRW..` | inactive, pendingDelete, redemptionPeriod, serverHold |
| .bharti | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bi | whois-only | `RFVpie` | `CUXNSG` | `DHRw..` | inactive, pendingDelete, serverHold |
| .bible | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bid | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bike | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bing | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bingo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bio | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .biz | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtX` | inactive, pendingDelete |
| .bj | whois-only | `RFVpie` | `CUXNSG` | `DHRw..` | inactive, serverHold |
| .black | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .blackfriday | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .blockbuster | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .blog | rdap | `Rfv...` | `CUXNSG` | `DHrWtX` | inactive |
| .bloomberg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .blue | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bm | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bms | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bmw | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bn | whois-only | `RF....` | `CUX.SG` | `......` | supported (unobserved) |
| .bnpparibas | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bo | whois-only | `RF....` | `C.X...` | `..R...` | - |
| .boats | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .boehringer | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bofa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bom | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bond | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .boo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .book | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .booking | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bosch | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bostik | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .boston | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bot | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .boutique | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .box | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .br | rdap+whois | `RFv...` | `CUXNsg` | `dhrwtx` | supported (unobserved) |
| .bradesco | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .bridgestone | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .broadway | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .broker | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .brother | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .brussels | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .build | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .builders | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .business | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .buy | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .buzz | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete, serverHold |
| .bw | whois-only | `RFVpie` | `CUXNSG` | `DHrW..` | pendingDelete |
| .by | whois-only | `RFVP..` | `CUXn.G` | `......` | - |
| .bz | whois-only | `RFvpie` | `CUXNSG` | `DHrW..` | clientHold, pendingDelete, redemptionPeriod |
| .bzh | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ca | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | autoRenewPeriod, clientHold, inactive |
| .cab | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cafe | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cal | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .call | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .calvinklein | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cam | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .camera | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .camp | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .canon | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .capetown | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .capital | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .capitalone | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .car | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .caravan | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cards | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .care | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .career | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .careers | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cars | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .casa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .case | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cash | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .casino | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cat | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .catering | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .catholic | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cba | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cbn | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cbre | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cc | rdap+whois | `RFvpie` | `CUXnSG` | `DHrWtx` | pendingDelete, redemptionPeriod |
| .cd | whois-only | `RFvpie` | `CUXNSG` | `DHRw..` | supported (unobserved) |
| .center | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ceo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cern | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cfa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cfd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .chanel | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .channel | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .charity | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .chase | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .chat | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cheap | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .chintai | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .christmas | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .chrome | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .church | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ci | whois-only | `RFvpie` | `CUXNSG` | `DHRw..` | inactive, pendingDelete, serverHold |
| .cipriani | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .circle | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cisco | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .citadel | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .citi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .citic | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .city | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cl | whois-only | `RF...E` | `C.XNSG` | `..R...` | pendingDelete, redemptionPeriod |
| .claims | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cleaning | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .click | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .clinic | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .clinique | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .clothing | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cloud | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .club | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | autoRenewPeriod, clientHold, pendingDelete |
| .clubmed | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cm | rdap+whois | `RFVpie` | `CUXNSG` | `dHrwtx` | inactive, serverHold |
| .cn | whois-only | `RF..I.` | `C.XnSG` | `DH....` | inactive, pendingDelete |
| .co | whois-only | `RFVpie` | `CUXNSG` | `DHRW..` | autoRenewPeriod, clientHold, inactive |
| .coach | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .codes | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .coffee | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .college | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cologne | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .com | rdap+whois | `RFv...` | `CUXNSG` | `DHrWtx` | redemptionPeriod |
| .commbank | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .community | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .company | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .compare | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .computer | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .comsec | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .condos | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .construction | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .consulting | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .contact | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .contractors | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cooking | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cool | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .coop | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .corsica | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .country | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .coupon | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .coupons | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .courses | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cpa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cr | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .credit | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .creditcard | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .creditunion | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cricket | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .crown | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .crs | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cruise | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cruises | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cuisinella | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cv | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cx | rdap+whois | `RFVpiE` | `CUXNSG` | `DHrwtx` | clientHold, inactive, pendingDelete, serverHold |
| .cymru | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cyou | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .cz | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dad | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dance | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .data | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .date | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dating | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .datsun | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .day | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dclk | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dds | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .de | whois-only | `RF..IE` | `....S.` | `......` | redemptionPeriod |
| .deal | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dealer | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .deals | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .degree | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .delivery | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dell | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .deloitte | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .delta | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .democrat | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dental | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dentist | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .desi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .design | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete, redemptionPeriod |
| .dev | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dhl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .diamonds | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .diet | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .digital | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .direct | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .directory | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .discount | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .discover | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dish | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .diy | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dk | whois-only | `RF...e` | `C.XNS.` | `D.....` | supported (unobserved) |
| .dm | whois-only | `RFVPIe` | `CUXNSG` | `DHRW..` | inactive |
| .dnp | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .do | whois-only | `RFvpie` | `CUXNSG` | `DhRw..` | clientHold, pendingDelete, redemptionPeriod, serverHold |
| .docs | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .doctor | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dog | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .domains | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dot | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .download | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .drive | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dtv | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dubai | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dupont | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .durban | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dvag | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dvr | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .dz | whois-only | `RF....` | `.....G` | `......` | - |
| .earth | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .eat | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ec | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .eco | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .edeka | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .edu | whois-only | `RF....` | `CUXN..` | `......` | - |
| .education | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ee | whois-only | `RF..I.` | `CUXNSG` | `......` | serverHold |
| .email | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .emerck | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .energy | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .engineer | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .engineering | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .enterprises | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .epson | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .equipment | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ericsson | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .erni | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .esq | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .estate | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .eu | whois-only | `RF..I.` | `...N.G` | `......` | - |
| .eurovision | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .eus | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .events | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .exchange | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .expert | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .exposed | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .express | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .extraspace | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fage | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fail | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fairwinds | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .faith | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .family | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fan | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fans | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .farm | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .farmers | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fashion | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fast | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fedex | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .feedback | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ferrari | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ferrero | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fidelity | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fido | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .film | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .final | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .finance | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .financial | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fire | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .firestone | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .firmdale | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fish | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fishing | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fit | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fitness | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fj | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .flickr | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .flights | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .flir | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .florist | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .flowers | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fly | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fm | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .foo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .food | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .football | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ford | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .forex | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .forsale | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .forum | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .foundation | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fox | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fr | rdap+whois | `RFv...` | `CUXNSG` | `dhrwtx` | clientHold, inactive, pendingDelete |
| .free | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fresenius | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .frl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .frogans | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .frontier | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ftr | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fujitsu | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fun | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fund | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .furniture | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .futbol | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .fyi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gal | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gallery | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gallo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gallup | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .game | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .games | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gap | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .garden | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gay | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gbiz | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gdn | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ge | whois-only | `RF....` | `C.XNSG` | `......` | inactive |
| .gea | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gent | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .genting | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .george | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gf | whois-only | `RF..i.` | `.U.N..` | `..R...` | - |
| .gg | whois-only | `RF....` | `...N.G` | `......` | - |
| .ggee | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gh | whois-only | `RFvpie` | `CUXNSG` | `DHRw..` | clientHold |
| .gi | whois-only | `RFvpie` | `CUXNSG` | `DHrw..` | redemptionPeriod |
| .gift | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gifts | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gives | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .giving | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gl | whois-only | `RFvpiE` | `CUXNSG` | `DHrW..` | autoRenewPeriod, clientHold, inactive |
| .glass | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gle | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .global | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .globo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gmail | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gmbh | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gmo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gmx | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gn | whois-only | `RFvpie` | `CUXNSG` | `DHrW..` | supported (unobserved) |
| .godaddy | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gold | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .goldpoint | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .golf | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .goodyear | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .goog | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .google | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gop | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .got | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gov | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .grainger | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .graphics | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gratis | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .green | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gripe | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .grocery | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .group | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gs | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gucci | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .guge | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .guide | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .guitars | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .guru | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .gy | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hair | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hamburg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hangout | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .haus | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hbo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hdfc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hdfcbank | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .health | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .healthcare | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .help | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .helsinki | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .here | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hermes | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hiphop | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hisamitsu | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hitachi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hiv | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hk | whois-only | `RFV..E` | `C.XnSG` | `......` | supported (unobserved) |
| .hkt | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hn | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hockey | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .holdings | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .holiday | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .homedepot | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .homegoods | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .homes | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .homesense | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .honda | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .horse | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hospital | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .host | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hosting | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hot | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hotels | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hotmail | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .house | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .how | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hr | whois-only | `RF....` | `CUXNsG` | `......` | supported (unobserved) |
| .hsbc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ht | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hu | whois-only | `RF....` | `C.....` | `......` | - |
| .hughes | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hyatt | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .hyundai | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ibm | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .icbc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ice | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .icu | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWtx` | clientHold, inactive |
| .id | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ie | whois-only | `RFVpie` | `CUXNSG` | `DHrW..` | clientHold, pendingDelete, redemptionPeriod, serverHold |
| .ieee | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ifm | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ikano | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .il | whois-only | `RF....` | `C.XN..` | `D.....` | - |
| .im | whois-only | `RF....` | `..XN..` | `......` | - |
| .imamat | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .imdb | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .immo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .immobilien | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .in | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete, redemptionPeriod |
| .inc | rdap+whois | `RFvpiE` | `CUXNSG` | `DHRWtx` | clientHold, inactive |
| .industries | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .infiniti | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .info | rdap+whois | `RFvPie` | `CUXNSG` | `DHRWtx` | autoRenewPeriod, clientHold, inactive |
| .ing | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ink | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .institute | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .insurance | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .insure | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .int | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .international | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .intuit | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .investments | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .io | whois-only | `RFVPiE` | `CUXNSG` | `DHRW..` | clientHold, inactive, redemptionPeriod |
| .ipiranga | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ir | whois-only | `RF....` | `..xN..` | `......` | - |
| .irish | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .is | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ismaili | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ist | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .istanbul | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .it | whois-only | `RF...E` | `CUXNSG` | `D.....` | inactive, pendingDelete |
| .itau | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .itv | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jaguar | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .java | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jcb | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .je | whois-only | `RF....` | `...N.G` | `......` | - |
| .jeep | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jetzt | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jewelry | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jio | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jll | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jmp | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jnj | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jobs | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .joburg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jot | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .joy | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jp | whois-only | `RF....` | `CUX...` | `......` | - |
| .jpmorgan | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .jprs | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .juegos | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .juniper | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kaufen | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kddi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ke | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kerryhotels | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kerryproperties | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kfh | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ki | whois-only | `RFvpiE` | `CUXNSG` | `DHrw..` | supported (unobserved) |
| .kia | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kids | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kim | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kindle | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kitchen | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kiwi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .koeln | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .komatsu | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kosher | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kpmg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kpn | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kr | whois-only | `RF...E` | `CUXNSG` | `D.....` | supported (unobserved) |
| .krd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kred | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kuokgroup | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ky | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kyoto | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .kz | whois-only | `RF....` | `CU..SG` | `..R...` | supported (unobserved) |
| .la | whois-only | `RFvpie` | `CUXNSG` | `DHrW..` | autoRenewPeriod, clientHold, inactive, pendingDelete, redemptionPeriod, serverHold |
| .lacaixa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lamborghini | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lamer | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .land | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .landrover | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lanxess | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lasalle | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lat | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .latino | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .latrobe | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .law | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lawyer | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lb | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lc | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | autoRenewPeriod, clientHold, inactive |
| .lds | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lease | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .leclerc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lefrak | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .legal | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lego | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lexus | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lgbt | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lidl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .life | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lifeinsurance | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lifestyle | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lighting | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .like | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lilly | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .limited | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .limo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lincoln | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .link | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .live | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .living | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .llc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .llp | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .loan | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete, redemptionPeriod, serverHold |
| .loans | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .locker | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .locus | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lol | rdap+whois | `RFvpiE` | `CUXNSG` | `DHRWtx` | inactive, serverHold |
| .london | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lotte | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lotto | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .love | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lpl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lplfinancial | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ls | whois-only | `RF...E` | `CUXN.G` | `......` | - |
| .lt | whois-only | `RF....` | `C.XNSG` | `......` | pendingDelete |
| .ltd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ltda | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lu | whois-only | `RF...E` | `...NSG` | `......` | supported (unobserved) |
| .lundbeck | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .luxe | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .luxury | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .lv | whois-only | `RF..I.` | `....SG` | `......` | supported (unobserved) |
| .ly | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ma | whois-only | `RFvpie` | `CUXNSG` | `dhrw..` | pendingDelete, serverHold |
| .madrid | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .maif | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .maison | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .makeup | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .man | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .management | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mango | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .map | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .market | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .marketing | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .markets | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .marriott | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .marshalls | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mattel | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mba | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mc | whois-only | `RF....` | `CUXNSG` | `D.....` | supported (unobserved) |
| .mckinsey | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .md | whois-only | `RF....` | `C.XNS.` | `D.....` | inactive, redemptionPeriod |
| .me | whois-only | `RFvPie` | `CUXNSG` | `DHRW..` | pendingDelete, redemptionPeriod |
| .med | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .media | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .meet | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .melbourne | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .meme | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .memorial | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .men | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .menu | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .merck | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .merckmsd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .miami | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .microsoft | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mini | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mint | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mit | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mitsubishi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mk | whois-only | `RF...e` | `CUXN.G` | `......` | - |
| .ml | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mlb | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mls | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mm | whois-only | `RFvpiE` | `CUXNSG` | `DHRw..` | pendingDelete, redemptionPeriod |
| .mma | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mn | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | inactive, pendingDelete, redemptionPeriod |
| .mo | whois-only | `RF....` | `C.X...` | `......` | - |
| .mobi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mobile | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .moda | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .moe | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .moi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mom | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .monash | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .money | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .monster | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mormon | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mortgage | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .moscow | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .moto | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .motorcycles | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mov | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .movie | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mq | whois-only | `RF..i.` | `.U.N..` | `..r...` | - |
| .mr | whois-only | `RFvpie` | `CUXNSG` | `DHrw..` | inactive, serverHold |
| .ms | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .msd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mtn | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mtr | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mu | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .museum | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .music | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .mw | whois-only | `RF...E` | `CUXN.G` | `......` | - |
| .mx | whois-only | `RF...e` | `CUXN.G` | `......` | - |
| .my | whois-only | `RFVpie` | `CUXNSG` | `DHRW..` | clientHold, pendingDelete, redemptionPeriod, serverHold |
| .mz | whois-only | `RFvpie` | `CUXNSG` | `DHrW..` | clientHold, inactive, pendingDelete, serverHold |
| .na | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nab | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nagoya | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .name | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .navy | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nba | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nec | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .net | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .netbank | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .netflix | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .network | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .neustar | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .new | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .news | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .next | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nextdirect | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nexus | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nf | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nfl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ng | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ngo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nhk | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nico | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nike | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nikon | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ninja | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nissan | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nissay | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .no | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nokia | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .norton | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .now | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nowruz | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nowtv | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nra | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nrw | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ntt | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nu | whois-only | `RF...e` | `CUXNSG` | `D.....` | clientHold, pendingDelete, serverHold |
| .nyc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .nz | whois-only | `RFVpie` | `CUxNSG` | `Dhrw..` | autoRenewPeriod, inactive |
| .obi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .observer | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .office | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .okinawa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .olayan | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .olayangroup | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ollo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .om | whois-only | `RFVpie` | `cuxNsG` | `dHRw..` | supported (unobserved) |
| .omega | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .one | rdap+whois | `RFVpie` | `CUXnSG` | `DHRWtx` | inactive, pendingDelete, redemptionPeriod |
| .ong | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .onl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .online | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWTX` | clientHold, inactive, serverHold |
| .ooo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .open | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .oracle | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .orange | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .org | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .organic | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .origins | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .osaka | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .otsuka | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ott | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ovh | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .page | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .panasonic | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .paris | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pars | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .partners | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .parts | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .party | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pay | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pccw | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pe | whois-only | `RF....` | `...NSG` | `......` | inactive, serverHold |
| .pet | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pfizer | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pharmacy | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .phd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .philips | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .phone | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .photo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .photography | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .photos | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .physio | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pics | rdap+whois | `RFvpiE` | `CUXNSG` | `DHRWtx` | inactive, serverHold |
| .pictet | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pictures | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pid | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pin | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ping | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pink | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pioneer | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pizza | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pk | whois-only | `RF....` | `C.X...` | `......` | - |
| .pl | rdap+whois | `RFv..E` | `CUXnsG` | `Dhrwtx` | supported (unobserved) |
| .place | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .play | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .playstation | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .plumbing | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .plus | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pm | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pn | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pnc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pohl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .poker | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .politie | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .porn | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .post | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pr | whois-only | `RFVpie` | `CUXNSG` | `DHRw..` | inactive |
| .praxi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .press | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .prime | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pro | rdap+whois | `RFvPiE` | `CUXNSG` | `DHrWtx` | clientHold, inactive, pendingDelete |
| .prod | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .productions | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .prof | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .progressive | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .promo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .properties | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .property | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .protection | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pru | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .prudential | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pt | whois-only | `RF....` | `C.XNS.` | `......` | pendingDelete |
| .pub | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pw | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .pwc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .qa | whois-only | `RFV...` | `.U.NSG` | `......` | serverHold |
| .qpon | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .quebec | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .quest | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .racing | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .radio | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .re | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .read | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .realestate | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .realtor | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .realty | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .recipes | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .red | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .redumbrella | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rehab | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .reise | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .reisen | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .reit | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .reliance | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ren | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rent | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rentals | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .repair | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .report | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .republican | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rest | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .restaurant | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .review | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .reviews | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rexroth | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rich | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .richardli | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ricoh | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ril | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rio | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rip | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ro | whois-only | `RF...e` | `C.xNSG` | `D.....` | supported (unobserved) |
| .rocks | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rodeo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rogers | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .room | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rs | whois-only | `RF..i.` | `CUXNSG` | `D.....` | inactive, serverHold |
| .rsvp | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ru | whois-only | `RF..I.` | `C.XNSG` | `......` | supported (unobserved) |
| .rugby | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ruhr | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .run | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rw | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .rwe | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ryukyu | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sa | whois-only | `RF....` | `......` | `D.....` | - |
| .saarland | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .safe | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .safety | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sakura | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sale | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .salon | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .samsclub | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .samsung | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sandvik | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sandvikcoromant | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sanofi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sap | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sarl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sas | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .save | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .saxo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sb | whois-only | `RFvPiE` | `CUXNSG` | `DHrw..` | clientHold, inactive, pendingDelete, serverHold |
| .sbi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sbs | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sc | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | clientHold, redemptionPeriod, serverHold |
| .scb | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .schaeffler | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .schmidt | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .scholarships | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .school | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .schule | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .schwarz | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .science | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .scot | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .se | whois-only | `RF...e` | `CUXNSG` | `D.....` | inactive, pendingDelete, serverHold |
| .search | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .seat | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .secure | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .security | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .seek | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .select | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sener | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .services | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .seven | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sew | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sex | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sexy | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sfr | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sh | whois-only | `RFvPie` | `CUXNSG` | `DHRW..` | clientHold, inactive, redemptionPeriod |
| .shangrila | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sharp | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .shell | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .shia | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .shiksha | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .shoes | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .shop | rdap+whois | `RFV..E` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete |
| .shopping | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .shouji | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .show | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .si | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .silk | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sina | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .singles | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .site | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWtX` | autoRenewPeriod, clientHold, inactive, pendingDelete, redemptionPeriod, serverHold |
| .sk | whois-only | `RF...E` | `CUXNSG` | `D.....` | clientHold, inactive, pendingDelete, redemptionPeriod, serverHold |
| .ski | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .skin | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sky | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .skype | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sl | whois-only | `RFVpie` | `CuXNsG` | `dhrw..` | supported (unobserved) |
| .sling | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sm | whois-only | `RFV.IE` | `C..NS.` | `......` | supported (unobserved) |
| .smart | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .smile | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sn | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sncf | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .so | whois-only | `RFVpie` | `CUXNSG` | `DHrw..` | clientHold, inactive, pendingDelete, redemptionPeriod, serverHold |
| .soccer | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .social | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .softbank | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .software | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sohu | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .solar | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .solutions | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .song | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sony | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .soy | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .spa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .space | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWtx` | clientHold, inactive, serverHold |
| .sport | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .spot | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sr | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .srl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ss | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .st | whois-only | `RF....` | `CUXNSG` | `......` | clientHold, pendingDelete, redemptionPeriod, serverHold |
| .stada | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .staples | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .star | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .statebank | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .statefarm | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .stc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .stcgroup | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .stockholm | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .storage | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .store | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .stream | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .studio | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .study | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .style | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .su | whois-only | `RF...e` | `C.XNSG` | `......` | supported (unobserved) |
| .sucks | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .supplies | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .supply | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .support | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .surf | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .surgery | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .suzuki | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .swatch | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .swiss | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .sx | whois-only | `RFvpie` | `CUXNSG` | `DHRW..` | clientHold, inactive, pendingDelete, redemptionPeriod, serverHold |
| .sy | whois-only | `RFVpie` | `CuXNSG` | `DHRw..` | clientHold, inactive, serverHold |
| .sydney | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .systems | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tab | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .taipei | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .talk | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .taobao | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .target | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tatamotors | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tatar | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tattoo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tax | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .taxi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tc | whois-only | `RFvpie` | `CuXNSG` | `DhRw..` | pendingDelete, serverHold |
| .tci | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .td | whois-only | `RFvpie` | `CUXNSG` | `DHrw..` | clientHold, inactive |
| .tdk | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .team | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tech | rdap+whois | `RFVpiE` | `CUXnSG` | `DHRWtx` | inactive |
| .technology | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tel | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .temasek | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tennis | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .teva | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tf | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tg | whois-only | `RF....` | `C.X...` | `......` | - |
| .th | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .thd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .theater | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .theatre | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tiaa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tickets | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tienda | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tips | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tires | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tirol | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tjmaxx | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tjx | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tkmaxx | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tl | whois-only | `RFVpiE` | `CUXNSG` | `DHRw..` | inactive, pendingDelete, serverHold |
| .tm | whois-only | `RFV...` | `..X.S.` | `......` | pendingDelete |
| .tmall | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tn | whois-only | `RF...E` | `C...sG` | `......` | supported (unobserved) |
| .to | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .today | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tokyo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tools | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .top | rdap+whois | `RFvpie` | `CUXNSG` | `DHRWtX` | autoRenewPeriod, inactive, serverHold |
| .toray | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .toshiba | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .total | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tours | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .town | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .toyota | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .toys | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tr | whois-only | `RF..IE` | `C.XNSG` | `......` | supported (unobserved) |
| .trade | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .trading | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .training | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .travel | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .travelers | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .travelersinsurance | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .trust | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .trv | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tube | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tui | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tunes | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tushu | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tv | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive |
| .tvs | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .tw | rdap+whois | `RFv.IE` | `CuXNSG` | `DHrwtx` | clientHold, inactive, pendingDelete |
| .tz | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ua | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ubank | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ubs | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ug | whois-only | `RFv.I.` | `CUXNS.` | `..R...` | supported (unobserved) |
| .uk | rdap+whois | `rFv.I.` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .unicom | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .university | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .uno | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .uol | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ups | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .us | whois-only | `RFVpie` | `CUXNSG` | `DHRW..` | autoRenewPeriod, clientHold, pendingDelete, serverHold |
| .uz | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vacations | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vana | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vanguard | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vc | whois-only | `RFvpie` | `CUXNSG` | `DHrW..` | pendingDelete |
| .ve | whois-only | `RF...E` | `CUXN.G` | `......` | - |
| .vegas | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ventures | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .verisign | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .versicherung | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vet | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .viajes | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .video | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vig | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .viking | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .villas | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vin | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vip | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete |
| .virgin | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .visa | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vision | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .viva | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vivo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vlaanderen | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vodka | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .volvo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vote | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .voting | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .voto | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .voyage | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .vu | whois-only | `RFVpIe` | `CUXNSG` | `DHRW..` | autoRenewPeriod, clientHold, inactive |
| .wales | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .walmart | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .walter | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .wang | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .wanggou | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .watch | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .watches | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .weather | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .weatherchannel | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .webcam | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .weber | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .website | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWtx` | inactive, serverHold |
| .wed | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .wedding | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .weibo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .weir | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .wf | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .whoswho | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .wien | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .wiki | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .williamhill | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .win | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .windows | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .wine | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .winners | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .wme | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .woodside | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .work | rdap+whois | `RFVpie` | `CUXNSG` | `DHRWtx` | inactive, pendingDelete |
| .works | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .world | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .wow | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ws | whois-only | `RF...e` | `CUXNSG` | `.HRw..` | clientHold, inactive, pendingDelete, serverHold |
| .wtc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .wtf | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xbox | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xerox | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xihuan | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xin | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--11b4c3d | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--1ck2e1b | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--1qqw23a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--2scrj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--30rr7y | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--3bst00m | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--3ds443g | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--3e0b707e | whois-only | `rf...e` | `cuxnsg` | `d.....` | supported (unobserved) |
| .xn--3hcrj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--3pxu8k | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--42c2d9a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--45br5cyl | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--45brj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--45q11c | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--4dbrk0ce | whois-only | `rf....` | `c.xn..` | `d.....` | - |
| .xn--4gbrim | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--55qw42g | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--55qx5d | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--5su34j936bgsg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--5tzm5g | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--6frz82g | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--6qq986b3xl | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--80adxhks | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--80ao21a | whois-only | `rf....` | `cu..sg` | `......` | supported (unobserved) |
| .xn--80aqecdr1a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--80asehdb | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--80aswg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--8y0a063a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--90a3ac | whois-only | `RF..I.` | `CUXNSG` | `D.....` | inactive, serverHold |
| .xn--90ae | whois-only | `RF..Ie` | `...ns.` | `d.....` | supported (unobserved) |
| .xn--90ais | whois-only | `rFvPI.` | `cuxn.g` | `......` | - |
| .xn--9dbq2a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--9et52u | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--9krt00a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--b4w605ferd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--bck1b9a5dre4c | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--c1avg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--c2br7g | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--cck2b3b | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--cckwcxetd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--cg4bki | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--clchc0ea0b2g2a9gcd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--czr694b | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--czrs0t | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--czru2d | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--d1acj3b | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--d1alf | whois-only | `rF...e` | `cuxn.g` | `......` | - |
| .xn--e1a4c | whois-only | `RF..I.` | `...N.G` | `......` | - |
| .xn--eckvdtc9d | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--efvy88h | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--fct429k | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--fhbei | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--fiq228c5hs | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--fiq64b | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--fiqs8s | whois-only | `RF..i.` | `C.XNSG` | `DH....` | clientHold, pendingDelete |
| .xn--fiqz9s | whois-only | `RF..i.` | `C.XNSG` | `DH....` | supported (unobserved) |
| .xn--fjq720a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--flw351e | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--fpcrj9c3d | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--fzys8d69uvgm | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--g2xx48c | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--gckr3f0f | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--gecrj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--gk3at1e | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--h2breg3eve | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--h2brj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--h2brj9c8c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--hxt814e | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--i1b6b1a6a2e | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--imr513n | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--io0a7i | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--j1aef | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--j1amh | whois-only | `RF....` | `CUXnSG` | `.H....` | inactive |
| .xn--j6w193g | whois-only | `rfv..e` | `c.xnsg` | `......` | supported (unobserved) |
| .xn--jlq480n2rg | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--jvr189m | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--kcrx77d1x4a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--kprw13d | whois-only | `rf..ie` | `c.xnsg` | `......` | supported (unobserved) |
| .xn--kpry57d | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--kput3i | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--lgbbat1ad8j | whois-only | `rf....` | `.....g` | `......` | - |
| .xn--mgb9awbf | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mgba3a3ejt | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--mgba3a4f16a | whois-only | `rf....` | `..xn..` | `......` | - |
| .xn--mgba7c0bbn0a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--mgbaam7a8h | whois-only | `rf...e` | `...nsg` | `......` | supported (unobserved) |
| .xn--mgbab2bd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--mgbah1a3hjkrd | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mgbbh1a | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mgbbh1a71e | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mgbca7dzdo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--mgberp4a5d4ar | whois-only | `rf....` | `......` | `d.....` | - |
| .xn--mgbgu82a | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mgbi4ecexp | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--mgbt3dhd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--mgbx4cd0ab | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--mix891f | whois-only | `rf....` | `c.x...` | `......` | - |
| .xn--mk1bu44c | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--mxtq1m | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--ngbc5azd | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--ngbe9e0a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--ngbrx | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--nqv7f | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--nqv7fs00ema | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--nyqy26a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--o3cw4h | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--ogbpf8fl | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--otu796d | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--p1acf | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--p1ai | whois-only | `RF..i.` | `C.XNSG` | `......` | supported (unobserved) |
| .xn--pgbs0dh | whois-only | `rf..ie` | `c...sg` | `......` | supported (unobserved) |
| .xn--pssy2u | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--q7ce6a | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--q9jyb4c | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--qcka1pmc | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--qxa6a | whois-only | `rf..i.` | `...n.g` | `......` | - |
| .xn--rhqv96g | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--rovu88b | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--rvc1e0am3e | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--s9brj9c | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--ses554g | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--t60b56a | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--tckwe | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--tiq49xqyj | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--unup4y | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--vermgensberater-ctb | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--vermgensberatung-pwb | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--vhquv | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--vuq861b | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--w4r85el8fhu5dnra | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--w4rs40l | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--wgbl6a | whois-only | `rfv...` | `.u.nsg` | `......` | supported (unobserved) |
| .xn--xhq521b | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--xkc2dl3a5ee0h | whois-only | `rfvpie` | `cuxnsg` | `dhrw..` | supported (unobserved) |
| .xn--y9a3aq | whois-only | `rFv.I.` | `cuxnsg` | `......` | supported (unobserved) |
| .xn--yfro4i67o | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xn--zfr164b | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xxx | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .xyz | rdap+whois | `RFVpiE` | `CUXNSG` | `DHRWTx` | autoRenewPeriod, inactive, pendingDelete, redemptionPeriod, serverHold |
| .yachts | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .yahoo | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .yamaxun | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .yandex | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .ye | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .yodobashi | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .yoga | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .yokohama | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .you | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .youtube | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .yt | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .yun | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .zappos | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .zara | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .zero | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .zip | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .zm | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .zone | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
| .zuerich | rdap | `rfv...` | `cuxnsg` | `dhrwtx` | supported (unobserved) |
