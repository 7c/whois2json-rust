# whois2json (Rust) — CLI Reference & Examples

← Back to [README.md](README.md) · See also [LIBRARY.md](LIBRARY.md) · [CAPABILITIES.md](CAPABILITIES.md)

## Installation

```bash
# Self-contained native release binary:
cargo install --git https://github.com/7c/whois2json-rust

# Or pin a specific release tag:
cargo install --git https://github.com/7c/whois2json-rust --tag v3.11.0
```

Prebuilt native binaries (`linux-amd64`, `linux-arm64`, `darwin-arm64`, `darwin-amd64`, `windows-amd64` + `SHA256SUMS.txt`) are also attached to **[GitHub Releases](https://github.com/7c/whois2json-rust/releases/tag/v3.11.0)**.

## Complete `--help` Output

```text
whois2json — registration data as JSON, RDAP-first (Rust)

DESCRIPTION
  Resolves domains, IP addresses and ASNs to structured JSON. Each argument is
  auto-detected and routed:

domain   queried over RDAP first; falls back to classic port-43 WHOIS when
             the TLD has no RDAP server or RDAP fails transiently. A 404 means
             the domain is available ("free"). ~1200 TLDs are covered via RDAP,
             plus 188 via the declarative WHOIS engine for the fallback path.
IPv4/v6  queried over RDAP (RIR data: network range, type, country, abuse).
ASN      queried over RDAP ("AS15169" or bare "15169").

Output is JSON: a single object for one argument, or an array for several.
  Every successful result carries a "source" field: "rdap" or "whois".

USAGE
  whois2json <query> [more ...] [--yaml|--xml|--md|--text|--csv|--compact|--ndjson]
  whois2json --tld <tld>      show the TLD record (whois + RDAP servers, type, IDN)
  whois2json --help

ARGUMENTS
  <query>   one or more of: domain (example.com), IPv4 (8.8.8.8),
            IPv6 (2001:4860:4860::8888), or ASN (AS15169 / 15169)

OPTIONS
  --server <uri>  override the server: an http(s) URL → RDAP base, else a classic
                  WHOIS host. Forces that server (no RDAP↔WHOIS fallback).
--tld <tld>     print the TLD record (whois/RDAP servers, type, IDN)
--data <dir>    load rules.generated.json from this dir (default: embedded)
--color         colorize JSON output (keys, values, outcome/source)
--raw           include the raw RDAP/WHOIS payload under "raw"
--verify        cross-check the outcome against DNS NS delegation
--dry           print the resolved operation per query without network I/O
--stdin         read queries from stdin (auto-enabled when piped; ignores # comments)
-j, --concurrency <N> run up to N lookups concurrently (default: 1, streams --ndjson)
--only <csv>  filter results by outcome, EPP status, kind, or source (e.g. free,pendingDelete)
--expiring <days> annotate ageDays/expiresInDays/expiringSoon; exit 4 if any <= days
--timeout <ms>  per-query network timeout in ms (default: 15000, range 500..120000)
--cache <dir>  on-disk shared JSON cache dir (reusable across TS/Go/Rust/Python CLIs)
--cache-ttl <sec> cache TTL in seconds (default: 3600)
--proxy <url>   route RDAP & WHOIS via socks4/socks4a/socks5/socks5h/http/https proxy
--stats         print a 1-line colored batch summary to stderr
--json          output JSON, pretty-printed (default)
--compact|-c    output JSON, single line (minified)
--ndjson|--jsonl  output newline-delimited JSON
--csv           output CSV
--yaml|--yml    output YAML
--xml           output XML
--md|--markdown output Markdown
--text|--txt    output plain indented text
-h, --help      show this help

EXIT CODES
  0  all lookups succeeded
  1  partial — some queries succeeded, some errored
  2  usage error (no arguments, unknown --tld)
  3  all queries errored
  4  expiry alert — one or more domains expire within --expiring <days>

OUTPUT FIELDS
  domain   outcome (registered|reserved|free|premium|invalid|error), status[],
           nameservers[], created/updated/expiration, registrar{...}, source,
           and for RDAP: handle, dnssec
ip       handle, startAddress/endAddress, cidr, ipVersion, name, type,
           country, status[], contacts[], events[]
asn      handle, startAutnum/endAutnum, name, type, status[], contacts[], events[]

EXAMPLES
  whois2json example.com # one domain (RDAP)
  whois2json nic.shop # RDAP-only TLD
  whois2json google.de # no RDAP → WHOIS engine fallback
  whois2json 8.8.8.8 # IPv4 network
  whois2json 2001:4860:4860::8888 # IPv6 network
  whois2json AS15169 # ASN
  whois2json --yaml nic.shop # YAML output
  whois2json --verify example.com # DNS NS cross-check
```

## Flag Reference

| Flag | Default | Description |
| --- | --- | --- |
| `--json` | default | Pretty-printed canonical JSON (single object for 1 query, array for multiple) |
| `--compact`, `-c` | off | Single-line minified JSON |
| `--ndjson` / `--jsonl` | off | One compact JSON object per line (streams live as workers complete) |
| `--csv` | off | RFC 4180 CSV with flattened headers |
| `--yaml` / `--yml` | off | Clean human-readable YAML |
| `--xml` | off | Structured XML |
| `--md` / `--markdown` | off | Markdown report |
| `--text` / `--txt` | off | Indented plain-text key/value report |
| `--color` | off | ANSI syntax-colored JSON (respects `NO_COLOR=1`) |
| `--server <uri>` | auto | Force an explicit RDAP base URL (`https://...`) or port-43 WHOIS host |
| `--tld <tld>` | — | Print known RDAP/WHOIS servers and metadata for a TLD (no network) |
| `--raw` | off | Attach the raw upstream RDAP JSON string or WHOIS text under `"raw"` |
| `--verify` | off | Opt-in DNS `NS` cross-check — annotates `verify` block and flags false-`free` conflicts |
| `--dry` | off | Pure dispatch plan (`{kind, host, domain, tld, source, server}`) — zero network |
| `--stdin` / `-` | auto on pipe | Read one query per line from stdin (ignores blank lines and `#` comments) |
| `-j`, `--concurrency <N>` | `1` | Run `1..64` parallel lookup workers (preserves input order except streaming `--ndjson`) |
| `--only <csv>` | all | Filter emitted rows by outcome (`free`, `registered`, ...), EPP status (`pendingDelete`, ...), kind (`domain`, `ip`, `asn`), or source (`rdap`, `whois`) |
| `--expiring <days>` | off | Annotate `ageDays`, `expiresInDays`, `expiringSoon`; exit `4` if any domain expires within `<days>` |
| `--stats` | off | Print 1-line summary (counts, cache hits, elapsed ms) to `stderr` while keeping `stdout` clean |
| `--timeout <ms>` | `15000` | Per-query RDAP HTTP + WHOIS TCP timeout (`500..120000` ms) |
| `--cache <dir>` | off | Cross-language on-disk SHA-256 JSON cache directory (errors are never cached) |
| `--cache-ttl <sec>` | `3600` | Cache entry TTL in seconds |
| `--proxy <url>` | direct | Route both RDAP & WHOIS via `socks4://`, `socks4a://`, `socks5://`, `socks5h://`, `http://`, or `https://` proxy (optional `user:pass@`) |
| `--data <dir>` | embedded | Override embedded `rules.generated.json` with a custom rules directory on disk |

## Practical Examples

### 1. Domains, URLs, Subdomains, IDNs, IPv4, IPv6 & ASNs

Flags can appear before, after, or between positional queries. URLs and subdomains automatically reduce to the registrable eTLD+1 domain, and Unicode domains convert to punycode:

```bash
# Mixed query types in one command (auto-detected):
whois2json example.com nic.de 8.8.8.8 2001:4860:4860::8888 AS15169

# URLs, subdomains, multi-label suffixes, and IDNs:
whois2json https://www.bbc.co.uk/news café.fr münchen.de

# Inspect how queries will be dispatched without making any network requests:
whois2json --dry --ndjson https://www.bbc.co.uk/news nic.de 8.8.8.8 AS15169
```

### 2. Output Formats

```bash
whois2json --yaml nic.shop
whois2json --csv example.com nic.de nic.uk > domains.csv
whois2json --md 8.8.8.8 AS15169
whois2json --text nic.de
whois2json --xml nic.shop
whois2json --color example.com
```

### 3. Bulk Pipelines & Concurrency (`--stdin`, `-j`, `--ndjson`)

```bash
# Pipe a list of domains (supports # comments and blank lines) with 8 concurrent workers:
cat <<'EOF' | whois2json -j 8 --ndjson --stats
# Production fleet
example.com
nic.at         # WHOIS-only ccTLD
8.8.8.8
AS15169
EOF

# Combine positional args and stdin via "-":
cat more-domains.txt | whois2json -j 4 --compact example.com -
```

### 4. Filtering Without `jq` (`--only`)

```bash
# Availability check — print only unregistered domains:
cat brand-ideas.txt | whois2json -j 6 --only free --ndjson

# Watch expiring / dropping domains by EPP status:
cat watchlist.txt | whois2json -j 8 --only pendingDelete,redemptionPeriod --csv

# Keep only WHOIS-sourced or IP results:
whois2json --only whois,ip nic.shop nic.at 8.8.8.8 AS15169
```

### 5. Domain Expiry Monitoring in CI / Cron (`--expiring`)

```bash
# Annotate ageDays / expiresInDays / expiringSoon and exit 4 if any domain expires within 30 days:
whois2json -j 8 --expiring 30 --stats --csv < fleet.txt > expiry-report.csv
echo "Exit code: $?"   # 0 = all healthy, 4 = at least one domain expiring soon!
```

### 6. DNS NS Cross-Check (`--verify`), Raw Payloads (`--raw`) & Server Override

```bash
# Catch dangerous false-free responses by cross-checking live DNS NS delegation:
whois2json --verify maybe-free-domain.de

# Include full raw RDAP JSON or port-43 WHOIS text:
whois2json --raw nic.de

# Force a specific RDAP endpoint or port-43 WHOIS host:
whois2json --server whois.verisign-grs.com example.com
whois2json --server https://rdap.verisign.com/com/v1 example.com

# Inspect known registry servers for a TLD (offline):
whois2json --tld uk
```

### 7. Resilience & Cross-Language Shared On-Disk Cache (`--timeout`, `--cache`)

All 4 `whois2json` clients (TypeScript, Go, Rust, Python) read and write the **exact same** on-disk cache format (`<dir>/<sha256("v1|<query>|<server>|<raw>|<verify>")>.json`), so a cache populated by one language gives instant `0ms` hits in any other:

```bash
# Populate cache with a 10s network timeout and 1-hour TTL:
whois2json --timeout 10000 --cache /tmp/w2j-cache --cache-ttl 3600 --stats nic.de

# Second call (from any whois2json client) hits cache in 0ms:
whois2json --cache /tmp/w2j-cache --stats nic.de
```

### 8. Native Proxy Support (`socks4`, `socks4a`, `socks5`, `socks5h`, `http`, `https`)

Route **both** RDAP (HTTP/HTTPS) and classic port-43 WHOIS (TCP) lookups natively through any proxy protocol — with optional `user:pass@` authentication:

```bash
# SOCKS5 / SOCKS5h (remote DNS resolution, with optional RFC 1929 auth):
whois2json --proxy socks5://127.0.0.1:1080 nic.de example.com
whois2json --proxy socks5h://alice:secret@proxy.example:1080 8.8.8.8 AS15169

# SOCKS4 / SOCKS4a:
whois2json --proxy socks4://127.0.0.1:1080 nic.de
whois2json --proxy socks4a://user@127.0.0.1:1080 example.com

# HTTP / HTTPS CONNECT proxy (with optional Basic auth):
whois2json --proxy http://127.0.0.1:8080 example.com nic.de
whois2json --proxy https://user:pass@proxy.example:8443 AS15169

# Verify redacted proxy routing in --dry mode (credentials are never printed):
whois2json --dry --proxy socks5://alice:secret@127.0.0.1:1080 nic.de
```

## Exit Codes

| Code | Meaning |
| :---: | --- |
| `0` | All queries succeeded (and no expiry alerts when `--expiring` is set) |
| `1` | Partial success (mix of succeeded and errored/invalid queries) |
| `2` | CLI usage / invalid flag / unknown `--tld` error |
| `3` | All queries failed or errored |
| `4` | Expiry alert — at least one domain expires within `--expiring <days>` |
