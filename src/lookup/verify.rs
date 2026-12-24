//! DNS NS cross-check (`--verify`) — pure verdict matrix matching
//! `go/lookup/verify.go` and `ts/src/tools/verify.ts`, backed by a minimal
//! pure-Rust RFC 1035 UDP DNS NS resolver (zero extra crate dependencies).

use std::fs;
use std::net::UdpSocket;
use std::time::Duration;

use serde_json::{Map, Value};

const NOTE_FREE_CONFLICT: &str = "free but NS-delegated — likely registered";
const NOTE_FREE_OK: &str = "consistent — no NS delegation";
const NOTE_CONFIRMED: &str = "confirmed — NS-delegated";
const NOTE_NO_NS: &str = "no NS delegation (parked/hold/new — DNS cannot confirm)";

/// Cross-check a domain outcome against live DNS NS delegation.
pub fn verify(domain: &str, outcome: &str) -> Map<String, Value> {
    match resolve_ns(domain) {
        Ok(ns) => verdict(outcome, &ns, false, ""),
        Err(err) => verdict(outcome, &[], true, &err),
    }
}

/// Pure verdict matrix — kept identical to Go `verdict` and TS `verdictDns`.
pub fn verdict(outcome: &str, ns: &[String], inconclusive: bool, err_msg: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("method".into(), Value::String("dns-ns".into()));
    if inconclusive {
        m.insert("nsFound".into(), Value::Bool(false));
        m.insert("conflict".into(), Value::Bool(false));
        m.insert(
            "note".into(),
            Value::String(format!("dns lookup inconclusive: {err_msg}")),
        );
        return m;
    }
    let ns_found = !ns.is_empty();
    let conflict = outcome == "free" && ns_found;
    let note = if conflict {
        NOTE_FREE_CONFLICT
    } else if outcome == "free" {
        NOTE_FREE_OK
    } else if ns_found {
        NOTE_CONFIRMED
    } else {
        NOTE_NO_NS
    };
    m.insert("nsFound".into(), Value::Bool(ns_found));
    m.insert("conflict".into(), Value::Bool(conflict));
    m.insert("note".into(), Value::String(note.into()));
    if ns_found {
        m.insert(
            "ns".into(),
            Value::Array(ns.iter().map(|s| Value::String(s.clone())).collect()),
        );
    }
    m
}

/* ----------------------------- minimal RFC 1035 NS lookup ----------------------------- */

fn system_nameserver() -> String {
    if let Ok(content) = fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                if let Some(ip) = rest.split_whitespace().next() {
                    if ip.contains(':') {
                        return format!("[{ip}]:53");
                    }
                    return format!("{ip}:53");
                }
            }
        }
    }
    "1.1.1.1:53".to_string()
}

fn encode_ns_query(domain: &str, txid: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in domain.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0); // root label
    buf.extend_from_slice(&2u16.to_be_bytes()); // QTYPE = NS (2)
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    buf
}

fn read_dns_name(pkt: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_offset = 0;
    let mut steps = 0;
    while offset < pkt.len() && steps < 64 {
        steps += 1;
        let len = pkt[offset];
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            return Some((labels.join("."), end_offset));
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[offset + 1] as usize);
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }
        let l = len as usize;
        offset += 1;
        if offset + l > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[offset..offset + l]).to_lowercase());
        offset += l;
    }
    None
}

fn resolve_ns(domain: &str) -> Result<Vec<String>, String> {
    let ns_addr = system_nameserver();
    let bind_addr = if ns_addr.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let txid: u16 = 0x4277;
    let query = encode_ns_query(domain, txid);
    sock.send_to(&query, &ns_addr).map_err(|e| e.to_string())?;
    let mut resp = [0u8; 4096];
    let n = sock.recv(&mut resp).map_err(|e| e.to_string())?;
    let pkt = &resp[..n];
    if pkt.len() < 12 {
        return Err("short DNS response".into());
    }
    let rcode = pkt[3] & 0x0F;
    if rcode == 3 {
        return Ok(Vec::new()); // NXDOMAIN → authoritative absent
    }
    if rcode != 0 {
        return Err(format!("DNS RCODE {rcode}"));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut off = 12;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(pkt, off).ok_or("malformed DNS question")?;
        off = next + 4;
    }
    let mut ns = Vec::new();
    for _ in 0..ancount {
        let (_, next) = read_dns_name(pkt, off).ok_or("malformed DNS answer")?;
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_off = next + 10;
        if rtype == 2 {
            if let Some((host, _)) = read_dns_name(pkt, rdata_off) {
                ns.push(host.trim_end_matches('.').to_lowercase());
            }
        }
        off = rdata_off + rdlen;
    }
    ns.sort();
    ns.dedup();
    Ok(ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_matrix_matches_ts_and_go() {
        let ns = vec!["ns1.example.com".to_string()];
        let v1 = verdict("free", &ns, false, "");
        assert_eq!(v1["conflict"], Value::Bool(true));
        assert_eq!(v1["nsFound"], Value::Bool(true));
        assert_eq!(v1["note"], Value::String(NOTE_FREE_CONFLICT.into()));

        let v2 = verdict("free", &[], false, "");
        assert_eq!(v2["conflict"], Value::Bool(false));
        assert_eq!(v2["nsFound"], Value::Bool(false));
        assert_eq!(v2["note"], Value::String(NOTE_FREE_OK.into()));

        let v3 = verdict("registered", &ns, false, "");
        assert_eq!(v3["conflict"], Value::Bool(false));
        assert_eq!(v3["note"], Value::String(NOTE_CONFIRMED.into()));

        let v4 = verdict("registered", &[], false, "");
        assert_eq!(v4["conflict"], Value::Bool(false));
        assert_eq!(v4["note"], Value::String(NOTE_NO_NS.into()));

        let v5 = verdict("free", &[], true, "timeout");
        assert_eq!(v5["conflict"], Value::Bool(false));
        assert_eq!(
            v5["note"],
            Value::String("dns lookup inconclusive: timeout".into())
        );
    }
}
