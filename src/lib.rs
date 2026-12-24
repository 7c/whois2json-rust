//! whois2json (Rust) — RDAP-first domain/IP/ASN lookup library + CLI, sharing the
//! language-neutral rules (`data/rules.generated.json`) and TLD dataset
//! (`data/tlds.json`) with the TypeScript, Go, and Python implementations.

pub mod dataset;
pub mod engine;
pub mod format;
pub mod generated;
#[cfg(feature = "network")]
pub mod lookup;
pub mod rdap;
