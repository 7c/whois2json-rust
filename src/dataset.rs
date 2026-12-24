//! Embedded compiled rules and slim TLD dataset — keeps the Rust binary
//! completely self-contained with zero runtime file dependencies.

/// Compiled WHOIS rules + canonical status vocabulary (`data/rules.generated.json`).
pub const RULES_JSON: &str = include_str!("../data/rules.generated.json");

/// Version-stamped TLD server + multi-label suffix table (`data/tlds.json`).
pub const TLDS_JSON: &str = include_str!("../data/tlds.json");
