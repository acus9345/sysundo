//! Sortable IDs and injectable clock abstraction.
//!
//! ID format: `<millis:016>-<pid:010>-<counter:08>`, which sorts chronologically as plain strings
//! across processes and within the same millisecond.
use crate::model::Id;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Wall-clock time source so store, planner and GC tests can inject a deterministic clock without
/// depending on process time or environment variables.
pub trait Clock: Send + Sync {
    /// Current Unix epoch timestamp in milliseconds.
    fn now_ms(&self) -> u128;
}

/// Real wall-clock time backed by `SystemTime::now()`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    }
}

/// Generate a new sortable ID using `SystemClock` and the current process ID.
pub fn next_id() -> Id {
    next_id_with(SystemClock.now_ms(), std::process::id())
}

/// Generate a new sortable ID using the provided clock and the current process ID.
pub fn next_id_from(clock: &dyn Clock) -> Id {
    next_id_with(clock.now_ms(), std::process::id())
}

/// Generate a new sortable ID at an explicit timestamp with the current process ID.
pub fn next_id_at(now_ms: u128) -> Id {
    next_id_with(now_ms, std::process::id())
}

/// Generate a new sortable ID with an explicit timestamp and process ID.
pub fn next_id_with(now_ms: u128, pid: u32) -> Id {
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{now_ms:016}-{pid:010}-{seq:08}")
}

/// Extract the leading millisecond timestamp from a generated ID, if present.
pub fn parse_id_ms(id: &str) -> Option<u128> {
    let (ms, rest) = id.split_once('-')?;
    let (pid, seq) = rest.split_once('-')?;
    if ms.is_empty() || pid.is_empty() || seq.is_empty() {
        return None;
    }
    let _pid: u32 = pid.parse().ok()?;
    let _seq: u64 = seq.parse().ok()?;
    ms.parse().ok()
}

/// Validate that an ID is safe to embed as a filename stem (no path separators, traversal,
/// Windows reserved device names, or NUL).
pub fn is_valid_id(id: &str) -> bool {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    !is_windows_reserved_name(id)
}

fn is_windows_reserved_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validate a lowercase 64-character hex SHA-256 blob hash.
pub fn is_valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_strictly_increasing_and_lexicographically_sorted() {
        let a = next_id_with(1_700_000_000_000, 42);
        let b = next_id_with(1_700_000_000_000, 42);
        let c = next_id_with(1_700_000_000_001, 1);

        assert!(a < b, "{a} should be < {b}");
        assert!(b < c, "{b} should be < {c}");
        assert_eq!(parse_id_ms(&a), Some(1_700_000_000_000));
        assert_eq!(parse_id_ms(&c), Some(1_700_000_000_001));
        assert!(is_valid_id(&a));
    }

    #[test]
    fn id_validation_rejects_path_traversal_and_reserved_names() {
        assert!(is_valid_id("0001700000000000-0000000042-00000000"));
        assert!(is_valid_id("cp_1-test"));
        assert!(!is_valid_id(""));
        assert!(!is_valid_id("../escape"));
        assert!(!is_valid_id(r"a\b"));
        assert!(!is_valid_id("a/b"));
        assert!(!is_valid_id("a..b"));
        assert!(!is_valid_id("a\0b"));
        for reserved in ["CON", "con", "NUL", "Prn", "AUX", "COM1", "com9", "LPT1", "lpt9"] {
            assert!(!is_valid_id(reserved), "should reject {reserved}");
        }
    }

    #[test]
    fn hash_validation_requires_64_lowercase_hex() {
        let valid = "0123456789abcdef".repeat(4);
        assert!(is_valid_hash(&valid));
        assert!(!is_valid_hash(&valid.to_uppercase()));
        assert!(!is_valid_hash(&valid[..63]));
        assert!(!is_valid_hash("../etc/passwd"));
    }
}
