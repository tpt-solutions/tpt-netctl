//! Per-rule packet/byte counters for observability.

use serde::{Deserialize, Serialize};

/// Traffic counters for a single rule.
///
/// TODO(upstream): align with `tpt-fathom`'s event/counter shape once that
/// repo exists and has been read directly — see workspace `todo.md`
/// Follow-ups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    /// The rule these counters belong to.
    pub rule_id: u64,
    /// Packets that matched this rule since counters were last reset.
    pub packets: u64,
    /// Bytes that matched this rule since counters were last reset.
    pub bytes: u64,
}

impl Counters {
    /// Create a new zeroed counter set for `rule_id`.
    pub fn new(rule_id: u64) -> Self {
        Self {
            rule_id,
            packets: 0,
            bytes: 0,
        }
    }

    /// Reset both counters to zero.
    pub fn reset(&mut self) {
        self.packets = 0;
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_round_trip() {
        let c = Counters {
            rule_id: 42,
            packets: 1_000,
            bytes: 64_000,
        };
        let json = serde_json::to_string(&c).unwrap();
        let back: Counters = serde_json::from_str(&json).unwrap();
        assert_eq!(c, back);
    }

    #[test]
    fn reset_zeroes() {
        let mut c = Counters {
            rule_id: 1,
            packets: 9,
            bytes: 99,
        };
        c.reset();
        assert_eq!(c.packets, 0);
        assert_eq!(c.bytes, 0);
    }
}
