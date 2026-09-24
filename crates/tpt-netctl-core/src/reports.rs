//! Report types returned by [`DataplaneBackend`](crate::DataplaneBackend)
//! validate/apply/read_state calls.

use serde::{Deserialize, Serialize};

use crate::rules::Ruleset;

/// Result of a dry-run [`validate`](crate::DataplaneBackend::validate).
///
/// Contains no side effects — the backend guarantees nothing was mutated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    /// Whether the diff is valid against current live state.
    pub ok: bool,
    /// Human-readable issues, empty when `ok` is true.
    pub errors: Vec<String>,
    /// Human-readable warnings that don't block apply.
    pub warnings: Vec<String>,
    /// Summary of what *would* change if `apply` were called.
    pub planned_changes: Vec<String>,
}

impl ValidationReport {
    /// A successful validation with no warnings or planned changes.
    pub fn ok() -> Self {
        Self {
            ok: true,
            errors: Vec::new(),
            warnings: Vec::new(),
            planned_changes: Vec::new(),
        }
    }

    /// A failed validation with the given errors.
    pub fn failed(errors: Vec<String>) -> Self {
        Self {
            ok: false,
            errors,
            warnings: Vec::new(),
            planned_changes: Vec::new(),
        }
    }
}

/// Result of a successful [`apply`](crate::DataplaneBackend::apply).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    /// Number of rules added.
    pub added: usize,
    /// Number of rules modified.
    pub modified: usize,
    /// Number of rules removed.
    pub removed: usize,
    /// Human-readable log of what was applied.
    pub log: Vec<String>,
}

/// Snapshot of currently-installed dataplane state.
///
/// Returned by [`read_state`](crate::DataplaneBackend::read_state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataplaneState {
    /// The ruleset currently installed in the dataplane.
    pub ruleset: Ruleset,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_report_serde_round_trip() {
        let r = ValidationReport {
            ok: false,
            errors: vec!["bad rule".into()],
            warnings: vec!["deprecated matcher".into()],
            planned_changes: vec!["add chain input".into()],
        };
        let json = serde_json::to_string(&r).unwrap();
        let back: ValidationReport = serde_json::from_str(&json).unwrap();
        assert_eq!(r, back);
    }

    #[test]
    fn apply_report_serde_round_trip() {
        let r = ApplyReport {
            added: 2,
            modified: 1,
            removed: 0,
            log: vec!["ok".into()],
        };
        let json = serde_json::to_string(&r).unwrap();
        let back: ApplyReport = serde_json::from_str(&json).unwrap();
        assert_eq!(r, back);
    }

    #[test]
    fn dataplane_state_serde_round_trip() {
        let s = DataplaneState {
            ruleset: Ruleset::default(),
        };
        let json = serde_json::to_string(&s).unwrap();
        let back: DataplaneState = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
    }
}
