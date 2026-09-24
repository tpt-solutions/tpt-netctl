//! Distinct error types for dataplane operations.
//!
//! Partial-failure and atomicity errors must be distinguishable from plain
//! I/O errors so callers can react correctly (e.g. retry vs. alert vs.
//! roll back their own state).

use thiserror::Error;

use crate::rules::RuleId;

/// Errors produced by a [`DataplaneBackend`](crate::DataplaneBackend).
///
/// Deliberately *not* `io::Error`: atomicity and partial-failure semantics
/// need to be matchable by callers.
#[derive(Debug, Error)]
pub enum NetctlError {
    /// Underlying transport (netlink, eBPF map, etc.) failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The requested operation would leave the dataplane in a
    /// half-configured state and was refused.
    ///
    /// Callers should treat this as "nothing was applied" — the backend
    /// guarantees atomicity by aborting the whole transaction.
    #[error("atomicity violation: {0}")]
    Atomicity(String),

    /// A partial failure occurred *within* a batch; the backend has
    /// already rolled back, so dataplane state is unchanged.
    #[error("partial failure (rolled back): {0}")]
    PartialFailure(String),

    /// The submitted [`RulesetDiff`](crate::RulesetDiff) failed validation
    /// against current live state.
    #[error("validation failed: {0}")]
    Validation(String),

    /// A rule referenced a [`RuleId`] that does not exist.
    #[error("unknown rule id: {0}")]
    UnknownRule(RuleId),

    /// The backend does not support the requested operation (e.g. an
    /// eBPF-only feature called on `NftablesBackend`).
    #[error("unsupported operation: {0}")]
    Unsupported(String),

    /// Privilege check failed — typically missing `CAP_NET_ADMIN`.
    #[error("insufficient privilege (need CAP_NET_ADMIN): {0}")]
    PermissionDenied(String),
}
