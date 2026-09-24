//! The [`DataplaneBackend`] trait — the single abstraction every backend
//! implements.

use crate::counters::Counters;
use crate::error::NetctlError;
use crate::iface::InterfaceInfo;
use crate::reports::{ApplyReport, DataplaneState, ValidationReport};
use crate::rules::{RuleId, RulesetDiff};

/// Backend-independent dataplane control.
///
/// Implementors provide a consistent API over a concrete dataplane
/// (nftables, eBPF, …). Callers never need to know which backend is active.
///
/// # Atomicity
///
/// [`apply`](DataplaneBackend::apply) **must** be atomic: a partial failure
/// must never leave the dataplane half-configured. Backends achieve this
/// via the dataplane's native transaction support (nftables netlink batches,
/// eBPF map-swap, etc.).
///
/// # Dry-run
///
/// [`validate`](DataplaneBackend::validate) **must not mutate** anything.
/// It reports what *would* change if [`apply`](DataplaneBackend::apply)
/// were called with the same diff.
///
/// # Privilege
///
/// Most methods require `CAP_NET_ADMIN` on Linux. Backends document the
/// exact privilege level per method.
pub trait DataplaneBackend {
    /// Dry-run a [`RulesetDiff`] against live state.
    ///
    /// Returns a [`ValidationReport`] describing what would change.
    /// **No mutation occurs.**
    ///
    /// # Errors
    ///
    /// Returns [`NetctlError::Validation`] if the diff is structurally
    /// invalid (e.g. references a nonexistent chain).
    fn validate(&self, diff: &RulesetDiff) -> Result<ValidationReport, NetctlError>;

    /// Atomically apply a [`RulesetDiff`] to the dataplane.
    ///
    /// On any failure the dataplane is left **unchanged** — the backend
    /// rolls back the whole transaction before returning an error.
    ///
    /// # Errors
    ///
    /// - [`NetctlError::Atomicity`] — the operation would break atomicity.
    /// - [`NetctlError::PartialFailure`] — a mid-batch failure occurred;
    ///   state has been rolled back.
    /// - [`NetctlError::PermissionDenied`] — missing `CAP_NET_ADMIN`.
    fn apply(&self, diff: &RulesetDiff) -> Result<ApplyReport, NetctlError>;

    /// Read back the currently-installed dataplane state.
    ///
    /// # Errors
    ///
    /// - [`NetctlError::PermissionDenied`] — missing `CAP_NET_ADMIN`.
    fn read_state(&self) -> Result<DataplaneState, NetctlError>;

    /// Fetch per-rule packet/byte counters for `rule_id`.
    ///
    /// # Errors
    ///
    /// - [`NetctlError::UnknownRule`] — `rule_id` is not installed.
    /// - [`NetctlError::PermissionDenied`] — missing `CAP_NET_ADMIN`.
    fn counters(&self, rule_id: RuleId) -> Result<Counters, NetctlError>;

    /// Enumerate network interfaces visible to the dataplane.
    ///
    /// # Errors
    ///
    /// - [`NetctlError::PermissionDenied`] — missing `CAP_NET_ADMIN`.
    fn interfaces(&self) -> Result<Vec<InterfaceInfo>, NetctlError>;
}
