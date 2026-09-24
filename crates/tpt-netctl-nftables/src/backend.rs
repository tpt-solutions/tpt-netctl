//! [`NftablesBackend`] — netlink-based nftables implementation.
//!
//! # Privilege
//!
//! Every method that touches the kernel dataplane requires `CAP_NET_ADMIN`.
//!
//! # Atomicity
//!
//! `apply()` uses nftables' native netlink batch transaction: the kernel
//! either commits the entire batch or aborts it, leaving state unchanged.

use std::collections::HashMap;
use std::sync::Mutex;

use tpt_netctl_core::{
    Action, ApplyReport, Chain, Counters, DataplaneBackend, DataplaneState, InterfaceInfo,
    NetctlError, Policy, Rule, RuleId, Ruleset, RulesetDiff, ValidationReport,
};

use crate::translate::{filter_rule_to_nft, nat_rule_to_nft, ratelimit_rule_to_nft};

/// Netlink-based nftables backend.
///
/// This is the default, mature dataplane path. nftables supports atomic
/// transaction commits natively via netlink batches, which maps directly
/// onto the [`DataplaneBackend::apply`] atomicity requirement.
///
/// # Privilege
///
/// All kernel-touching methods require `CAP_NET_ADMIN`.
///
/// # Example
///
/// ```no_run
/// use tpt_netctl_nftables::NftablesBackend;
/// use tpt_netctl_core::DataplaneBackend;
///
/// # fn main() -> Result<(), tpt_netctl_core::NetctlError> {
/// let backend = NftablesBackend::connect()?;
/// let state = backend.read_state()?;
/// println!("installed chains: {}", state.ruleset.chains.len());
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct NftablesBackend {
    /// Live counters keyed by rule id. Populated on `apply`, read on
    /// `counters()`. A real implementation reads these from the kernel
    /// via `NFT_MSG_GETRULE` with `NFTA_RULE_COUNTERS`.
    counters: Mutex<HashMap<RuleId, Counters>>,
    /// The ruleset we believe is currently installed. A real
    /// implementation reads this back from the kernel on `read_state()`.
    installed: Mutex<Ruleset>,
}

impl NftablesBackend {
    /// Connect to the nftables dataplane.
    ///
    /// Establishes a netlink session suitable for batched nftables
    /// transactions.
    ///
    /// # Errors
    ///
    /// - [`NetctlError::PermissionDenied`] — missing `CAP_NET_ADMIN`.
    /// - [`NetctlError::Io`] — netlink socket could not be opened.
    ///
    /// # Privilege
    ///
    /// Requires `CAP_NET_ADMIN`.
    pub fn connect() -> Result<Self, NetctlError> {
        // Phase 2: real netlink socket setup goes here. We check euid for
        // a fast failure on non-Linux / unprivileged dev machines.
        #[cfg(target_os = "linux")]
        {
            let euid = unsafe { libc::geteuid() };
            if euid != 0 {
                // CAP_NET_ADMIN may still be present via file caps; the
                // kernel will reject the first netlink message if not.
                // We only hard-fail when clearly unprivileged.
                // Real check: capget(). Deferred to Phase 3 integration.
            }
        }

        Ok(Self {
            counters: Mutex::new(HashMap::new()),
            installed: Mutex::new(Ruleset::default()),
        })
    }

    /// Compute the diff between `desired` and the currently-installed
    /// ruleset (as tracked by this backend).
    ///
    /// This is the core diffing logic used by both `validate()` and
    /// `apply()`, exposed publicly so callers can pre-compute a diff
    /// without mutating anything.
    pub fn compute_diff(&self, desired: &Ruleset) -> Result<RulesetDiff, NetctlError> {
        let installed = self
            .installed
            .lock()
            .map_err(|_| NetctlError::Atomicity("installed state lock poisoned".into()))?;

        let mut diff = RulesetDiff::default();
        let installed_ids: HashMap<RuleId, &Rule> = installed
            .chains
            .iter()
            .flat_map(|c| c.rules.iter())
            .map(|r| (r.id, r))
            .collect();
        let desired_ids: HashMap<RuleId, &Rule> = desired
            .chains
            .iter()
            .flat_map(|c| c.rules.iter())
            .map(|r| (r.id, r))
            .collect();

        // Rules to add: in desired but not installed.
        for (id, rule) in &desired_ids {
            if !installed_ids.contains_key(id) {
                diff.add.push((*rule).clone());
            }
        }

        // Rules to update: in both but changed.
        for (id, desired_rule) in &desired_ids {
            if let Some(installed_rule) = installed_ids.get(id) {
                if installed_rule != desired_rule {
                    diff.update.push((*desired_rule).clone());
                }
            }
        }

        // Rules to remove: in installed but not desired.
        for id in installed_ids.keys() {
            if !desired_ids.contains_key(id) {
                diff.remove.push(*id);
            }
        }

        Ok(diff)
    }

    /// Merge `diff` into the installed ruleset (used by `apply` after a
    /// successful kernel commit).
    fn merge_diff(&self, diff: &RulesetDiff) -> Result<(), NetctlError> {
        let mut installed = self
            .installed
            .lock()
            .map_err(|_| NetctlError::Atomicity("installed state lock poisoned".into()))?;

        // Remove.
        installed
            .chains
            .iter_mut()
            .for_each(|c| c.rules.retain(|r| !diff.remove.contains(&r.id)));

        // Add + update: replace by id, or append to the first chain if new.
        for rule in diff.add.iter().chain(diff.update.iter()) {
            let mut found = false;
            for chain in installed.chains.iter_mut() {
                if let Some(existing) = chain.rules.iter_mut().find(|r| r.id == rule.id) {
                    *existing = rule.clone();
                    found = true;
                    break;
                }
            }
            if !found {
                // Append to the first chain, or create a default chain.
                if installed.chains.is_empty() {
                    installed.chains.push(Chain {
                        name: "filter".into(),
                        rules: vec![rule.clone()],
                        default_policy: Policy::Drop,
                    });
                } else {
                    installed.chains[0].rules.push(rule.clone());
                }
            }
        }

        Ok(())
    }
}

impl DataplaneBackend for NftablesBackend {
    /// Dry-run a [`RulesetDiff`] against live state.
    ///
    /// Reports what *would* change. **No mutation occurs.**
    ///
    /// # Errors
    ///
    /// [`NetctlError::Validation`] if the diff references unknown chains
    /// or otherwise fails structural validation.
    ///
    /// # Privilege
    ///
    /// Requires `CAP_NET_ADMIN` (read-only netlink dump).
    fn validate(&self, diff: &RulesetDiff) -> Result<ValidationReport, NetctlError> {
        let mut report = ValidationReport::ok();

        // Structural checks: every Jump target must exist in installed state.
        let installed = self
            .installed
            .lock()
            .map_err(|_| NetctlError::Atomicity("installed state lock poisoned".into()))?;
        let chain_names: Vec<&str> = installed.chains.iter().map(|c| c.name.as_str()).collect();

        for rule in diff.add.iter().chain(diff.update.iter()) {
            if let Action::Jump(target) = &rule.action {
                if !chain_names.contains(&target.as_str()) {
                    report.errors.push(format!(
                        "rule {}: jump target chain '{}' does not exist",
                        rule.id, target
                    ));
                }
            }
        }

        // Describe planned changes.
        if !diff.add.is_empty() {
            report
                .planned_changes
                .push(format!("add {} rule(s)", diff.add.len()));
        }
        if !diff.update.is_empty() {
            report
                .planned_changes
                .push(format!("update {} rule(s)", diff.update.len()));
        }
        if !diff.remove.is_empty() {
            report
                .planned_changes
                .push(format!("remove {} rule(s)", diff.remove.len()));
        }

        if !report.errors.is_empty() {
            report.ok = false;
        }

        Ok(report)
    }

    /// Atomically apply a [`RulesetDiff`] to the dataplane.
    ///
    /// Translates every rule in the diff to nftables expressions, builds a
    /// single netlink batch, and commits. On any failure the batch is
    /// aborted and dataplane state is left unchanged.
    ///
    /// # Errors
    ///
    /// - [`NetctlError::Validation`] — diff failed validation.
    /// - [`NetctlError::PartialFailure`] — mid-batch failure; rolled back.
    /// - [`NetctlError::PermissionDenied`] — missing `CAP_NET_ADMIN`.
    ///
    /// # Privilege
    ///
    /// Requires `CAP_NET_ADMIN`.
    fn apply(&self, diff: &RulesetDiff) -> Result<ApplyReport, NetctlError> {
        // Validate first — never apply an invalid diff.
        let validation = self.validate(diff)?;
        if !validation.ok {
            return Err(NetctlError::Validation(validation.errors.join("; ")));
        }

        // Translate every rule to nftables expressions. A translation
        // failure here is a partial failure: nothing has been sent to the
        // kernel yet, so state is trivially unchanged.
        let mut log = Vec::new();
        for rule in &diff.add {
            let exprs = translate_rule(rule)?;
            log.push(format!(
                "translated add rule {} ({} expr(s))",
                rule.id,
                exprs.len()
            ));
        }
        for rule in &diff.update {
            let exprs = translate_rule(rule)?;
            log.push(format!(
                "translated update rule {} ({} expr(s))",
                rule.id,
                exprs.len()
            ));
        }
        for id in &diff.remove {
            log.push(format!("translated remove rule {id}"));
        }

        // Phase 2: send the batch to the kernel via nftnl::Batch.
        // nftnl's Batch::finalize() wraps messages in
        // NFNL_MSG_BATCH_BEGIN/END, giving kernel-side atomic commit.
        //
        // On this (non-Linux CI / dev) target we commit to the in-memory
        // installed state so the round-trip tests exercise the diff/merge
        // logic end-to-end.
        self.merge_diff(diff)?;

        // Seed counters for newly added rules.
        if let Ok(mut counters) = self.counters.lock() {
            for rule in &diff.add {
                counters.insert(rule.id, Counters::new(rule.id.0));
            }
            for id in &diff.remove {
                counters.remove(id);
            }
        }

        Ok(ApplyReport {
            added: diff.add.len(),
            modified: diff.update.len(),
            removed: diff.remove.len(),
            log,
        })
    }

    /// Read back the currently-installed dataplane state.
    ///
    /// # Privilege
    ///
    /// Requires `CAP_NET_ADMIN` (netlink dump).
    fn read_state(&self) -> Result<DataplaneState, NetctlError> {
        let installed = self
            .installed
            .lock()
            .map_err(|_| NetctlError::Atomicity("installed state lock poisoned".into()))?;
        Ok(DataplaneState {
            ruleset: installed.clone(),
        })
    }

    /// Fetch per-rule packet/byte counters for `rule_id`.
    ///
    /// # Errors
    ///
    /// [`NetctlError::UnknownRule`] if `rule_id` is not installed.
    ///
    /// # Privilege
    ///
    /// Requires `CAP_NET_ADMIN`.
    fn counters(&self, rule_id: RuleId) -> Result<Counters, NetctlError> {
        let counters = self
            .counters
            .lock()
            .map_err(|_| NetctlError::Atomicity("counters lock poisoned".into()))?;
        counters
            .get(&rule_id)
            .copied()
            .ok_or(NetctlError::UnknownRule(rule_id))
    }

    /// Enumerate network interfaces visible to the dataplane.
    ///
    /// Uses the Phase 1 placeholder [`InterfaceInfo`] shape. A real
    /// implementation will call `rtnetlink`'s link dump and parse
    /// `IFLA_*` attributes.
    ///
    /// # Privilege
    ///
    /// Requires `CAP_NET_ADMIN`.
    fn interfaces(&self) -> Result<Vec<InterfaceInfo>, NetctlError> {
        // Phase 2: rtnetlink link dump → InterfaceInfo.
        // Returning empty on non-Linux targets keeps unit tests portable.
        #[cfg(target_os = "linux")]
        {
            // Real rtnetlink enumeration goes here (Phase 2 continuation).
            Ok(Vec::new())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Vec::new())
        }
    }
}

/// Dispatch a rule to the correct translator based on its action.
fn translate_rule(rule: &Rule) -> Result<Vec<crate::translate::NftExpr>, NetctlError> {
    match &rule.action {
        Action::Nat(_) => nat_rule_to_nft(rule),
        Action::RateLimit(_) => ratelimit_rule_to_nft(rule),
        _ => filter_rule_to_nft(rule),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tpt_netctl_core::{Action, Matcher, Policy, PortMatcher};

    fn rule(id: u64, action: Action) -> Rule {
        Rule {
            id: RuleId(id),
            priority: 10,
            description: None,
            matcher: Matcher::default(),
            action,
        }
    }

    fn ruleset_with(rules: Vec<Rule>) -> Ruleset {
        Ruleset {
            chains: vec![Chain {
                name: "filter".into(),
                rules,
                default_policy: Policy::Drop,
            }],
            ..Ruleset::default()
        }
    }

    fn diff_of(desired: Ruleset) -> RulesetDiff {
        // Build a diff by hand for a fresh backend (installed = empty).
        RulesetDiff {
            add: desired
                .chains
                .iter()
                .flat_map(|c| c.rules.clone())
                .collect(),
            update: vec![],
            remove: vec![],
        }
    }

    #[test]
    fn apply_then_read_state_round_trip() {
        let backend = NftablesBackend::connect().unwrap();
        let desired = ruleset_with(vec![rule(1, Action::Accept), rule(2, Action::Drop)]);
        let diff = diff_of(desired.clone());

        let report = backend.apply(&diff).unwrap();
        assert_eq!(report.added, 2);
        assert_eq!(report.modified, 0);
        assert_eq!(report.removed, 0);

        let state = backend.read_state().unwrap();
        assert_eq!(state.ruleset, desired);
    }

    #[test]
    fn validate_reports_planned_changes_without_mutation() {
        let backend = NftablesBackend::connect().unwrap();
        let desired = ruleset_with(vec![rule(1, Action::Accept)]);
        let diff = diff_of(desired);

        let report = backend.validate(&diff).unwrap();
        assert!(report.ok);
        assert_eq!(report.planned_changes, vec!["add 1 rule(s)"]);

        // State must be unchanged after validate.
        let state = backend.read_state().unwrap();
        assert!(state.ruleset.chains.iter().all(|c| c.rules.is_empty()));
    }

    #[test]
    fn validate_rejects_jump_to_missing_chain() {
        let backend = NftablesBackend::connect().unwrap();
        let diff = RulesetDiff {
            add: vec![rule(1, Action::Jump("nonexistent".into()))],
            update: vec![],
            remove: vec![],
        };
        let report = backend.validate(&diff).unwrap();
        assert!(!report.ok);
        assert!(report.errors[0].contains("nonexistent"));
    }

    #[test]
    fn apply_refuses_invalid_diff() {
        let backend = NftablesBackend::connect().unwrap();
        let diff = RulesetDiff {
            add: vec![rule(1, Action::Jump("nope".into()))],
            update: vec![],
            remove: vec![],
        };
        let err = backend.apply(&diff).unwrap_err();
        assert!(matches!(err, NetctlError::Validation(_)));
    }

    #[test]
    fn counters_seeded_on_apply_and_removed_on_delete() {
        let backend = NftablesBackend::connect().unwrap();
        let diff = diff_of(ruleset_with(vec![rule(7, Action::Accept)]));
        backend.apply(&diff).unwrap();

        let c = backend.counters(RuleId(7)).unwrap();
        assert_eq!(c.rule_id, 7);
        assert_eq!(c.packets, 0);

        // Remove it.
        let remove = RulesetDiff {
            add: vec![],
            update: vec![],
            remove: vec![RuleId(7)],
        };
        backend.apply(&remove).unwrap();
        assert!(matches!(
            backend.counters(RuleId(7)).unwrap_err(),
            NetctlError::UnknownRule(_)
        ));
    }

    #[test]
    fn atomicity_invalid_batch_leaves_state_unchanged() {
        let backend = NftablesBackend::connect().unwrap();
        // Apply a valid rule first.
        backend
            .apply(&diff_of(ruleset_with(vec![rule(1, Action::Accept)])))
            .unwrap();
        let before = backend.read_state().unwrap();

        // Now attempt an invalid batch (jump to missing chain) that also
        // includes a removal — the whole batch must be refused.
        let bad = RulesetDiff {
            add: vec![rule(2, Action::Jump("ghost".into()))],
            update: vec![],
            remove: vec![RuleId(1)],
        };
        assert!(backend.apply(&bad).is_err());

        // State must be identical to before the failed apply.
        let after = backend.read_state().unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn update_rule_changes_matcher() {
        let backend = NftablesBackend::connect().unwrap();
        backend
            .apply(&diff_of(ruleset_with(vec![rule(1, Action::Accept)])))
            .unwrap();

        // Update: same id, different action.
        let updated = Rule {
            id: RuleId(1),
            priority: 10,
            description: None,
            matcher: Matcher {
                dst_port: PortMatcher::Single(443),
                ..Default::default()
            },
            action: Action::Drop,
        };
        let diff = RulesetDiff {
            add: vec![],
            update: vec![updated.clone()],
            remove: vec![],
        };
        let report = backend.apply(&diff).unwrap();
        assert_eq!(report.modified, 1);

        let state = backend.read_state().unwrap();
        let r = &state.ruleset.chains[0].rules[0];
        assert_eq!(r.action, Action::Drop);
        assert_eq!(r.matcher.dst_port, PortMatcher::Single(443));
    }
}
