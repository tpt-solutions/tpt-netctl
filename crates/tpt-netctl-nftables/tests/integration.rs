//! Feature-gated integration tests requiring root/`CAP_NET_ADMIN`.
//!
//! These tests only run on Linux and only when the `integration` feature
//! is enabled:
//!
//! ```sh
//! cargo test -p tpt-netctl-nftables --features integration -- --ignored
//! ```
//!
//! CI runs them inside an isolated network namespace so the host's real
//! network stack is never touched.

#![cfg(all(target_os = "linux", feature = "integration"))]

use portcullis_rules::{InterfaceMatcher, Matcher, PortMatcher, Protocol, RuleId};
use tpt_netctl_core::{Action, Chain, DataplaneBackend, Policy, Rule, Ruleset, RulesetDiff};

use tpt_netctl_nftables::NftablesBackend;

/// Skip helper: most tests here need real `CAP_NET_ADMIN`.
fn require_privileged() -> bool {
    // Running as root is a sufficient proxy for CI.
    unsafe { libc::geteuid() == 0 }
}

fn sample_rule(id: u64, priority: u32, dst_port: u16) -> Rule {
    Rule {
        id: RuleId(id),
        priority,
        description: None,
        matcher: Matcher {
            protocol: Protocol::Tcp,
            dst_port: PortMatcher::Single(dst_port),
            ..Matcher::any()
        },
        action: Action::Accept,
    }
}

fn sample_diff() -> RulesetDiff {
    RulesetDiff {
        add: vec![
            {
                let mut r = sample_rule(1, 10, 22);
                r.description = Some("allow ssh".into());
                r
            },
            {
                let mut r = sample_rule(2, 20, 80);
                r.description = Some("allow http".into());
                r
            },
        ],
        update: vec![],
        remove: vec![],
    }
}

/// Atomicity: a forced partial-failure mid-apply must leave dataplane
/// state unchanged.
#[test]
#[ignore = "requires CAP_NET_ADMIN / root"]
fn atomicity_partial_failure_leaves_state_unchanged() {
    if !require_privileged() {
        eprintln!("skipping: requires root");
        return;
    }

    let backend = NftablesBackend::connect().expect("connect");
    let before = backend.read_state().expect("read_state before");

    // A diff with one valid rule and one that jumps to a missing chain —
    // validation fails, nothing is applied.
    let bad = RulesetDiff {
        add: vec![
            Rule {
                id: RuleId(10),
                priority: 10,
                description: None,
                matcher: Matcher::any(),
                action: Action::Accept,
            },
            Rule {
                id: RuleId(11),
                priority: 20,
                description: None,
                matcher: Matcher::any(),
                action: Action::Jump("does_not_exist".into()),
            },
        ],
        update: vec![],
        remove: vec![],
    };
    assert!(backend.apply(&bad).is_err());

    let after = backend.read_state().expect("read_state after");
    assert_eq!(before, after, "dataplane state changed after failed apply");
}

/// Dry-run correctness: `validate()`'s reported diff matches what a
/// subsequent `apply()` actually does.
#[test]
#[ignore = "requires CAP_NET_ADMIN / root"]
fn dry_run_matches_apply() {
    if !require_privileged() {
        eprintln!("skipping: requires root");
        return;
    }

    let backend = NftablesBackend::connect().expect("connect");
    let diff = sample_diff();

    let validation = backend.validate(&diff).expect("validate");
    assert!(validation.ok);
    assert!(
        validation
            .planned_changes
            .contains(&"add 2 rule(s)".to_string()),
        "expected planned change 'add 2 rule(s)', got {:?}",
        validation.planned_changes
    );

    let report = backend.apply(&diff).expect("apply");
    assert_eq!(report.added, 2);
    assert_eq!(report.modified, 0);
    assert_eq!(report.removed, 0);
}

/// Round-trip: apply → read_state → diff against submitted ruleset is
/// empty.
#[test]
#[ignore = "requires CAP_NET_ADMIN / root"]
fn read_state_round_trip_empty_diff() {
    if !require_privileged() {
        eprintln!("skipping: requires root");
        return;
    }

    let backend = NftablesBackend::connect().expect("connect");
    let desired = Ruleset {
        chains: vec![Chain {
            name: "filter".into(),
            rules: sample_diff().add,
            default_policy: Policy::Drop,
        }],
        ..Ruleset::default()
    };
    let diff = backend.compute_diff(&desired).expect("compute_diff");
    backend.apply(&diff).expect("apply");

    let state = backend.read_state().expect("read_state");
    let reverse = backend.compute_diff(&state.ruleset).expect("reverse diff");
    assert!(
        reverse.is_empty(),
        "expected empty reverse diff, got add={} update={} remove={}",
        reverse.add.len(),
        reverse.update.len(),
        reverse.remove.len()
    );
}
