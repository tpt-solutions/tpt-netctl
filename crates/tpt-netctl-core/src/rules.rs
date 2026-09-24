//! Rule-model types — re-exported from `portcullis-rules`.
//!
//! The placeholders that used to live here have been swapped for the real
//! upstream types (resolved follow-up: `TODO(upstream): replace with
//! portcullis_rules::*`). `portcullis-rules` is the single source of truth
//! for `Ruleset`/`Chain`/`Rule`/`Matcher`/`Action`/`Policy`/`RuleId`/
//! `RulesetDiff`; this module is a thin re-export so existing
//! `tpt_netctl_core::{...}` paths keep working.

pub use portcullis_rules::{
    Action, AddressMatcher, Chain, InterfaceMatcher, Matcher, Policy, PortMatcher, PortRange,
    Protocol, Rule, RuleId, Ruleset, RulesetDiff,
};
