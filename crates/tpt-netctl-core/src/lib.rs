//! # tpt-netctl-core
//!
//! Backend-independent dataplane control — the [`DataplaneBackend`] trait and
//! shared types consumed by every backend implementation in the `tpt-netctl`
//! workspace.
//!
//! ## Placeholder types
//!
//! Several types in this crate are **placeholders** marked with
//! `TODO(upstream)`. They exist so Phase 1 work isn't blocked on unstarted
//! sibling repos (`tpt-portcullis`, `tpt-fathom`, `tpt-linux-hw`). Swapping
//! them for real upstream types is tracked in the workspace `todo.md`
//! Follow-ups section.
//!
//! ## License
//!
//! MIT OR Apache-2.0

#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![warn(rust_2018_idioms)]

mod counters;
mod error;
mod iface;
mod reports;
mod rules;
mod trait_;

pub use counters::Counters;
pub use error::NetctlError;
pub use iface::{AdminState, InterfaceInfo, OperState};
pub use reports::{ApplyReport, DataplaneState, ValidationReport};
pub use rules::{Action, Chain, Matcher, Policy, Rule, RuleId, Ruleset, RulesetDiff};
pub use trait_::DataplaneBackend;
