//! # tpt-netctl-core
//!
//! Backend-independent dataplane control — the [`DataplaneBackend`] trait and
//! shared types consumed by every backend implementation in the `tpt-netctl`
//! workspace.
//!
//! ## Rule model
//!
//! The rule types (`Ruleset`, `Chain`, `Rule`, `Matcher`, `Action`,
//! `Policy`, `RuleId`, `RulesetDiff`) are **re-exported from
//! `portcullis-rules`** — the earlier local placeholders have been swapped
//! out (resolved follow-up). `portcullis-rules` owns the schema; this crate
//! owns the dataplane trait and report types.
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
pub use rules::{
    Action, AddressMatcher, Chain, InterfaceMatcher, Matcher, Policy, PortMatcher, PortRange,
    Protocol, Rule, RuleId, Ruleset, RulesetDiff,
};
pub use trait_::DataplaneBackend;
