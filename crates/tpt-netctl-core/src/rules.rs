//! Placeholder ruleset types.
//!
//! TODO(upstream): replace every type in this module with
//! `portcullis_rules::*` once `tpt-portcullis` has code. Shapes are derived
//! from the `tpt-portcullis` spec's Core types sketch so the eventual swap
//! is a type-for-type replace — see workspace `todo.md` Follow-ups.

use serde::{Deserialize, Serialize};

/// Stable identifier for a rule within a [`Ruleset`].
///
/// TODO(upstream): replace with `portcullis_rules::RuleId`.
pub type RuleId = u64;

/// A complete, ordered set of rules to install in the dataplane.
///
/// TODO(upstream): replace with `portcullis_rules::Ruleset`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ruleset {
    /// Named chains, evaluated in declaration order.
    pub chains: Vec<Chain>,
}

/// A named, ordered list of [`Rule`]s evaluated as a unit.
///
/// TODO(upstream): replace with `portcullis_rules::Chain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chain {
    /// Chain name (e.g. `input`, `forward`, `output`, or a custom chain).
    pub name: String,
    /// Rules in evaluation order.
    pub rules: Vec<Rule>,
    /// Policy applied when no rule matches (the chain's default action).
    pub policy: Policy,
}

/// A single filtering/NAT/rate-limit rule.
///
/// TODO(upstream): replace with `portcullis_rules::Rule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Stable identifier used for counters and diffing.
    pub id: RuleId,
    /// Optional human-readable description.
    pub description: Option<String>,
    /// Conditions that must all match for the rule to fire.
    pub matcher: Matcher,
    /// What to do when [`matcher`](Self::matcher) matches.
    pub action: Action,
}

/// Conditions a packet must satisfy for a [`Rule`] to fire.
///
/// All present fields are AND-ed; absent fields are wildcards.
///
/// TODO(upstream): replace with `portcullis_rules::Matcher`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Matcher {
    /// Ingress interface name.
    pub in_interface: Option<String>,
    /// Egress interface name.
    pub out_interface: Option<String>,
    /// IP protocol (e.g. `tcp`, `udp`, `icmp`, `icmpv6`).
    pub protocol: Option<String>,
    /// Source IP address or CIDR block.
    pub src_addr: Option<String>,
    /// Destination IP address or CIDR block.
    pub dst_addr: Option<String>,
    /// Source port or range (`"80"` or `"1024-65535"`).
    pub src_port: Option<String>,
    /// Destination port or range.
    pub dst_port: Option<String>,
}

/// Action taken when a [`Rule`]'s matcher succeeds.
///
/// TODO(upstream): replace with `portcullis_rules::Action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    /// Accept the packet (stop evaluation, let it through).
    Accept,
    /// Drop the packet silently.
    Drop,
    /// Reject with an ICMP/TCP reset (notify the sender).
    Reject,
    /// Forward to another named chain.
    Jump(String),
    /// NAT: rewrite source address (`SNAT`/`MASQUERADE`).
    Snat {
        /// Replacement source address (or `None` for masquerade).
        address: Option<String>,
    },
    /// NAT: rewrite destination address (`DNAT`).
    Dnat {
        /// Replacement destination address.
        address: String,
    },
    /// Rate-limit matching traffic (basic primitive, not full shaping).
    RateLimit {
        /// Maximum packets per second.
        rate: u64,
        /// Burst size in packets.
        burst: u32,
    },
    /// Continue to the next rule without terminating evaluation.
    Continue,
}

/// Default action for a [`Chain`] when no rule matches.
///
/// TODO(upstream): replace with `portcullis_rules::Policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Policy {
    /// Accept unmatched traffic.
    Accept,
    /// Drop unmatched traffic.
    Drop,
    /// Reject unmatched traffic.
    Reject,
}

/// A computed difference between a desired [`Ruleset`] and live state.
///
/// Produced by the backend's diff logic; submitted to
/// [`validate`](crate::DataplaneBackend::validate) and
/// [`apply`](crate::DataplaneBackend::apply).
///
/// TODO(upstream): replace with `portcullis_rules::RulesetDiff`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesetDiff {
    /// Rules present in the desired state but not live (to add).
    pub add: Vec<Rule>,
    /// Rules present in both but with changed matcher/action (to update).
    pub update: Vec<Rule>,
    /// `RuleId`s present live but not desired (to remove).
    pub remove: Vec<RuleId>,
}

impl RulesetDiff {
    /// Returns true when the diff would make no changes.
    pub fn is_empty(&self) -> bool {
        self.add.is_empty() && self.update.is_empty() && self.remove.is_empty()
    }

    /// Total number of rule-level changes represented by this diff.
    pub fn len(&self) -> usize {
        self.add.len() + self.update.len() + self.remove.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ruleset() -> Ruleset {
        Ruleset {
            chains: vec![Chain {
                name: "input".into(),
                rules: vec![
                    Rule {
                        id: 1,
                        description: Some("allow ssh".into()),
                        matcher: Matcher {
                            protocol: Some("tcp".into()),
                            dst_port: Some("22".into()),
                            ..Default::default()
                        },
                        action: Action::Accept,
                    },
                    Rule {
                        id: 2,
                        description: None,
                        matcher: Matcher::default(),
                        action: Action::Drop,
                    },
                ],
                policy: Policy::Drop,
            }],
        }
    }

    #[test]
    fn ruleset_serde_round_trip() {
        let rs = sample_ruleset();
        let json = serde_json::to_string(&rs).unwrap();
        let back: Ruleset = serde_json::from_str(&json).unwrap();
        assert_eq!(rs, back);
    }

    #[test]
    fn ruleset_diff_serde_round_trip() {
        let diff = RulesetDiff {
            add: vec![Rule {
                id: 10,
                description: None,
                matcher: Matcher::default(),
                action: Action::Accept,
            }],
            update: vec![],
            remove: vec![3, 4],
        };
        let json = serde_json::to_string(&diff).unwrap();
        let back: RulesetDiff = serde_json::from_str(&json).unwrap();
        assert_eq!(diff, back);
    }

    #[test]
    fn diff_empty_and_len() {
        let empty = RulesetDiff::default();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);

        let non_empty = RulesetDiff {
            add: vec![Rule {
                id: 1,
                description: None,
                matcher: Matcher::default(),
                action: Action::Drop,
            }],
            update: vec![],
            remove: vec![2],
        };
        assert!(!non_empty.is_empty());
        assert_eq!(non_empty.len(), 2);
    }

    #[test]
    fn all_action_variants_serde() {
        let actions = vec![
            Action::Accept,
            Action::Drop,
            Action::Reject,
            Action::Jump("custom".into()),
            Action::Snat {
                address: Some("10.0.0.1".into()),
            },
            Action::Snat {
                address: None,
            },
            Action::Dnat {
                address: "10.0.0.2".into(),
            },
            Action::RateLimit {
                rate: 100,
                burst: 50,
            },
            Action::Continue,
        ];
        for a in actions {
            let json = serde_json::to_string(&a).unwrap();
            let back: Action = serde_json::from_str(&json).unwrap();
            assert_eq!(a, back);
        }
    }
}
