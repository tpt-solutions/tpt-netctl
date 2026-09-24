//! Rule translation: `Matcher`/`Action` → nftables expressions.
//!
//! This module produces an intermediate [`NftExpr`] representation that
//! maps 1:1 onto libnftnl expression types. The actual serialization to
//! netlink attributes happens in the (Phase 2 continuation) batch builder.
//!
//! Matcher/action types are the `portcullis-rules` typed model (re-exported
//! through `tpt-netctl-core`); stringly `Option<String>` placeholders are gone.
//!
//! # Privilege
//!
//! Translation itself is pure and requires no privilege. Sending the
//! resulting batch to the kernel requires `CAP_NET_ADMIN`.

use portcullis_rules::{
    Action, AddressMatcher, InterfaceMatcher, Matcher, NatRule, NatType, PortMatcher, Protocol,
    ShapingPolicy,
};
use tpt_netctl_core::{NetctlError, Rule};

/// Intermediate nftables expression, ready for libnftnl serialization.
///
/// Kept deliberately small — one variant per expression family we need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NftExpr {
    /// `meta iifname == "eth0"` / `meta oifname == "eth0"`
    Interface {
        /// `true` = input interface, `false` = output interface.
        is_input: bool,
        /// Interface name.
        name: String,
    },
    /// `meta l4proto tcp` / `meta l4proto udp` / `meta l4proto icmp`
    Protocol {
        /// Protocol name (`tcp`, `udp`, `icmp`, `icmpv6`, …).
        name: String,
    },
    /// `ip saddr 10.0.0.0/8`
    SrcAddr {
        /// Address or CIDR string.
        addr: String,
    },
    /// `ip daddr 10.0.0.0/8`
    DstAddr {
        /// Address or CIDR string.
        addr: String,
    },
    /// `tcp sport 1024-65535`
    SrcPort {
        /// Port or range string.
        port: String,
    },
    /// `tcp dport 443`
    DstPort {
        /// Port or range string.
        port: String,
    },
    /// `counter packets N bytes M` — only meaningful post-apply.
    /// Emitted for every rule so per-rule counters are always available.
    #[allow(dead_code)] // constructed by the batch builder in Phase 2 continuation
    Counter,
    /// Verdict: accept.
    Accept,
    /// Verdict: drop.
    Drop,
    /// Verdict: reject (ICMP admin-prohibited / TCP reset).
    Reject,
    /// Verdict: jump to chain.
    Jump {
        /// Target chain name.
        chain: String,
    },
    /// Verdict: continue to next rule.
    Continue,
    /// `snat to 10.0.0.1` / `masquerade`
    Snat {
        /// Replacement source address, or `None` for masquerade.
        address: Option<String>,
    },
    /// `dnat to 10.0.0.2`
    Dnat {
        /// Replacement destination address.
        address: String,
    },
    /// `limit rate 100/second burst 50 packets`
    Limit {
        /// Max packets per second.
        rate: u64,
        /// Burst size in packets.
        burst: u32,
    },
}

/// Translate a filter rule (accept/drop/reject/jump/continue) into
/// [`NftExpr`]s.
///
/// # Errors
///
/// Currently infallible for filter rules; returns `Ok` for future-proofing
/// once validation of malformed matchers is added.
pub fn filter_rule_to_nft(rule: &Rule) -> Result<Vec<NftExpr>, NetctlError> {
    let mut exprs = matcher_to_exprs(&rule.matcher);
    exprs.push(action_to_verdict(&rule.action));
    Ok(exprs)
}

/// Translate a NAT rule (snat/dnat/masquerade) into [`NftExpr`]s.
///
/// NAT rules are evaluated in the appropriate hook (prerouting /
/// postrouting); the hook selection happens at chain-creation time, not
/// here.
///
/// # Errors
///
/// Returns [`NetctlError::Unsupported`] if `rule.action` is not a NAT
/// action.
pub fn nat_rule_to_nft(rule: &Rule) -> Result<Vec<NftExpr>, NetctlError> {
    let mut exprs = matcher_to_exprs(&rule.matcher);
    match &rule.action {
        Action::Nat(nat) => exprs.push(nat_to_expr(nat)),
        other => {
            return Err(NetctlError::Unsupported(format!(
                "nat_rule_to_nft called with non-NAT action: {other:?}"
            )))
        }
    }
    Ok(exprs)
}

/// Translate a rate-limit rule into [`NftExpr`]s.
///
/// Produces a basic `limit` expression — not full traffic-shaping parity
/// (no HTB/TBF classful qdiscs).
///
/// # Errors
///
/// Returns [`NetctlError::Unsupported`] if `rule.action` is not
/// `RateLimit`.
pub fn ratelimit_rule_to_nft(rule: &Rule) -> Result<Vec<NftExpr>, NetctlError> {
    let mut exprs = matcher_to_exprs(&rule.matcher);
    match &rule.action {
        Action::RateLimit(policy) => exprs.push(shaping_to_expr(policy)),
        other => {
            return Err(NetctlError::Unsupported(format!(
                "ratelimit_rule_to_nft called with non-ratelimit action: {other:?}"
            )))
        }
    }
    // After the limit, the packet continues to the verdict — default accept.
    exprs.push(NftExpr::Accept);
    Ok(exprs)
}

/// Map a [`NatRule`] onto its nftables expression.
fn nat_to_expr(nat: &NatRule) -> NftExpr {
    match nat.nat_type {
        NatType::Snat => NftExpr::Snat {
            address: nat.to.address.clone(),
        },
        NatType::Dnat => NftExpr::Dnat {
            address: nat.to.address.clone().unwrap_or_default(),
        },
        NatType::Masquerade => NftExpr::Snat { address: None },
    }
}

/// Map a [`ShapingPolicy`] onto its nftables `limit` expression.
///
/// Only [`RateUnit::PacketsPerSecond`] maps directly; bit/byte units are
/// clamped into the pps-shaped fields (Phase 2 basic primitive — full
/// unit-aware shaping is a follow-up).
fn shaping_to_expr(policy: &ShapingPolicy) -> NftExpr {
    let _ = policy.unit; // unit-aware qdisc shaping is a follow-up
    NftExpr::Limit {
        rate: policy.rate,
        burst: u32::try_from(policy.burst).unwrap_or(u32::MAX),
    }
}

/// Convert a [`Matcher`] into the corresponding [`NftExpr`]s (AND-ed).
fn matcher_to_exprs(m: &Matcher) -> Vec<NftExpr> {
    let mut exprs = Vec::new();
    if let InterfaceMatcher::Name(name) = &m.in_interface {
        exprs.push(NftExpr::Interface {
            is_input: true,
            name: name.clone(),
        });
    }
    if let InterfaceMatcher::Name(name) = &m.out_interface {
        exprs.push(NftExpr::Interface {
            is_input: false,
            name: name.clone(),
        });
    }
    if let Some(name) = protocol_name(&m.protocol) {
        exprs.push(NftExpr::Protocol { name });
    }
    if let Some(addr) = address_string(&m.src_addr) {
        exprs.push(NftExpr::SrcAddr { addr });
    }
    if let Some(addr) = address_string(&m.dst_addr) {
        exprs.push(NftExpr::DstAddr { addr });
    }
    if let Some(port) = port_string(&m.src_port) {
        exprs.push(NftExpr::SrcPort { port });
    }
    if let Some(port) = port_string(&m.dst_port) {
        exprs.push(NftExpr::DstPort { port });
    }
    exprs
}

fn protocol_name(p: &Protocol) -> Option<String> {
    match p {
        Protocol::Any => None,
        Protocol::Tcp => Some("tcp".into()),
        Protocol::Udp => Some("udp".into()),
        Protocol::Icmp => Some("icmp".into()),
        Protocol::Icmpv6 => Some("icmpv6".into()),
        Protocol::Number(n) => Some(n.to_string()),
    }
}

fn address_string(a: &AddressMatcher) -> Option<String> {
    match a {
        AddressMatcher::Any => None,
        AddressMatcher::Single(ip) => Some(ip.to_string()),
        AddressMatcher::Cidr { addr, prefix } => Some(format!("{addr}/{prefix}")),
        AddressMatcher::Range { start, end } => Some(format!("{start}-{end}")),
    }
}

fn port_string(p: &PortMatcher) -> Option<String> {
    match p {
        PortMatcher::Any => None,
        PortMatcher::Single(port) => Some(port.to_string()),
        PortMatcher::Range(r) => Some(format!("{}-{}", r.start, r.end)),
    }
}

/// Convert an [`Action`] into its terminal [`NftExpr`] verdict.
fn action_to_verdict(action: &Action) -> NftExpr {
    match action {
        Action::Accept => NftExpr::Accept,
        Action::Drop => NftExpr::Drop,
        Action::Reject => NftExpr::Reject,
        Action::Jump(chain) => NftExpr::Jump {
            chain: chain.clone(),
        },
        Action::Continue => NftExpr::Continue,
        // NAT / RateLimit are handled by their dedicated translators;
        // reaching here means the caller used the wrong entry point.
        Action::Nat(_) | Action::RateLimit(_) => NftExpr::Continue,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use portcullis_rules::{Matcher, PortMatcher, Protocol, RuleId, TranslationTarget};

    fn rule(matcher: Matcher, action: Action) -> Rule {
        Rule {
            id: RuleId(1),
            priority: 10,
            description: None,
            matcher,
            action,
        }
    }

    #[test]
    fn filter_accept_with_full_matcher() {
        let m = Matcher {
            in_interface: InterfaceMatcher::Name("eth0".into()),
            out_interface: InterfaceMatcher::Any,
            protocol: Protocol::Tcp,
            src_addr: AddressMatcher::Cidr {
                addr: "10.0.0.0".parse().unwrap(),
                prefix: 8,
            },
            dst_addr: AddressMatcher::Any,
            src_port: PortMatcher::Any,
            dst_port: PortMatcher::Single(443),
        };
        let exprs = filter_rule_to_nft(&rule(m, Action::Accept)).unwrap();
        assert_eq!(
            exprs,
            vec![
                NftExpr::Interface {
                    is_input: true,
                    name: "eth0".into()
                },
                NftExpr::Protocol { name: "tcp".into() },
                NftExpr::SrcAddr {
                    addr: "10.0.0.0/8".into()
                },
                NftExpr::DstPort { port: "443".into() },
                NftExpr::Accept,
            ]
        );
    }

    #[test]
    fn filter_drop_empty_matcher() {
        let exprs = filter_rule_to_nft(&rule(Matcher::default(), Action::Drop)).unwrap();
        assert_eq!(exprs, vec![NftExpr::Drop]);
    }

    #[test]
    fn filter_jump() {
        let exprs = filter_rule_to_nft(&rule(Matcher::default(), Action::Jump("log_chain".into())))
            .unwrap();
        assert_eq!(
            exprs,
            vec![NftExpr::Jump {
                chain: "log_chain".into()
            }]
        );
    }

    #[test]
    fn nat_snat_with_address() {
        let r = rule(
            Matcher::default(),
            Action::Nat(NatRule::snat("203.0.113.1")),
        );
        let exprs = nat_rule_to_nft(&r).unwrap();
        assert_eq!(
            exprs,
            vec![NftExpr::Snat {
                address: Some("203.0.113.1".into())
            }]
        );
    }

    #[test]
    fn nat_snat_masquerade() {
        let r = rule(Matcher::default(), Action::Nat(NatRule::masquerade()));
        let exprs = nat_rule_to_nft(&r).unwrap();
        assert_eq!(exprs, vec![NftExpr::Snat { address: None }]);
    }

    #[test]
    fn nat_dnat() {
        let r = rule(Matcher::default(), Action::Nat(NatRule::dnat("10.0.0.2")));
        let exprs = nat_rule_to_nft(&r).unwrap();
        assert_eq!(
            exprs,
            vec![NftExpr::Dnat {
                address: "10.0.0.2".into()
            }]
        );
    }

    #[test]
    fn nat_rejects_non_nat_action() {
        let r = rule(Matcher::default(), Action::Accept);
        assert!(matches!(
            nat_rule_to_nft(&r),
            Err(NetctlError::Unsupported(_))
        ));
    }

    #[test]
    fn ratelimit_translates_to_limit_expr() {
        let r = rule(
            Matcher {
                protocol: Protocol::Udp,
                ..Default::default()
            },
            Action::RateLimit(ShapingPolicy::pps(100, 50)),
        );
        let exprs = ratelimit_rule_to_nft(&r).unwrap();
        assert_eq!(
            exprs,
            vec![
                NftExpr::Protocol { name: "udp".into() },
                NftExpr::Limit {
                    rate: 100,
                    burst: 50
                },
                NftExpr::Accept,
            ]
        );
    }

    #[test]
    fn ratelimit_rejects_non_ratelimit_action() {
        let r = rule(Matcher::default(), Action::Drop);
        assert!(matches!(
            ratelimit_rule_to_nft(&r),
            Err(NetctlError::Unsupported(_))
        ));
    }

    #[test]
    fn matcher_all_fields_produce_all_exprs() {
        let m = Matcher {
            in_interface: InterfaceMatcher::Name("eth0".into()),
            out_interface: InterfaceMatcher::Name("eth1".into()),
            protocol: Protocol::Tcp,
            src_addr: AddressMatcher::Single("192.168.1.1".parse().unwrap()),
            dst_addr: AddressMatcher::Single("10.1.1.1".parse().unwrap()),
            src_port: PortMatcher::Range(portcullis_rules::PortRange::new(1024, 65535).unwrap()),
            dst_port: PortMatcher::Single(22),
        };
        let exprs = matcher_to_exprs(&m);
        assert_eq!(exprs.len(), 7);
    }

    #[test]
    fn translation_target_port_is_carried_in_nat_rule() {
        // Ensure NatRule with a port rewrite still maps to the address expr
        // (port rewrite itself is a Phase 2 batch-builder concern).
        let mut nat = NatRule::snat("192.0.2.1");
        nat.to = TranslationTarget {
            address: Some("192.0.2.1".into()),
            port: Some(8080),
        };
        let r = rule(Matcher::default(), Action::Nat(nat));
        let exprs = nat_rule_to_nft(&r).unwrap();
        assert_eq!(
            exprs,
            vec![NftExpr::Snat {
                address: Some("192.0.2.1".into())
            }]
        );
    }
}
