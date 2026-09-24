//! Rule translation: `Matcher`/`Action` → nftables expressions.
//!
//! This module produces an intermediate [`NftExpr`] representation that
//! maps 1:1 onto libnftnl expression types. The actual serialization to
//! netlink attributes happens in the (Phase 2 continuation) batch builder.
//!
//! # Privilege
//!
//! Translation itself is pure and requires no privilege. Sending the
//! resulting batch to the kernel requires `CAP_NET_ADMIN`.

use tpt_netctl_core::{Action, Matcher, NetctlError, Rule};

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

/// Translate a NAT rule (snat/dnat) into [`NftExpr`]s.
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
        Action::Snat { address } => exprs.push(NftExpr::Snat {
            address: address.clone(),
        }),
        Action::Dnat { address } => exprs.push(NftExpr::Dnat {
            address: address.clone(),
        }),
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
        Action::RateLimit { rate, burst } => exprs.push(NftExpr::Limit {
            rate: *rate,
            burst: *burst,
        }),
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

/// Convert a [`Matcher`] into the corresponding [`NftExpr`]s (AND-ed).
fn matcher_to_exprs(m: &Matcher) -> Vec<NftExpr> {
    let mut exprs = Vec::new();
    if let Some(iface) = &m.in_interface {
        exprs.push(NftExpr::Interface {
            is_input: true,
            name: iface.clone(),
        });
    }
    if let Some(iface) = &m.out_interface {
        exprs.push(NftExpr::Interface {
            is_input: false,
            name: iface.clone(),
        });
    }
    if let Some(proto) = &m.protocol {
        exprs.push(NftExpr::Protocol {
            name: proto.clone(),
        });
    }
    if let Some(addr) = &m.src_addr {
        exprs.push(NftExpr::SrcAddr { addr: addr.clone() });
    }
    if let Some(addr) = &m.dst_addr {
        exprs.push(NftExpr::DstAddr { addr: addr.clone() });
    }
    if let Some(port) = &m.src_port {
        exprs.push(NftExpr::SrcPort { port: port.clone() });
    }
    if let Some(port) = &m.dst_port {
        exprs.push(NftExpr::DstPort { port: port.clone() });
    }
    exprs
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
        Action::Snat { .. } | Action::Dnat { .. } | Action::RateLimit { .. } => NftExpr::Continue,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tpt_netctl_core::Matcher;

    fn rule(matcher: Matcher, action: Action) -> Rule {
        Rule {
            id: 1,
            description: None,
            matcher,
            action,
        }
    }

    #[test]
    fn filter_accept_with_full_matcher() {
        let m = Matcher {
            in_interface: Some("eth0".into()),
            out_interface: None,
            protocol: Some("tcp".into()),
            src_addr: Some("10.0.0.0/8".into()),
            dst_addr: None,
            src_port: None,
            dst_port: Some("443".into()),
        };
        let exprs = filter_rule_to_nft(&rule(m, Action::Accept)).unwrap();
        assert_eq!(
            exprs,
            vec![
                NftExpr::Interface {
                    is_input: true,
                    name: "eth0".into()
                },
                NftExpr::Protocol {
                    name: "tcp".into()
                },
                NftExpr::SrcAddr {
                    addr: "10.0.0.0/8".into()
                },
                NftExpr::DstPort {
                    port: "443".into()
                },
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
        let exprs =
            filter_rule_to_nft(&rule(Matcher::default(), Action::Jump("log_chain".into())))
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
            Action::Snat {
                address: Some("203.0.113.1".into()),
            },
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
        let r = rule(Matcher::default(), Action::Snat { address: None });
        let exprs = nat_rule_to_nft(&r).unwrap();
        assert_eq!(
            exprs,
            vec![NftExpr::Snat { address: None }]
        );
    }

    #[test]
    fn nat_dnat() {
        let r = rule(
            Matcher::default(),
            Action::Dnat {
                address: "10.0.0.2".into(),
            },
        );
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
                protocol: Some("udp".into()),
                ..Default::default()
            },
            Action::RateLimit {
                rate: 100,
                burst: 50,
            },
        );
        let exprs = ratelimit_rule_to_nft(&r).unwrap();
        assert_eq!(
            exprs,
            vec![
                NftExpr::Protocol {
                    name: "udp".into()
                },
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
            in_interface: Some("eth0".into()),
            out_interface: Some("eth1".into()),
            protocol: Some("tcp".into()),
            src_addr: Some("192.168.1.1".into()),
            dst_addr: Some("10.1.1.1".into()),
            src_port: Some("1024-65535".into()),
            dst_port: Some("22".into()),
        };
        let exprs = matcher_to_exprs(&m);
        assert_eq!(exprs.len(), 7);
    }
}
