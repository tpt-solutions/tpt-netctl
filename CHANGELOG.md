# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-alpha] — Unreleased

Initial alpha release.

### Added

- `tpt-netctl-core`: `DataplaneBackend` trait and shared types
  (`Counters`, `InterfaceInfo`, `ValidationReport`, `ApplyReport`,
  `DataplaneState`, `NetctlError`).
- `tpt-netctl-nftables`: `NftablesBackend` scaffold with in-memory
  diff/apply/read_state/counters, filter/NAT/rate-limit translation
  to intermediate `NftExpr`s, and feature-gated privileged integration
  tests.
- Workspace bootstrap: CI (stable + MSRV 1.82), cargo-deny, dual
  MIT/Apache-2.0 licensing, rustdoc.

### Changed

- **Breaking (0.1.0-alpha):** rule-model types (`Ruleset`, `Chain`,
  `Rule`, `Matcher`, `Action`, `Policy`, `RuleId`, `RulesetDiff`) are
  now re-exported from `portcullis-rules` (sibling path dep) instead of
  local placeholders. Consequences:
  - `Matcher` fields are typed enums (`Protocol`, `AddressMatcher`,
    `PortMatcher`, `InterfaceMatcher`), not `Option<String>`.
  - `Rule` gains `priority: u32`; `Chain` field renamed `policy` →
    `default_policy`; `Ruleset` gains `version: u64`.
  - `Action::Snat`/`Dnat`/`RateLimit{rate,burst}` replaced by
    `Action::Nat(NatRule)` / `Action::RateLimit(ShapingPolicy)`;
    `Jump`/`Continue` retained.
  - `RuleId` is a transparent `u64` newtype (not a bare alias);
    `NetctlError::UnknownRule` now carries `RuleId`.

### Known limitations

- Real netlink batch commit not yet wired (Phase 2 continuation) —
  `apply()` currently commits to tracked in-memory state so diff/merge
  logic is fully exercised; kernel I/O lands with the nftnl batch
  builder.
- `interfaces()` returns an empty list pending `rtnetlink` link-dump
  integration.
- `EbpfBackend` intentionally out of scope until the spec's
  measurement-gated Phase 2 is validated.
