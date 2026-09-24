# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-alpha] — Unreleased

Initial alpha release.

### Added

- `tpt-netctl-core`: `DataplaneBackend` trait and shared types
  (`Ruleset`, `RulesetDiff`, `Chain`, `Rule`, `Matcher`, `Action`,
  `Policy`, `Counters`, `InterfaceInfo`, `ValidationReport`,
  `ApplyReport`, `DataplaneState`, `NetctlError`).
- Placeholder types for upstream dependencies (`portcullis-rules`,
  `tpt-fathom`, `tpt-linux-hw`) marked `TODO(upstream)`.
- `tpt-netctl-nftables`: `NftablesBackend` scaffold with in-memory
  diff/apply/read_state/counters, filter/NAT/rate-limit translation
  to intermediate `NftExpr`s, and feature-gated privileged integration
  tests.
- Workspace bootstrap: CI (stable + MSRV 1.82), cargo-deny, dual
  MIT/Apache-2.0 licensing, rustdoc.

### Known limitations

- Real netlink batch commit not yet wired (Phase 2 continuation) —
  `apply()` currently commits to tracked in-memory state so diff/merge
  logic is fully exercised; kernel I/O lands with the nftnl batch
  builder.
- `interfaces()` returns an empty list pending `rtnetlink` link-dump
  integration.
- `EbpfBackend` intentionally out of scope until the spec's
  measurement-gated Phase 2 is validated.
