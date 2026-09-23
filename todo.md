# tpt-netctl — Task Checklist

**Project:** TPT Solutions — Backend-independent dataplane control (nftables/eBPF)
**License:** MIT OR Apache-2.0
**MSRV:** Rust 1.82
**Spec:** [spec.txt](spec.txt)

**Scope note:** This checklist covers Phase 1 of the spec's phased approach —
`NftablesBackend` only (filter + NAT + basic counters). `EbpfBackend` is not
broken into tasks yet; the spec requires validating the acceleration thesis
with real measurements before committing engineering time to it (see
Follow-ups below).

**Dependency note:** `portcullis-rules` (from `tpt-portcullis`) and
`tpt-fathom`'s counter/event shape have no code yet — `tpt-portcullis` is
spec-only, `tpt-fathom` doesn't exist as a repo. `tpt-linux-hw` (for interface
discovery) is a real repo (`github.com/tpt-solutions/tpt-linux-hw`) but is
also still spec+todo only, no code. This workspace defines **local
placeholder types** for all three, each marked `// TODO(upstream): ...`, so
Phase 1 work isn't blocked on other unstarted repos. Swapping to the real
upstream crates is tracked under Follow-ups.

---

## Phase 0 — Workspace Bootstrap

- [ ] Create root `Cargo.toml` with `[workspace]` and `[workspace.package]` shared metadata
  - `authors = ["TPT Solutions"]`
  - `license = "MIT OR Apache-2.0"`
  - `edition = "2021"`
  - `rust-version = "1.82"`
- [ ] Add `rust-toolchain.toml` pinning `stable` channel
- [ ] Add `LICENSE-MIT`
- [ ] Add `LICENSE-APACHE`
- [ ] Add root `README.md` with crate overview table and license badges
- [ ] Add `.gitignore` for Rust projects
- [ ] Add `deny.toml` (cargo-deny) for license and duplicate-dependency checks
- [ ] Add `.github/workflows/ci.yml`
  - Linux-only runner (`ubuntu-latest`)
  - Matrix: Rust `stable` + Rust `1.82`
  - Steps: `cargo build`, `cargo test`, `cargo clippy -- -D warnings`, `cargo doc --no-deps`
- [ ] `git init` and first commit

---

## Phase 1 — Core Types & Trait (`tpt-netctl-core`)

- [ ] Scaffold crate (`crates/tpt-netctl-core/Cargo.toml`, `src/lib.rs`)
- [ ] Define `DataplaneBackend` trait (`validate`, `apply`, `read_state`, `counters`, `interfaces`)
- [ ] Define `RuleId`, `ValidationReport`, `ApplyReport`, `DataplaneState` types
- [ ] Define distinct error type(s) — not generic `io::Error` (partial-failure/atomicity errors need to be distinguishable from plain I/O errors)
- [ ] **Placeholder ruleset types** (`Ruleset`, `RulesetDiff`, `Chain`, `Rule`, `Matcher`, `Action`, `Policy`) — shape these directly from `portcullis-rules`' sketch in `tpt-portcullis/spec.txt` (§ Core types) so the eventual swap is a type-for-type replace
  - [ ] Mark each with `// TODO(upstream): replace with portcullis-rules::*`
- [ ] **Placeholder `Counters`** type (packets, bytes, rule_id)
  - [ ] Mark with `// TODO(upstream): align with tpt-fathom's event/counter shape once that repo exists and has been read directly`
- [ ] **Placeholder `InterfaceInfo`** type (name, index, MAC, MTU, admin state, oper state — minimum viable shape for future DHCP/routing integration per spec's open question)
  - [ ] Mark with `// TODO(upstream): replace with tpt-linux-hw's interface enumerator once it has published code (github.com/tpt-solutions/tpt-linux-hw)`
- [ ] Unit tests for placeholder type (de)serialization (serde round-trip)
- [ ] rustdoc for all public types/trait methods, including the placeholder/TODO(upstream) rationale

---

## Phase 2 — NftablesBackend (`tpt-netctl-nftables`)

- [ ] Scaffold crate (`crates/tpt-netctl-nftables/Cargo.toml`, `src/lib.rs`), depend on `tpt-netctl-core`
- [ ] Add `rtnetlink` (or equivalent) dependency; document why in a short ADR comment if an alternative to `rtnetlink` is chosen
- [ ] Netlink transaction/session plumbing (connect, batch, commit)
- [ ] `validate()` — diff `RulesetDiff` against live nftables state, report what *would* change, **no mutation**
- [ ] `apply()` — atomic commit via nftables' native transaction support
  - [ ] Explicit test: forced partial-failure injection leaves dataplane state unchanged (atomicity requirement from spec)
- [ ] `read_state()` — read back currently-installed filter/NAT/interface state
- [ ] `counters()` — per-rule packet/byte counters
- [ ] `interfaces()` — using the Phase 1 placeholder `InterfaceInfo` enumeration for now
- [ ] Filter-rule translation (`Matcher`/`Action` → nftables expressions)
- [ ] NAT-rule translation
- [ ] Rate-limit/shaping primitive translation (basic — not full traffic-shaping parity)
- [ ] Unit tests against mocked netlink responses where feasible
- [ ] rustdoc — privilege level: `CAP_NET_ADMIN` (document per-function, not just at crate level, per portfolio convention)

---

## Phase 3 — Testing & CI Hardening

- [ ] Feature-gated integration tests requiring root/`CAP_NET_ADMIN` (`#[cfg(target_os = "linux")]`), run on Linux CI runner
- [ ] Atomicity/rollback test: forced partial-failure mid-`apply()`, assert dataplane state is unchanged
- [ ] Dry-run correctness test: `validate()`'s reported diff matches what a subsequent `apply()` actually does
- [ ] `read_state()` round-trip test: apply → read_state → diff against submitted ruleset is empty
- [ ] CI: run privileged integration tests in an isolated network namespace, not the CI host's real network stack

---

## Phase 4 — Docs & Polish

- [ ] Fill rustdoc for all public APIs across all crates
- [ ] Add `#[doc = include_str!("../README.md")]` crate-level doc to each `lib.rs`
- [ ] Configure `[package.metadata.docs.rs]` in each `Cargo.toml` (features, targets)
- [ ] Add `CONTRIBUTING.md`
- [ ] Add `CHANGELOG.md` (initial entry: `0.1.0-alpha`)
- [ ] Verify `cargo doc --no-deps --all-features` passes cleanly with zero warnings in CI
- [ ] Verify `cargo clippy --all-targets --all-features -- -D warnings` passes cleanly
- [ ] Update root `README.md` with final usage examples and status badges

---

## Follow-ups / Deferred

Not broken into detailed tasks yet — revisit once their preconditions are met.

- [ ] Swap placeholder `Ruleset`/`RulesetDiff`/`Chain`/`Rule`/`Matcher`/`Action`/`Policy` for real `portcullis-rules` types once `tpt-portcullis` has code
- [ ] Swap placeholder `Counters` for `tpt-fathom`'s real event/counter shape once that repo exists and has been read directly
- [ ] Swap placeholder interface enumeration for `tpt-linux-hw`'s enumerator — pin as a git dependency on `github.com/tpt-solutions/tpt-linux-hw` once it has published code
- [ ] Scaffold `crates/tpt-netctl-ebpf` as an empty/stub crate only (no implementation) — keep it clearly out of Phase 1
- [ ] Measure real hot-path workload needs (e.g. line-rate filtering under DDoS load) before scoping `EbpfBackend` in detail — per spec's phased approach step 2, same "validate before build" discipline as `tpt-strata`/`tpt-bedrock`
- [ ] Resolve spec's open question: does current Rust netlink tooling (`nftnl`-style) cover everything needed, or are there gaps requiring raw netlink message construction?
- [ ] Optional: `crates/tpt-netctl-cli` for manual apply/dry-run inspection during development (not a product surface — `tpt-portcullis` owns rule authoring/UI)
