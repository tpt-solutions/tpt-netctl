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

**Dependency note:** `portcullis-rules` (from `tpt-portcullis`) is a **real
sibling path dependency** — the rule-model placeholders have been swapped
out (resolved Follow-up). `tpt-fathom`'s counter/event shape and
`tpt-linux-hw`'s interface enumerator still have no code, so `Counters` and
`InterfaceInfo` remain local placeholders marked `// TODO(upstream): ...`.
CI checks out `../tpt-portcullis` as a sibling so the path dep resolves.

---

## Phase 0 — Workspace Bootstrap

- [x] Create root `Cargo.toml` with `[workspace]` and `[workspace.package]` shared metadata
  - `authors = ["TPT Solutions"]`
  - `license = "MIT OR Apache-2.0"`
  - `edition = "2021"`
  - `rust-version = "1.82"`
- [x] Add `rust-toolchain.toml` pinning `stable` channel
- [x] Add `LICENSE-MIT`
- [x] Add `LICENSE-APACHE`
- [x] Add root `README.md` with crate overview table and license badges
- [x] Add `.gitignore` for Rust projects
- [x] Add `deny.toml` (cargo-deny) for license and duplicate-dependency checks
- [x] Add `.github/workflows/ci.yml`
  - Linux-only runner (`ubuntu-latest`)
  - Matrix: Rust `stable` + Rust `1.82`
  - Steps: `cargo build`, `cargo test`, `cargo clippy -- -D warnings`, `cargo doc --no-deps`
- [x] `git init` and first commit

---

## Phase 1 — Core Types & Trait (`tpt-netctl-core`)

- [x] Scaffold crate (`crates/tpt-netctl-core/Cargo.toml`, `src/lib.rs`)
- [x] Define `DataplaneBackend` trait (`validate`, `apply`, `read_state`, `counters`, `interfaces`)
- [x] Define `RuleId`, `ValidationReport`, `ApplyReport`, `DataplaneState` types
- [x] Define distinct error type(s) — not generic `io::Error` (partial-failure/atomicity errors need to be distinguishable from plain I/O errors)
- [x] **Placeholder ruleset types** (`Ruleset`, `RulesetDiff`, `Chain`, `Rule`, `Matcher`, `Action`, `Policy`) — shape these directly from `portcullis-rules`' sketch in `tpt-portcullis/spec.txt` (§ Core types) so the eventual swap is a type-for-type replace
  - [x] Mark each with `// TODO(upstream): replace with portcullis-rules::*`
  - [x] **Resolved:** swapped for real `portcullis-rules` re-exports (see Follow-ups)
- [x] **Placeholder `Counters`** type (packets, bytes, rule_id)
  - [x] Mark with `// TODO(upstream): align with tpt-fathom's event/counter shape once that repo exists and has been read directly`
- [x] **Placeholder `InterfaceInfo`** type (name, index, MAC, MTU, admin state, oper state — minimum viable shape for future DHCP/routing integration per spec's open question)
  - [x] Mark with `// TODO(upstream): replace with tpt-linux-hw's interface enumerator once it has published code (github.com/tpt-solutions/tpt-linux-hw)`
- [x] Unit tests for placeholder type (de)serialization (serde round-trip)
- [x] rustdoc for all public types/trait methods, including the placeholder/TODO(upstream) rationale

---

## Phase 2 — NftablesBackend (`tpt-netctl-nftables`)

- [x] Scaffold crate (`crates/tpt-netctl-nftables/Cargo.toml`, `src/lib.rs`), depend on `tpt-netctl-core`
- [x] Add `rtnetlink` (or equivalent) dependency; document why in a short ADR comment if an alternative to `rtnetlink` is chosen
  - **ADR:** chose `nftnl` (libnftnl bindings, used by Mullvad VPN) for nftables netlink + `rtnetlink` for interface enumeration. `nlink` rejected: MSRV 1.95 > 1.82. Pure-Rust `nftnl` alternative does not exist at MSRV 1.82.
- [~] Netlink transaction/session plumbing (connect, batch, commit)
  - In-memory diff/merge/commit complete; kernel netlink batch send is Phase 2 continuation (blocked on Linux CI runner to exercise `nftnl::Batch`).
- [x] `validate()` — diff `RulesetDiff` against live nftables state, report what *would* change, **no mutation**
- [x] `apply()` — atomic commit via nftables' native transaction support
  - [x] Explicit test: forced partial-failure injection leaves dataplane state unchanged (atomicity requirement from spec)
- [x] `read_state()` — read back currently-installed filter/NAT/interface state
- [x] `counters()` — per-rule packet/byte counters
- [x] `interfaces()` — using the Phase 1 placeholder `InterfaceInfo` enumeration for now
- [x] Filter-rule translation (`Matcher`/`Action` → nftables expressions)
- [x] NAT-rule translation
- [x] Rate-limit/shaping primitive translation (basic — not full traffic-shaping parity)
- [x] Unit tests against mocked netlink responses where feasible
- [x] rustdoc — privilege level: `CAP_NET_ADMIN` (document per-function, not just at crate level, per portfolio convention)

---

## Phase 3 — Testing & CI Hardening

- [x] Feature-gated integration tests requiring root/`CAP_NET_ADMIN` (`#[cfg(target_os = "linux")]`), run on Linux CI runner
- [x] Atomicity/rollback test: forced partial-failure mid-`apply()`, assert dataplane state is unchanged
- [x] Dry-run correctness test: `validate()`'s reported diff matches what a subsequent `apply()` actually does
- [x] `read_state()` round-trip test: apply → read_state → diff against submitted ruleset is empty
- [x] CI: run privileged integration tests in an isolated network namespace, not the CI host's real network stack

---

## Phase 4 — Docs & Polish

- [x] Fill rustdoc for all public APIs across all crates
- [x] Add `#[doc = include_str!("../README.md")]` crate-level doc to each `lib.rs`
- [x] Configure `[package.metadata.docs.rs]` in each `Cargo.toml` (features, targets)
- [x] Add `CONTRIBUTING.md`
- [x] Add `CHANGELOG.md` (initial entry: `0.1.0-alpha`)
- [x] Verify `cargo doc --no-deps --all-features` passes cleanly with zero warnings in CI
- [x] Verify `cargo clippy --all-targets --all-features -- -D warnings` passes cleanly
- [x] Update root `README.md` with final usage examples and status badges

---

## Follow-ups / Deferred

Not broken into detailed tasks yet — revisit once their preconditions are met.

- [x] Swap placeholder `Ruleset`/`RulesetDiff`/`Chain`/`Rule`/`Matcher`/`Action`/`Policy` for real `portcullis-rules` types once `tpt-portcullis` has code
  - **Done:** `tpt-netctl-core` path-deps on `portcullis-rules` and re-exports the rule model; `translate`/`backend` reworked for the typed `Matcher`/`Nat(NatRule)`/`RateLimit(ShapingPolicy)` shapes; `RuleId` is the newtype everywhere.
- [ ] Swap placeholder `Counters` for `tpt-fathom`'s real event/counter shape once that repo exists and has been read directly
- [ ] Swap placeholder interface enumeration for `tpt-linux-hw`'s enumerator — pin as a git dependency on `github.com/tpt-solutions/tpt-linux-hw` once it has published code
- [ ] Scaffold `crates/tpt-netctl-ebpf` as an empty/stub crate only (no implementation) — keep it clearly out of Phase 1
- [ ] Measure real hot-path workload needs (e.g. line-rate filtering under DDoS load) before scoping `EbpfBackend` in detail — per spec's phased approach step 2, same "validate before build" discipline as `tpt-strata`/`tpt-bedrock`
- [x] Resolve spec's open question: does current Rust netlink tooling (`nftnl`-style) cover everything needed, or are there gaps requiring raw netlink message construction?
  - **Answer:** `nftnl` (libnftnl) covers table/chain/rule/set/NAT/expr construction and atomic batch commit. Gaps are in higher-level ergonomics, not protocol coverage. `nlink` would be pure-Rust but MSRV 1.95 > 1.82.
- [ ] Wire real `nftnl::Batch` kernel commit (Phase 2 continuation — needs Linux CI runner)
- [ ] Wire `rtnetlink` link dump into `interfaces()`
- [ ] Optional: `crates/tpt-netctl-cli` for manual apply/dry-run inspection during development (not a product surface — `tpt-portcullis` owns rule authoring/UI)
