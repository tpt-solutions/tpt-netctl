# Contributing to tpt-netctl

Thanks for your interest in contributing!

## Development setup

- Rust 1.82+ (see `rust-toolchain.toml`)
- Linux for full integration tests (nftables/netlink); unit tests run
  anywhere.

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo doc --workspace --no-deps
```

## Privileged integration tests

Integration tests that touch the kernel dataplane are feature-gated and
`#[ignore]`d by default:

```sh
# Requires root / CAP_NET_ADMIN, Linux only.
sudo cargo test -p tpt-netctl-nftables --features integration -- --ignored
```

CI runs these inside an isolated network namespace (`unshare --net`) so
the host network stack is never modified.

## Code style

- `#![deny(missing_docs)]` on every crate — document all public items.
- Per-function privilege docs: every method that needs `CAP_NET_ADMIN`
  says so in its own rustdoc, not just at crate level.
- `TODO(upstream)` markers on remaining placeholder types (`Counters`,
  `InterfaceInfo`) — do not remove until the corresponding Follow-up in
  `todo.md` is completed. The rule-model placeholders have already been
  swapped for `portcullis-rules` re-exports.
- Run `cargo fmt` before committing.

## Commit messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):
`feat:`, `fix:`, `docs:`, `test:`, `chore:`, etc.

## Pull requests

1. Ensure `cargo test`, `cargo clippy -- -D warnings`, and `cargo doc`
   all pass.
2. Update `todo.md` if you complete a checklist item.
3. Update `CHANGELOG.md` for user-visible changes.

## License

By contributing, you agree that your contributions will be licensed
under either MIT OR Apache-2.0, at the option of the recipient.
