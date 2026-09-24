# tpt-netctl-core

Backend-independent dataplane control — the `DataplaneBackend` trait and
shared types for the [`tpt-netctl`](https://github.com/tpt-solutions/tpt-netctl)
workspace.

## Rule model

`Ruleset` / `Chain` / `Rule` / `Matcher` / `Action` / `Policy` / `RuleId` /
`RulesetDiff` are re-exported from
[`portcullis-rules`](https://github.com/TPT-Solutions/tpt-portcullis) —
this crate no longer carries local placeholders for them.

## License

MIT OR Apache-2.0.
