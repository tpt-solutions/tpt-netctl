# tpt-netctl-nftables

`NftablesBackend` — a netlink-based implementation of
[`DataplaneBackend`](https://docs.rs/tpt-netctl-core) over Linux nftables.

Part of the [`tpt-netctl`](https://github.com/tpt-solutions/tpt-netctl)
workspace.

## Privilege

All kernel-touching methods require `CAP_NET_ADMIN`.

## License

MIT OR Apache-2.0.
