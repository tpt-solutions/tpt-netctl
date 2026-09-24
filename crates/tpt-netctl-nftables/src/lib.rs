//! # tpt-netctl-nftables
//!
//! [`NftablesBackend`] — a netlink-based implementation of
//! [`DataplaneBackend`](tpt_netctl_core::DataplaneBackend) over Linux
//! nftables.
//!
//! # Privilege
//!
//! Every public method that touches the kernel dataplane requires
//! `CAP_NET_ADMIN`. This is documented per-method, not just at crate level.
//!
//! # License
//!
//! MIT OR Apache-2.0

#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![warn(rust_2018_idioms)]

mod backend;
mod translate;

pub use backend::NftablesBackend;
