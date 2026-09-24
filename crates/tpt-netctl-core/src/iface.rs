//! Interface enumeration placeholder.
//!
//! TODO(upstream): replace with `tpt-linux-hw`'s interface enumerator once
//! it has published code (`github.com/tpt-solutions/tpt-linux-hw`).

use serde::{Deserialize, Serialize};

/// Administrative (configured) state of a network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminState {
    /// Interface is administratively up.
    Up,
    /// Interface is administratively down.
    Down,
}

/// Operational (link) state of a network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperState {
    /// Link is up and passing traffic.
    Up,
    /// Link is down.
    Down,
    /// Link state is unknown (e.g. device removed mid-read).
    Unknown,
    /// Link is dormant (present but not usable, e.g. no carrier).
    Dormant,
}

/// Minimum-viable interface info for future DHCP/routing integration.
///
/// Shape chosen now so adding DHCP later isn't a breaking change — see the
/// spec's open question on `InterfaceInfo` scope.
///
/// TODO(upstream): replace with `tpt-linux-hw`'s interface enumerator once
/// it has published code (`github.com/tpt-solutions/tpt-linux-hw`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceInfo {
    /// Kernel interface name (e.g. `eth0`).
    pub name: String,
    /// Kernel interface index (`ifindex`).
    pub index: u32,
    /// Hardware (MAC) address, if the interface has one.
    pub mac: Option<[u8; 6]>,
    /// Maximum transmission unit in bytes.
    pub mtu: u32,
    /// Administrative state.
    pub admin_state: AdminState,
    /// Operational (link) state.
    pub oper_state: OperState,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_round_trip() {
        let iface = InterfaceInfo {
            name: "eth0".into(),
            index: 2,
            mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            mtu: 1500,
            admin_state: AdminState::Up,
            oper_state: OperState::Up,
        };
        let json = serde_json::to_string(&iface).unwrap();
        let back: InterfaceInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(iface, back);
    }

    #[test]
    fn serde_round_trip_no_mac() {
        let iface = InterfaceInfo {
            name: "lo".into(),
            index: 1,
            mac: None,
            mtu: 65536,
            admin_state: AdminState::Up,
            oper_state: OperState::Up,
        };
        let json = serde_json::to_string(&iface).unwrap();
        let back: InterfaceInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(iface, back);
    }
}
