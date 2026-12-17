//! The addresses of the PC's tunnel interfaces: a VPN's TUN (Wintun, sing-tun, WireGuard) or an IP tunnel.
//! A packet from or to one of them is a tunnel's inner leg; its traffic leaves again by the uplink.

use std::net::IpAddr;

/// Every unicast address on an interface of a tunnel type (`uplink::WINDOWS_TUNNELS`), up or not, without
/// link-local, loopback and IPv4-mapped ones. Windows only: elsewhere none.
#[cfg(windows)]
pub fn addresses() -> Vec<IpAddr> {
    use crate::uplink::WINDOWS_TUNNELS;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfEntry2, GetUnicastIpAddressTable, MIB_IF_ROW2,
        MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    let mut kinds: HashMap<u32, Option<u32>> = HashMap::new();
    let mut found = Vec::new();
    // SAFETY: the table is freed below; rows are read within NumEntries, each by its own family.
    unsafe {
        if GetUnicastIpAddressTable(AF_UNSPEC, &mut table) != NO_ERROR || table.is_null() {
            return found;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            let kind = *kinds.entry(row.InterfaceIndex).or_insert_with(|| {
                let mut iface = MIB_IF_ROW2 {
                    InterfaceIndex: row.InterfaceIndex,
                    ..Default::default()
                };
                (GetIfEntry2(&mut iface) == NO_ERROR).then_some(iface.Type)
            });
            if !kind.is_some_and(|kind| WINDOWS_TUNNELS.contains(&kind)) {
                continue;
            }
            let ip = match row.Address.si_family {
                AF_INET => IpAddr::V4(Ipv4Addr::from(
                    row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                )),
                AF_INET6 => IpAddr::V6(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte)),
                _ => continue,
            };
            let odd = match ip {
                IpAddr::V4(v4) => v4.is_link_local() || v4.is_loopback() || v4.is_unspecified(),
                IpAddr::V6(v6) => {
                    v6.is_unicast_link_local()
                        || v6.is_loopback()
                        || v6.is_unspecified()
                        || v6.to_ipv4_mapped().is_some()
                }
            };
            if !odd && !found.contains(&ip) {
                found.push(ip);
            }
        }
        FreeMibTable(table.cast());
    }
    found
}

#[cfg(not(windows))]
pub fn addresses() -> Vec<IpAddr> {
    Vec::new()
}
