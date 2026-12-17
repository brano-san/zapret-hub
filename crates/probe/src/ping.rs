//! ICMP echo, like `System.Net.NetworkInformation.Ping.Send(host, 1000)` in `test zapret.ps1`.
//!
//! The echo leaves by the PC's own uplink (`uplink`), not by the route the system picks: a VPN in TUN mode
//! (sing-box, Throne, WireGuard) takes the system's route and may answer the echo itself, in 0 ms.

use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};

/// Round-trip time in ms; `None` on timeout, error, or a name that does not resolve.
pub fn ping(host: &str, timeout_ms: u32) -> Option<u32> {
    let ip = (host, 0)
        .to_socket_addrs()
        .ok()?
        .find_map(|addr| match addr {
            SocketAddr::V4(v4) => Some(*v4.ip()),
            SocketAddr::V6(_) => None,
        })?;
    echo(ip, timeout_ms)
}

/// A default route (`0.0.0.0/0`) of the system's main table, as `uplink` weighs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute<I> {
    /// The interface: its index on Windows, its name on Linux.
    pub iface: I,
    /// The interface's type: `IF_TYPE_*` on Windows, `ARPHRD_*` (`/sys/class/net/<name>/type`) on Linux.
    pub kind: u32,
    pub up: bool,
    /// Route metric plus interface metric: the lower wins, as the system decides.
    pub metric: u32,
}

/// Windows interface types of tunnels: proprietary virtual (53: Wintun, sing-tun, WireGuard, most VPN TUNs) and
/// IP tunnels (131: 6to4, Teredo, IP-HTTPS).
pub const WINDOWS_TUNNELS: [u32; 2] = [53, 131];

/// Linux interface types of tunnels: none (65534: tun, WireGuard), IPIP (768), IPv6-in-IPv6 (769), SIT (776),
/// GRE (778), GRE over IPv6 (823).
pub const LINUX_TUNNELS: [u32; 6] = [65534, 768, 769, 776, 778, 823];

/// The PC's own uplink: of the default routes on interfaces that are up and are not tunnels (`tunnels`), the one
/// with the lowest metric. A network card, Wi-Fi, PPPoE or a USB modem; never a VPN's TUN, whatever the VPN
/// client and its addresses. `None` when there is none: the echo then takes the system's route.
pub fn uplink<I: Clone>(routes: &[DefaultRoute<I>], tunnels: &[u32]) -> Option<I> {
    routes
        .iter()
        .filter(|route| route.up && !tunnels.contains(&route.kind))
        .min_by_key(|route| route.metric)
        .map(|route| route.iface.clone())
}

/// The default routes of `/proc/net/route` (Linux, main table): interface names and metrics, without their types.
pub fn linux_default_routes(proc_net_route: &str) -> Vec<(String, u32)> {
    const RTF_UP: u32 = 0x1;
    proc_net_route
        .lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
            let flags = u32::from_str_radix(cols.get(3)?, 16).ok()?;
            let default = cols.get(1)? == &"00000000" && cols.get(7)? == &"00000000";
            (default && flags & RTF_UP != 0)
                .then(|| Some((cols[0].to_owned(), cols.get(6)?.parse().ok()?)))?
        })
        .collect()
}

#[cfg(windows)]
fn echo(ip: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex,
    };
    let source = if ip.is_loopback() {
        None
    } else {
        windows_uplink::source()
    };
    let data = [0x61u8; 32];
    let mut reply = vec![0u8; size_of::<ICMP_ECHO_REPLY>() + data.len() + 8];
    // SAFETY: the handle is closed below; both buffers outlive the call and their sizes are passed. No event and
    // no APC routine: the call is synchronous.
    unsafe {
        let handle = IcmpCreateFile().ok()?;
        let count = IcmpSendEcho2Ex(
            handle,
            None,
            None,
            None,
            // 0: the system picks the source, and with it the route.
            source.map_or(0, |src| u32::from_ne_bytes(src.octets())),
            u32::from_ne_bytes(ip.octets()),
            data.as_ptr().cast(),
            data.len() as u16,
            None,
            reply.as_mut_ptr().cast(),
            reply.len() as u32,
            timeout_ms,
        );
        let _ = IcmpCloseHandle(handle);
        if count == 0 {
            return None;
        }
        let echo = std::ptr::read_unaligned(reply.as_ptr().cast::<ICMP_ECHO_REPLY>());
        (echo.Status == 0).then_some(echo.RoundTripTime)
    }
}

#[cfg(windows)]
mod windows_uplink {
    use super::{DefaultRoute, WINDOWS_TUNNELS, uplink};
    use std::net::Ipv4Addr;
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
        GetUnicastIpAddressTable, MIB_IF_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
        MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, IpDadStatePreferred};

    /// The IPv4 address of the uplink (`uplink`) to send from; with Windows' strong host model the echo then
    /// leaves by that interface's own routes. `None`: no uplink or no usable address on it.
    pub fn source() -> Option<Ipv4Addr> {
        let iface = uplink(&default_routes(), &WINDOWS_TUNNELS)?;
        let source = address(iface);
        log::debug!("ping: uplink interface {iface}, source {source:?}");
        source
    }

    fn default_routes() -> Vec<DefaultRoute<u32>> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: the table is freed below; rows are read within NumEntries.
        unsafe {
            if GetIpForwardTable2(AF_INET, &mut table) != NO_ERROR || table.is_null() {
                return Vec::new();
            }
            let rows =
                std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            let routes = rows
                .iter()
                .filter(|row| row.DestinationPrefix.PrefixLength == 0)
                .filter_map(|row| {
                    let mut iface = MIB_IF_ROW2 {
                        InterfaceIndex: row.InterfaceIndex,
                        ..Default::default()
                    };
                    if GetIfEntry2(&mut iface) != NO_ERROR {
                        return None;
                    }
                    let mut ip = MIB_IPINTERFACE_ROW {
                        Family: AF_INET,
                        InterfaceIndex: row.InterfaceIndex,
                        ..Default::default()
                    };
                    let if_metric = if GetIpInterfaceEntry(&mut ip) == NO_ERROR {
                        ip.Metric
                    } else {
                        0
                    };
                    Some(DefaultRoute {
                        iface: row.InterfaceIndex,
                        kind: iface.Type,
                        up: iface.OperStatus == IfOperStatusUp,
                        metric: row.Metric.saturating_add(if_metric),
                    })
                })
                .collect();
            FreeMibTable(table.cast());
            routes
        }
    }

    /// A preferred, non-link-local IPv4 address of the interface.
    fn address(iface: u32) -> Option<Ipv4Addr> {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        // SAFETY: the table is freed below; rows are read within NumEntries; AF_INET rows hold IPv4 addresses.
        unsafe {
            if GetUnicastIpAddressTable(AF_INET, &mut table) != NO_ERROR || table.is_null() {
                return None;
            }
            let rows =
                std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            let found = rows
                .iter()
                .filter(|row| {
                    row.InterfaceIndex == iface
                        && row.DadState == IpDadStatePreferred
                        && !row.SkipAsSource
                })
                .map(|row| Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))
                .find(|ip| !ip.is_link_local());
            FreeMibTable(table.cast());
            found
        }
    }
}

/// The system `ping` does the ICMP work: raw sockets need privileges it already has.
#[cfg(not(windows))]
fn echo(ip: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
    use std::process::Command;
    use std::time::Duration;
    // `-W` takes whole seconds only.
    let timeout_s = timeout_ms.div_ceil(1000).max(1);
    let mut cmd = Command::new("ping");
    cmd.args(["-c", "1", "-W", &timeout_s.to_string(), "-n"]);
    // `-I <name>` binds the echo to the uplink: a VPN's policy routes (sing-box, wg-quick) then find no route.
    if !ip.is_loopback()
        && let Some(iface) = linux_uplink()
    {
        cmd.args(["-I", &iface]);
    }
    cmd.arg(ip.to_string());
    let out = exec::run(
        &mut cmd,
        Duration::from_secs(u64::from(timeout_s) + 5),
        None,
    )
    .ok()?;
    if !out.success() {
        return None;
    }
    parse_rtt(&out.stdout)
}

#[cfg(not(windows))]
fn linux_uplink() -> Option<String> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    let routes: Vec<DefaultRoute<String>> = linux_default_routes(&table)
        .into_iter()
        .filter_map(|(name, metric)| {
            let sys = std::path::Path::new("/sys/class/net").join(&name);
            let kind = std::fs::read_to_string(sys.join("type"))
                .ok()?
                .trim()
                .parse()
                .ok()?;
            // PPP reports "unknown" while it carries traffic.
            let up = std::fs::read_to_string(sys.join("operstate"))
                .is_ok_and(|state| state.trim() != "down");
            Some(DefaultRoute {
                iface: name,
                kind,
                up,
                metric,
            })
        })
        .collect();
    let iface = uplink(&routes, &LINUX_TUNNELS);
    log::debug!("ping: uplink interface {iface:?}");
    iface
}

/// `time=4.56 ms` from the reply line of Linux `ping`, rounded to whole ms.
pub fn parse_rtt(stdout: &str) -> Option<u32> {
    let time = stdout.split("time=").nth(1)?;
    let ms = time.split_whitespace().next()?;
    ms.parse::<f64>().ok().map(|ms| ms.round() as u32)
}
