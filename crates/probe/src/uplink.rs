//! The PC's own uplink: the network card, Wi-Fi, PPPoE or modem that carries its traffic, never a VPN's TUN.
//! The hub's measurements (ping, curl checks) leave by it, around a VPN in TUN mode (sing-box, Throne,
//! WireGuard): through the tunnel they would measure the VPN, not the provider, and a TUN may answer a ping itself.

use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A default route (`0.0.0.0/0`) of the system's main table, as `pick` weighs it.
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
/// client and its addresses. `None` when there is none: the system's route is taken.
pub fn pick<I: Clone>(routes: &[DefaultRoute<I>], tunnels: &[u32]) -> Option<I> {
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
mod win {
    use super::{DefaultRoute, WINDOWS_TUNNELS, pick};
    use std::net::Ipv4Addr;
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
        GetUnicastIpAddressTable, MIB_IF_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
        MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, IpDadStatePreferred};

    /// The IPv4 address of the uplink (`uplink`) to send from; with Windows' strong host model a packet then
    /// leaves by that interface's own routes. `None`: no uplink or no usable address on it.
    pub fn source() -> Option<Ipv4Addr> {
        let iface = pick(&default_routes(), &WINDOWS_TUNNELS)?;
        let source = address(iface);
        log::debug!("uplink: interface {iface}, source {source:?}");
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

#[cfg(not(windows))]
pub fn linux_iface() -> Option<String> {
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
    let iface = pick(&routes, &LINUX_TUNNELS);
    log::debug!("uplink: interface {iface:?}");
    iface
}

/// The IPv4 address of the uplink (Windows): send from it to leave by it.
#[cfg(windows)]
pub fn windows_source() -> Option<std::net::Ipv4Addr> {
    win::source()
}

/// curl's `--interface` value for the uplink: its address on Windows, `if!<name>` on Linux.
fn curl_interface() -> Option<String> {
    #[cfg(windows)]
    return windows_source().map(|ip| ip.to_string());
    #[cfg(not(windows))]
    return linux_iface().map(|name| format!("if!{name}"));
}

/// A request that must pass by any uplink: Cloudflare's resolver by its address, no DNS needed.
const UPLINK_PROBE: &str = "https://1.1.1.1/cdn-cgi/trace";

/// How long `curl_interface_usable`'s answer is kept.
const UPLINK_TTL: Duration = Duration::from_secs(60);

/// `curl_interface` when a request bound to it goes out: a VPN with a kill switch (WireGuard's "block untunneled
/// traffic") or a curl that may not bind (Linux without the right) would fail every check. `None`: the system's
/// route, as before. Kept for a minute.
pub fn curl_interface_usable() -> Option<String> {
    static CACHE: Mutex<Option<(Instant, Option<String>)>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some((at, value)) = cache.as_ref()
        && at.elapsed() < UPLINK_TTL
    {
        return value.clone();
    }
    let value = curl_interface().filter(|iface| {
        let mut cmd = std::process::Command::new(crate::curl::CURL);
        cmd.args([
            "-s",
            "-o",
            crate::curl::NULL,
            "-m",
            "4",
            "--connect-timeout",
            "3",
            "--interface",
            iface,
            UPLINK_PROBE,
        ]);
        let ok = exec::run(&mut cmd, Duration::from_secs(10), None).is_ok_and(|out| out.success());
        if !ok {
            log::warn!(
                "uplink: a request bound to {iface} did not go out; checks take the system's route"
            );
        }
        ok
    });
    *cache = Some((Instant::now(), value.clone()));
    value
}

/// Mihomo/Clash fake-ip answers: the benchmark range `198.18.0.0/15`, never a real address.
pub fn is_fake_ip(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
}

/// The A record of `host` from Cloudflare's DNS-over-HTTPS by its address, sent by `iface`: for a host whose
/// system answer is a fake-ip, which only the VPN's TUN can reach.
fn doh_a(host: &str, iface: &str) -> Option<IpAddr> {
    let mut cmd = std::process::Command::new(crate::curl::CURL);
    cmd.args([
        "-s",
        "-m",
        "4",
        "--interface",
        iface,
        "-H",
        "accept: application/dns-json",
    ])
    .arg(format!("https://1.1.1.1/dns-query?name={host}&type=A"));
    let out = exec::run(&mut cmd, Duration::from_secs(10), None).ok()?;
    let json: serde_json::Value = serde_json::from_str(&out.stdout).ok()?;
    json["Answer"]
        .as_array()?
        .iter()
        .filter(|answer| answer["type"] == 1)
        .find_map(|answer| answer["data"].as_str()?.parse().ok())
}

/// curl's arguments that send a request to `host` by the uplink: `--interface`, and when the system resolves
/// `host` to fake-ips only, `--resolve` with its real address. Empty: the system's route, as before.
pub fn curl_args(host: &str) -> Vec<String> {
    let Some(iface) = curl_interface_usable() else {
        return Vec::new();
    };
    let mut args = vec!["--interface".to_owned(), iface.clone()];
    let system: Vec<IpAddr> = std::net::ToSocketAddrs::to_socket_addrs(&(host, 443))
        .map(|addrs| addrs.map(|addr| addr.ip()).collect())
        .unwrap_or_default();
    if !system.is_empty() && system.iter().all(is_fake_ip) {
        match doh_a(host, &iface) {
            Some(ip) => {
                for port in [443, 80] {
                    args.extend(["--resolve".to_owned(), format!("{host}:{port}:{ip}")]);
                }
            }
            None => {
                log::warn!(
                    "uplink: {host} resolves to fake-ips and DNS-over-HTTPS did not answer: the system's route"
                );
                return Vec::new();
            }
        }
    }
    args
}
