#[test]
fn pings_loopback() {
    assert!(probe::ping::ping("127.0.0.1", 1000).is_some());
}

#[test]
fn an_unresolvable_name_is_a_timeout() {
    assert_eq!(probe::ping::ping("no-such-host.invalid", 300), None);
}

#[test]
fn rtt_comes_from_the_reply_line_of_linux_ping() {
    let out = "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n\
               64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=4.56 ms\n\n\
               --- 1.1.1.1 ping statistics ---\n\
               1 packets transmitted, 1 received, 0% packet loss, time 0ms\n\
               rtt min/avg/max/mdev = 4.560/4.560/4.560/0.000 ms\n";
    assert_eq!(probe::ping::parse_rtt(out), Some(5));
    assert_eq!(
        probe::ping::parse_rtt("64 bytes from ::1: time=0.031 ms"),
        Some(0)
    );
    assert_eq!(
        probe::ping::parse_rtt("1 packets transmitted, 0 received"),
        None
    );
}

fn route(iface: &str, kind: u32, up: bool, metric: u32) -> probe::ping::DefaultRoute<String> {
    probe::ping::DefaultRoute {
        iface: iface.to_owned(),
        kind,
        up,
        metric,
    }
}

#[test]
fn the_uplink_is_the_cheapest_default_route_that_is_up_and_not_a_tunnel() {
    use probe::ping::{WINDOWS_TUNNELS, uplink};
    // A full-tunnel VPN (WireGuard, sing-box) puts the cheapest default route on its TUN: 53, proprietary virtual.
    let routes = [
        route("wg", 53, true, 5),
        route("wifi", 71, true, 60),
        route("ethernet", 6, true, 25),
        route("down", 6, false, 1),
    ];
    assert_eq!(
        uplink(&routes, &WINDOWS_TUNNELS).as_deref(),
        Some("ethernet")
    );
    // PPPoE (23) is an uplink.
    assert_eq!(
        uplink(&[route("ppp", 23, true, 10)], &WINDOWS_TUNNELS).as_deref(),
        Some("ppp")
    );
    // Only tunnels, or nothing: the system picks.
    assert_eq!(
        uplink(&[route("tun", 131, true, 1)], &WINDOWS_TUNNELS),
        None
    );
    assert_eq!(uplink::<String>(&[], &WINDOWS_TUNNELS), None);
}

#[test]
fn linux_default_routes_come_from_the_main_table() {
    let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                 eth0\t00000000\t011FA8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                 eth0\t001FA8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
                 wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
                 tun0\t00000000\t00000000\t0000\t0\t0\t0\t00000000\t0\t0\t0\n";
    assert_eq!(
        probe::ping::linux_default_routes(table),
        [("eth0".to_owned(), 100), ("wlan0".to_owned(), 600)]
    );
    let routes = [route("tun0", 65534, true, 0), route("eth0", 1, true, 100)];
    assert_eq!(
        probe::ping::uplink(&routes, &probe::ping::LINUX_TUNNELS).as_deref(),
        Some("eth0")
    );
}
