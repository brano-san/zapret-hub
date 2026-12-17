//! `curl.exe` requests exactly as `test zapret.ps1` makes them, the DPI 16-20 request, downloads.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// Windows 10 1803+ ships `curl.exe`; elsewhere it is `curl` on `PATH`.
pub const CURL: &str = if cfg!(windows) { "curl.exe" } else { "curl" };

/// Where `-o` throws away a body nobody reads.
pub const NULL: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, specta::Type)]
pub enum CheckKind {
    Http,
    Tls12,
    Tls13,
}

impl CheckKind {
    pub const ALL: [CheckKind; 3] = [Self::Http, Self::Tls12, Self::Tls13];

    /// The label `test zapret.ps1` prints.
    pub fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Tls12 => "TLS1.2",
            Self::Tls13 => "TLS1.3",
        }
    }

    fn args(self) -> &'static [&'static str] {
        match self {
            Self::Http => &["--http1.1"],
            Self::Tls12 => &["--tlsv1.2", "--tls-max", "1.2"],
            Self::Tls13 => &["--tlsv1.3", "--tls-max", "1.3"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, specta::Type)]
pub enum CheckStatus {
    Ok,
    Ssl,
    Unsup,
    Error,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct CheckResult {
    pub kind: CheckKind,
    pub status: CheckStatus,
    /// `%{http_code}`; `000` when no response came.
    pub http_code: String,
    /// `%{time_total}` in ms, when curl printed one.
    pub time_ms: Option<u32>,
    pub stderr: String,
}

/// The host of an `http(s)://host[:port]/...` URL.
pub fn url_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => authority.split(':').next().unwrap_or(authority),
    }
}

/// `-I -s -m 4 --connect-timeout 2 -o NUL -w "%{http_code} %{time_total}" --show-error`, then the
/// kind's arguments and the URL. Only `%{time_total}` is added to the script's request. The request leaves by
/// the PC's own uplink, around a VPN's TUN (`uplink::curl_args`).
pub fn check(url: &str, kind: CheckKind, cancel: Option<&AtomicBool>) -> CheckResult {
    let mut cmd = Command::new(CURL);
    cmd.args(crate::uplink::curl_args(url_host(url)));
    cmd.args([
        "-I",
        "-s",
        "-m",
        "4",
        "--connect-timeout",
        "2",
        "-o",
        NULL,
        "-w",
        "%{http_code} %{time_total}",
        "--show-error",
    ])
    .args(kind.args())
    .arg(url);
    match exec::run(&mut cmd, Duration::from_secs(15), cancel) {
        Ok(out) => {
            let (http_code, time_ms) = parse_code_and_time(&out.stdout);
            CheckResult {
                kind,
                status: classify(out.code, &out.stderr),
                http_code,
                time_ms,
                stderr: out.stderr,
            }
        }
        Err(err) => CheckResult {
            kind,
            status: CheckStatus::Error,
            http_code: "000".into(),
            time_ms: None,
            stderr: err.to_string(),
        },
    }
}

/// The order of `test zapret.ps1`: certificate or DNS trouble, then "unsupported", then the exit code.
pub fn classify(code: Option<i32>, stderr: &str) -> CheckStatus {
    const SSL: [&str; 5] = [
        "could not resolve host",
        "certificate",
        "self-signed",
        "self signed",
        "selfsigned",
    ];
    const UNSUP: [&str; 8] = [
        "does not support",
        "not supported",
        "unsupported protocol",
        "unrecognized option",
        "unknown option",
        "unsupported option",
        "unsupported feature",
        "schannel",
    ];
    let err = stderr.to_ascii_lowercase();
    if SSL.iter().any(|p| err.contains(p)) {
        CheckStatus::Ssl
    } else if code == Some(35) || UNSUP.iter().any(|p| err.contains(p)) {
        CheckStatus::Unsup
    } else if code == Some(0) {
        CheckStatus::Ok
    } else {
        CheckStatus::Error
    }
}

/// `"200 0.153000"` → (`"200"`, `Some(153)`).
pub fn parse_code_and_time(stdout: &str) -> (String, Option<u32>) {
    let mut parts = stdout.split_whitespace();
    let code = parts.next().unwrap_or("000").to_owned();
    let time = parts
        .next()
        .and_then(|t| t.parse::<f64>().ok())
        .map(|s| (s * 1000.0).round() as u32);
    (code, time)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, specta::Type)]
pub enum DpiStatus {
    Ok,
    Fail,
    Unsupported,
    LikelyBlocked,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct DpiResult {
    pub kind: CheckKind,
    pub status: DpiStatus,
    /// HTTP code, `UNSUP`, `ERR` or `NA`.
    pub code: String,
    pub up_bytes: u32,
    pub down_bytes: u32,
    /// `-1` when curl printed no time.
    pub time_s: f64,
}

pub const DPI_TIMEOUT_S: u32 = 5;
const DPI_RANGE_BYTES: usize = 65536;
const DPI_UNSUP: [&str; 9] = [
    "not supported",
    "does not support",
    "unsupported protocol",
    "unrecognized option",
    "unknown option",
    "unsupported option",
    "unsupported feature",
    "schannel",
    "ssl",
];

/// One request of `Invoke-DpiSuite`: POST 64 KiB, ask for 64 KiB back, by the uplink (`uplink::curl_args`).
pub fn dpi_check(
    host: &str,
    kind: CheckKind,
    payload: &Path,
    cancel: Option<&AtomicBool>,
) -> DpiResult {
    let mut cmd = Command::new(CURL);
    cmd.args(crate::uplink::curl_args(host));
    cmd.args(["--range", "0-65535", "-m", "5", "--connect-timeout", "3"])
        .args([
            "-w",
            "%{http_code} %{size_upload} %{size_download} %{time_total}",
            "-o",
            NULL,
            "-X",
            "POST",
        ])
        .arg("--data-binary")
        .arg(format!("@{}", payload.display()))
        .arg("-s")
        .args(kind.args())
        .arg(format!("https://{host}"));
    let (code, text) = match exec::run(&mut cmd, Duration::from_secs(20), cancel) {
        Ok(out) => (out.code, format!("{}{}", out.stdout, out.stderr)),
        Err(err) => (None, err.to_string()),
    };
    dpi_classify(kind, code, text.trim(), DPI_TIMEOUT_S)
}

/// The verdict of `Invoke-DpiSuite`: something went up, nothing came down, the time ran out and
/// curl failed — the 16-20 KB freeze.
pub fn dpi_classify(kind: CheckKind, exit: Option<i32>, text: &str, timeout_s: u32) -> DpiResult {
    let mut result = DpiResult {
        kind,
        status: DpiStatus::Ok,
        code: "NA".into(),
        up_bytes: 0,
        down_bytes: 0,
        time_s: -1.0,
    };
    let lower = text.to_ascii_lowercase();
    if let Some((code, up, down, time)) = parse_w4(text) {
        (
            result.code,
            result.up_bytes,
            result.down_bytes,
            result.time_s,
        ) = (code, up, down, time);
    } else if exit == Some(35) || DPI_UNSUP.iter().any(|p| lower.contains(p)) {
        result.code = "UNSUP".into();
    } else if !text.is_empty() {
        result.code = "ERR".into();
    }
    result.status = if result.code == "UNSUP" {
        DpiStatus::Unsupported
    } else if exit != Some(0) || result.code == "ERR" || result.code == "NA" {
        DpiStatus::Fail
    } else {
        DpiStatus::Ok
    };
    if result.up_bytes > 0
        && result.down_bytes == 0
        && result.time_s >= f64::from(timeout_s)
        && exit != Some(0)
    {
        result.status = DpiStatus::LikelyBlocked;
    }
    result
}

/// `^(\d{3})\s+(\d+)\s+(\d+)\s+([\d.]+)$`
fn parse_w4(text: &str) -> Option<(String, u32, u32, f64)> {
    let parts: Vec<&str> = text.split_whitespace().collect();
    let [code, up, down, time] = parts[..] else {
        return None;
    };
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !time.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    Some((
        code.to_owned(),
        up.parse().ok()?,
        down.parse().ok()?,
        time.parse().ok()?,
    ))
}

/// 64 KiB of random bytes for the DPI POST body.
pub fn write_payload(path: &Path) -> std::io::Result<()> {
    use std::hash::{BuildHasher, RandomState};
    let state = RandomState::new();
    let bytes: Vec<u8> = (0..DPI_RANGE_BYTES / 8)
        .flat_map(|i| state.hash_one(i).to_le_bytes())
        .collect();
    std::fs::write(path, bytes)
}

/// [`CURL`] runs; tests and updates need it.
pub fn available() -> bool {
    exec::run(
        Command::new(CURL).arg("--version"),
        Duration::from_secs(10),
        None,
    )
    .is_ok_and(|out| out.success())
}

/// `--ssl-no-revoke` for an old libcurl 7, `--ssl-revoke-best-effort` otherwise, as `:ipset_update` picks.
/// Both are Schannel options: curl elsewhere needs none.
#[cfg(not(windows))]
fn revoke_flag() -> Option<&'static str> {
    None
}

/// `--ssl-no-revoke` for an old libcurl 7, `--ssl-revoke-best-effort` otherwise, as `:ipset_update` picks.
#[cfg(windows)]
fn revoke_flag() -> Option<&'static str> {
    static FLAG: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    let flag = FLAG.get_or_init(|| {
        let version = exec::run(
            Command::new(CURL).arg("--version"),
            Duration::from_secs(10),
            None,
        )
        .map(|out| out.stdout)
        .unwrap_or_default();
        if version.contains("libcurl/7") {
            "--ssl-no-revoke"
        } else {
            "--ssl-revoke-best-effort"
        }
    });
    Some(flag)
}

/// `-L -f -s -S`, a 10 s connect timeout, the revocation flag, `no-cache`, through `socks5` when given.
pub fn get(url: &str, socks5: Option<&str>) -> Command {
    let mut cmd = Command::new(CURL);
    cmd.args(["-L", "-f", "-s", "-S", "--connect-timeout", "10"]);
    cmd.args(revoke_flag());
    cmd.args(["-H", "Cache-Control: no-cache"]);
    if let Some(proxy) = socks5 {
        cmd.args(["--socks5-hostname", proxy]);
    }
    cmd.arg(url);
    cmd
}

/// Tries directly, then once more through the proxy when there is one.
pub fn with_fallback<T>(
    socks5: Option<&str>,
    attempt: impl Fn(Option<&str>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    attempt(None).or_else(|direct| match socks5 {
        Some(proxy) => attempt(Some(proxy))
            .map_err(|via| anyhow::anyhow!("direct: {direct:#}\n\nthrough {proxy}: {via:#}")),
        None => Err(direct),
    })
}

/// A small text resource (version file, hosts, DPI suite).
pub fn fetch_text(url: &str, socks5: Option<&str>) -> anyhow::Result<String> {
    with_fallback(socks5, |proxy| {
        let mut cmd = get(url, proxy);
        cmd.args(["-m", "30"]);
        Ok(exec::run(&mut cmd, Duration::from_secs(40), None)?
            .check()?
            .stdout)
    })
}

/// A file (ipset list) straight to `dest`.
pub fn download(url: &str, dest: &Path, socks5: Option<&str>) -> anyhow::Result<()> {
    with_fallback(socks5, |proxy| {
        let mut cmd = get(url, proxy);
        cmd.args(["-m", "120", "-o"]).arg(dest);
        exec::run(&mut cmd, Duration::from_secs(130), None)?.check()?;
        Ok(())
    })
}

/// How a pinned-address request leaves the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Via {
    Direct,
    /// `host:port` of a SOCKS5 proxy; curl resolves the name through it.
    Socks5(String),
}

/// The arguments of [`https_via`]: the `check` request, `--resolve` for a pinned `ip`, then the route.
pub fn https_args(host: &str, ip: Option<IpAddr>, via: &Via) -> Vec<String> {
    let mut args: Vec<String> = [
        "-I",
        "-s",
        "-m",
        "4",
        "--connect-timeout",
        "2",
        "-o",
        NULL,
        "-w",
        "%{http_code} %{time_total}",
        "--show-error",
    ]
    .map(String::from)
    .into();
    if let Some(ip) = ip {
        args.extend(["--resolve".into(), format!("{host}:443:{ip}")]);
    }
    match via {
        Via::Direct => args.extend(["--noproxy".into(), "*".into()]),
        Via::Socks5(addr) => args.extend(["--socks5-hostname".into(), addr.clone()]),
    }
    args.push(format!("https://{host}"));
    args
}

/// One HTTPS HEAD to `host`, optionally pinned to `ip`, direct or through SOCKS5.
pub fn https_via(
    host: &str,
    ip: Option<IpAddr>,
    via: &Via,
    cancel: Option<&AtomicBool>,
) -> CheckResult {
    // The kind is only a label here: no TLS version is forced.
    let kind = CheckKind::Tls13;
    let mut cmd = Command::new(CURL);
    // Direct means not through the hub's proxy: by the uplink, around a VPN's TUN. A pinned address needs no
    // fake-ip help, only the interface.
    if *via == Via::Direct {
        let mut bind = crate::uplink::curl_args(host);
        if ip.is_some() {
            bind.truncate(2);
        }
        cmd.args(bind);
    }
    cmd.args(https_args(host, ip, via));
    match exec::run(&mut cmd, Duration::from_secs(15), cancel) {
        Ok(out) => {
            let (http_code, time_ms) = parse_code_and_time(&out.stdout);
            CheckResult {
                kind,
                status: classify(out.code, &out.stderr),
                http_code,
                time_ms,
                stderr: out.stderr,
            }
        }
        Err(err) => CheckResult {
            kind,
            status: CheckStatus::Error,
            http_code: "000".into(),
            time_ms: None,
            stderr: err.to_string(),
        },
    }
}

/// `Answer[].data` of type 1 from a DoH JSON reply; nothing when it is not JSON.
pub fn parse_doh_json(text: &str) -> Vec<Ipv4Addr> {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
        return vec![];
    };
    json["Answer"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a["type"] == 1)
        .filter_map(|a| a["data"].as_str()?.parse().ok())
        .collect()
}

/// An A lookup over DoH (Cloudflare), optionally through SOCKS5. `None`: not a host name (so
/// nothing else lands in the URL) or the request failed.
pub fn dns_doh(name: &str, socks5: Option<&str>) -> Option<Vec<Ipv4Addr>> {
    if !crate::udp::dns_name(name) {
        return None;
    }
    let mut cmd = get(
        &format!("https://cloudflare-dns.com/dns-query?name={name}&type=A"),
        socks5,
    );
    cmd.args(["-m", "6", "-H", "accept: application/dns-json"]);
    let out = exec::run(&mut cmd, Duration::from_secs(10), None).ok()?;
    out.success().then(|| parse_doh_json(&out.stdout))
}

/// Pins `host:port` to `ip` and sets the route, as `https_args` does.
fn pin_and_route(args: &mut Vec<String>, host: &str, port: u16, ip: Option<IpAddr>, via: &Via) {
    if let Some(ip) = ip {
        args.extend(["--resolve".into(), format!("{host}:{port}:{ip}")]);
    }
    match via {
        Via::Direct => args.extend(["--noproxy".into(), "*".into()]),
        Via::Socks5(addr) => args.extend(["--socks5-hostname".into(), addr.clone()]),
    }
}

/// A WebSocket upgrade over HTTP/1.1: TLS, then `101 Switching Protocols`. curl does not end
/// the upgraded connection by itself, so `-m 3` does, and `-w` still prints the code.
pub fn ws_args(host: &str, port: u16, ip: Option<IpAddr>, via: &Via) -> Vec<String> {
    let mut args: Vec<String> = [
        "--http1.1",
        "-s",
        "-m",
        "3",
        "--connect-timeout",
        "2",
        "-o",
        NULL,
        "-w",
        "%{http_code} %{time_starttransfer}",
        "-H",
        "Connection: Upgrade",
        "-H",
        "Upgrade: websocket",
        "-H",
        "Sec-WebSocket-Version: 13",
        "-H",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
    ]
    .map(String::from)
    .into();
    pin_and_route(&mut args, host, port, ip, via);
    args.push(format!("https://{host}:{port}/?v=8"));
    args
}

/// The time to `101` in ms, or `None` when the upgrade did not happen.
pub fn ws_upgrade(host: &str, port: u16, ip: Option<IpAddr>, via: &Via) -> Option<u32> {
    let mut cmd = Command::new(CURL);
    cmd.args(ws_args(host, port, ip, via));
    let out = exec::run(&mut cmd, Duration::from_secs(10), None).ok()?;
    ws_classify(&out.stdout)
}

/// `"101 0.366"` → `Some(366)`; any other code → `None`.
pub fn ws_classify(stdout: &str) -> Option<u32> {
    let (code, ms) = parse_code_and_time(stdout);
    (code == "101").then(|| ms.unwrap_or(0))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkStatus {
    /// The exchange finished.
    Ok,
    /// Data moved, then the flow froze: the 16-20 KB cut.
    Throttled,
    /// Nothing moved.
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bulk {
    pub status: BulkStatus,
    pub up_bytes: u32,
    pub down_bytes: u32,
    pub time_ms: Option<u32>,
    /// Up and down together, per second.
    pub kbps: Option<u32>,
}

/// The `dpi_check` exchange (POST 64 KiB, 64 KiB asked back) at a pinned culprit, aborted by
/// `--speed-limit` when it stalls for 3 s: an arbitrary host has no big file to download, but
/// takes a body.
pub fn bulk_args(host: &str, port: u16, ip: Option<IpAddr>, payload: &Path) -> Vec<String> {
    let mut args: Vec<String> = [
        "--range",
        "0-65535",
        "-m",
        "10",
        "--connect-timeout",
        "3",
        "--speed-limit",
        "1",
        "--speed-time",
        "3",
        "-w",
        "%{http_code} %{size_upload} %{size_download} %{time_total}",
        "-o",
        NULL,
        "-s",
        "-X",
        "POST",
        "--data-binary",
    ]
    .map(String::from)
    .into();
    args.push(format!("@{}", payload.display()));
    pin_and_route(&mut args, host, port, ip, &Via::Direct);
    args.push(format!("https://{host}:{port}/"));
    args
}

pub fn bulk(host: &str, port: u16, ip: Option<IpAddr>, payload: &Path) -> Bulk {
    let mut cmd = Command::new(CURL);
    cmd.args(bulk_args(host, port, ip, payload));
    match exec::run(&mut cmd, Duration::from_secs(20), None) {
        Ok(out) => bulk_classify(out.code, &out.stdout),
        Err(_) => bulk_classify(None, ""),
    }
}

/// Exit 0: done. Exit 28 (time or speed limit) after bytes moved: throttled. Else: failed.
pub fn bulk_classify(exit: Option<i32>, stdout: &str) -> Bulk {
    let (up, down, time) = parse_w4(stdout.trim())
        .map(|(_, up, down, time)| (up, down, Some(time)))
        .unwrap_or((0, 0, None));
    let time_ms = time.map(|t| (t * 1000.0).round() as u32);
    let moved = u64::from(up) + u64::from(down);
    let status = match exit {
        Some(0) => BulkStatus::Ok,
        Some(28) if moved > 0 => BulkStatus::Throttled,
        _ => BulkStatus::Fail,
    };
    Bulk {
        status,
        up_bytes: up,
        down_bytes: down,
        time_ms,
        kbps: time_ms
            .filter(|ms| *ms > 0)
            .map(|ms| (moved * 1000 / u64::from(ms) / 1024) as u32),
    }
}
