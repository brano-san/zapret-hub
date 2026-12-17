//! zapret2 strategies (zapret2 spec 5): the built-in texts and the user's `<zapret2 folder>\strategies\<name>.txt`,
//! the command line a text becomes, and the static part of the check.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use zapret::{quoted_tokens, replace_ci};

use crate::{Engine, PREFIX};

/// Read-only. Not checked on live traffic: the tests rank them (spec 5.2).
const BUILTIN: [(&str, &str); 2] = [
    ("general", include_str!("builtin/general.txt")),
    ("general-sni", include_str!("builtin/general-sni.txt")),
];

/// Flowseal's strategies of zapret-discord-youtube 2.0.0 (names without the prefix): read-only like
/// `BUILTIN`, but left out of the tests that run without names.
const FLOWSEAL: [(&str, &str); 24] = [
    (
        "general (ALT)",
        include_str!("builtin/flowseal/general (ALT).txt"),
    ),
    (
        "general (ALT2)",
        include_str!("builtin/flowseal/general (ALT2).txt"),
    ),
    (
        "general (ALT3)",
        include_str!("builtin/flowseal/general (ALT3).txt"),
    ),
    (
        "general (ALT4)",
        include_str!("builtin/flowseal/general (ALT4).txt"),
    ),
    (
        "general (ALT5)",
        include_str!("builtin/flowseal/general (ALT5).txt"),
    ),
    (
        "general (ALT6)",
        include_str!("builtin/flowseal/general (ALT6).txt"),
    ),
    (
        "general (ALT7)",
        include_str!("builtin/flowseal/general (ALT7).txt"),
    ),
    (
        "general (ALT8)",
        include_str!("builtin/flowseal/general (ALT8).txt"),
    ),
    (
        "general (ALT9)",
        include_str!("builtin/flowseal/general (ALT9).txt"),
    ),
    (
        "general (ALT10)",
        include_str!("builtin/flowseal/general (ALT10).txt"),
    ),
    (
        "general (ALT11)",
        include_str!("builtin/flowseal/general (ALT11).txt"),
    ),
    (
        "general (ALT12)",
        include_str!("builtin/flowseal/general (ALT12).txt"),
    ),
    (
        "general (ALT13)",
        include_str!("builtin/flowseal/general (ALT13).txt"),
    ),
    (
        "general (ALT14)",
        include_str!("builtin/flowseal/general (ALT14).txt"),
    ),
    (
        "general (EXP)",
        include_str!("builtin/flowseal/general (EXP).txt"),
    ),
    (
        "general (FAKE TLS AUTO ALT)",
        include_str!("builtin/flowseal/general (FAKE TLS AUTO ALT).txt"),
    ),
    (
        "general (FAKE TLS AUTO ALT2)",
        include_str!("builtin/flowseal/general (FAKE TLS AUTO ALT2).txt"),
    ),
    (
        "general (FAKE TLS AUTO ALT3)",
        include_str!("builtin/flowseal/general (FAKE TLS AUTO ALT3).txt"),
    ),
    (
        "general (FAKE TLS AUTO ALT4)",
        include_str!("builtin/flowseal/general (FAKE TLS AUTO ALT4).txt"),
    ),
    (
        "general (FAKE TLS AUTO)",
        include_str!("builtin/flowseal/general (FAKE TLS AUTO).txt"),
    ),
    (
        "general (Flowseal)",
        include_str!("builtin/flowseal/general (Flowseal).txt"),
    ),
    (
        "general (SIMPLE FAKE ALT)",
        include_str!("builtin/flowseal/general (SIMPLE FAKE ALT).txt"),
    ),
    (
        "general (SIMPLE FAKE ALT2)",
        include_str!("builtin/flowseal/general (SIMPLE FAKE ALT2).txt"),
    ),
    (
        "general (SIMPLE FAKE)",
        include_str!("builtin/flowseal/general (SIMPLE FAKE).txt"),
    ),
];

/// Matches no address: an empty list would match every one (winws reads an empty list as none).
const NO_IP: &[u8] = b"203.0.113.113/32\r\n";
/// Matches no domain, for the same reason.
const NO_DOMAIN: &[u8] = b"domain.example.abc\r\n";

/// What `%LISTS%` holds, written into `<zapret2 folder>\lists` when missing: the hub's own copy
/// of Flowseal's lists (https://github.com/Flowseal/zapret-discord-youtube, MIT License, Copyright
/// (c) Flowseal; the exclusions of 2.0.0, `list-general.txt` and `list-google.txt` of 1.10.3), the
/// user lists as `service.bat` creates them (the general one with the domains the hub adds), and
/// `ipset-all.txt` in Flowseal's `none` mode. A file there is never overwritten: the user edits them.
const LISTS: [(&str, &[u8]); 8] = [
    (
        "list-general.txt",
        include_bytes!("files/lists/list-general.txt"),
    ),
    (
        "list-google.txt",
        include_bytes!("files/lists/list-google.txt"),
    ),
    (
        "list-exclude.txt",
        include_bytes!("files/lists/list-exclude.txt"),
    ),
    (
        "ipset-exclude.txt",
        include_bytes!("files/lists/ipset-exclude.txt"),
    ),
    (
        "list-general-user.txt",
        include_bytes!("files/lists/list-general-user.txt"),
    ),
    ("list-exclude-user.txt", NO_DOMAIN),
    ("ipset-exclude-user.txt", NO_IP),
    ("ipset-all.txt", NO_IP),
];

/// What `%BIN%` holds, written into `<zapret2 folder>\bin` when missing: the fakes of Flowseal's
/// `bin\` the built-in strategies use (zapret-discord-youtube 2.0.0, the license of `LISTS`), and
/// those the copies of 1.10.3 used, which the user's own strategies made from them may still name.
const BINS: [(&str, &[u8]); 16] = [
    (
        "ACTIVE_DISCORD_UDP.bin",
        include_bytes!("files/bin/ACTIVE_DISCORD_UDP.bin"),
    ),
    (
        "ACTIVE_GAME_UDP.bin",
        include_bytes!("files/bin/ACTIVE_GAME_UDP.bin"),
    ),
    (
        "quic_initial_4pda_to.bin",
        include_bytes!("files/bin/quic_initial_4pda_to.bin"),
    ),
    (
        "quic_initial_rutube_ru.bin",
        include_bytes!("files/bin/quic_initial_rutube_ru.bin"),
    ),
    (
        "quic_initial_www_google_com.bin",
        include_bytes!("files/bin/quic_initial_www_google_com.bin"),
    ),
    (
        "quic_initial_www_google_com_2.bin",
        include_bytes!("files/bin/quic_initial_www_google_com_2.bin"),
    ),
    (
        "quic_initial_www_google_com_3.bin",
        include_bytes!("files/bin/quic_initial_www_google_com_3.bin"),
    ),
    ("stun.bin", include_bytes!("files/bin/stun.bin")),
    ("stun2.bin", include_bytes!("files/bin/stun2.bin")),
    (
        "tls_clienthello_4pda_to.bin",
        include_bytes!("files/bin/tls_clienthello_4pda_to.bin"),
    ),
    (
        "tls_clienthello_max_ru.bin",
        include_bytes!("files/bin/tls_clienthello_max_ru.bin"),
    ),
    (
        "tls_clienthello_sochi_park.bin",
        include_bytes!("files/bin/tls_clienthello_sochi_park.bin"),
    ),
    (
        "tls_clienthello_www_google_com.bin",
        include_bytes!("files/bin/tls_clienthello_www_google_com.bin"),
    ),
    (
        "tls_clienthello_www_google_com_2.bin",
        include_bytes!("files/bin/tls_clienthello_www_google_com_2.bin"),
    ),
    (
        "tls_clienthello_www_google_com_3.bin",
        include_bytes!("files/bin/tls_clienthello_www_google_com_3.bin"),
    ),
    (
        "tls_clienthello_www_sferum_ru.bin",
        include_bytes!("files/bin/tls_clienthello_www_sferum_ru.bin"),
    ),
];

/// Flowseal's own Lua (2.0.0, the license of `LISTS`), written into `%LUA%` when missing, next to
/// zapret2's files as in Flowseal's `lua\`: `quic_upgrade` for four of the copies.
const LUA: [(&str, &[u8]); 1] = [(
    "quic-upgrade.lua",
    include_bytes!("files/lua/quic-upgrade.lua"),
)];

/// `%LISTS%`: `<zapret2 folder>\lists`.
pub fn lists_dir(engine: &Engine) -> PathBuf {
    engine.root().join("lists")
}

/// `%BIN%`: `<zapret2 folder>\bin`.
pub fn bin_dir(engine: &Engine) -> PathBuf {
    engine.root().join("bin")
}

fn files(engine: &Engine) -> impl Iterator<Item = (PathBuf, &'static [u8])> {
    let lists = lists_dir(engine);
    let bin = bin_dir(engine);
    let lua = engine.lua();
    LISTS
        .into_iter()
        .map(move |(name, bytes)| (lists.join(name), bytes))
        .chain(
            BINS.into_iter()
                .map(move |(name, bytes)| (bin.join(name), bytes)),
        )
        .chain(
            LUA.into_iter()
                .map(move |(name, bytes)| (lua.join(name), bytes)),
        )
}

/// Writes every list, fake and Lua file of Flowseal's the placeholders point at that is not there
/// yet.
pub fn ensure_files(engine: &Engine) -> anyhow::Result<()> {
    for (path, bytes) in files(engine) {
        if path.exists() {
            continue;
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| dir.display().to_string())?;
        }
        std::fs::write(&path, bytes).with_context(|| path.display().to_string())?;
    }
    Ok(())
}

/// Copies the lists, fakes and Lua files of a Flowseal folder (`<root>\lists`, `<root>\bin`,
/// `<root>\lua`) that the zapret2 folder does not have yet, so that an upgrade keeps the user's
/// lists. Returns the files copied.
pub fn adopt_files(engine: &Engine, flowseal_root: &Path) -> Vec<String> {
    let mut copied = Vec::new();
    for (path, _) in files(engine) {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            continue;
        };
        let sub = dir.file_name().unwrap_or_default();
        let from = flowseal_root.join(sub).join(name);
        if path.exists() || !from.is_file() {
            continue;
        }
        let done = std::fs::create_dir_all(dir).and_then(|()| std::fs::copy(&from, &path));
        match done {
            Ok(_) => copied.push(name.to_string_lossy().into_owned()),
            Err(err) => log::warn!("{} not copied to {}: {err}", from.display(), path.display()),
        }
    }
    copied
}

/// What a built-in strategy's TUN twin is called: `general` → `general-tun`.
pub const TUN_SUFFIX: &str = "-tun";

/// The placeholder of a TUN twin's `--wf-raw-filter`: the hub fills it in when winws2 starts (`runtime`),
/// not in `tail`, so a strategy's hash, and with it its test results, do not change with the VPN.
pub const TUN_PLACEHOLDER: &str = "%TUN_FILTER%";

/// The default TUN addresses of common VPN clients, left out even when their TUN is off at the start
/// (`tun_filter`): sing-box's example and v2rayN (`172.18.0.1/30`), Throne, NekoBox and Hiddify
/// (`172.19.0.1/24`, `/28`), mihomo and Clash (`198.18.0.1/30`, fake-ip `198.18.0.0/16`: the
/// benchmark range `198.18.0.0/15`, never on the internet), sing-box's IPv6 (`fdfe:dcba:9876::1/126`, Throne
/// `/96`). Any other client's are found on its adapter.
pub const TUN_DEFAULTS: [(IpAddr, IpAddr); 4] = [
    (
        IpAddr::V4(Ipv4Addr::new(172, 18, 0, 0)),
        IpAddr::V4(Ipv4Addr::new(172, 18, 0, 3)),
    ),
    (
        IpAddr::V4(Ipv4Addr::new(172, 19, 0, 0)),
        IpAddr::V4(Ipv4Addr::new(172, 19, 0, 255)),
    ),
    (
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)),
        IpAddr::V4(Ipv4Addr::new(198, 19, 255, 255)),
    ),
    (
        IpAddr::V6(Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 0)),
        IpAddr::V6(Ipv6Addr::new(
            0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0xffff, 0xffff,
        )),
    ),
];

/// At most this many found tunnel addresses go into the filter: WinDivert's filter is short.
const TUN_FOUND_MAX: usize = 16;

/// The WinDivert filter of a TUN twin: no packet from or to a VPN tunnel. A packet from or to a tunnel's
/// address is its inner leg: the VPN client sends it out again by the network card, where winws2 takes it (or,
/// for a VPN route, it leaves encrypted); desync on the inner leg is done twice and its fakes reach the VPN
/// client's stack. The tunnel: `TUN_DEFAULTS` and `found`, the addresses of the PC's tunnel adapters
/// (`probe::tunnels`), whatever the client. winws2 ANDs `--wf-raw-filter` with the filter it builds.
pub fn tun_filter(found: &[IpAddr]) -> String {
    let key = |ip: &IpAddr| match ip {
        IpAddr::V4(v4) => u128::from(u32::from(*v4)),
        IpAddr::V6(v6) => u128::from(*v6),
    };
    let covered = |ip: &IpAddr| {
        TUN_DEFAULTS.iter().any(|(from, to)| {
            from.is_ipv4() == ip.is_ipv4() && (key(from)..=key(to)).contains(&key(ip))
        })
    };
    let mut ranges: Vec<(IpAddr, IpAddr)> = TUN_DEFAULTS.to_vec();
    ranges.extend(
        found
            .iter()
            .filter(|ip| !covered(ip))
            .take(TUN_FOUND_MAX)
            .map(|ip| (*ip, *ip)),
    );
    let text = |ip: &IpAddr| match ip {
        IpAddr::V4(v4) => v4.to_string(),
        // WinDivert does not read a trailing `::`.
        IpAddr::V6(v6) => {
            let text = v6.to_string();
            if text.ends_with("::") {
                format!("{text}0")
            } else {
                text
            }
        }
    };
    let family = |v4: bool| {
        let field = if v4 { "ip" } else { "ipv6" };
        let parts: Vec<String> = ranges
            .iter()
            .filter(|(from, _)| from.is_ipv4() == v4)
            .map(|(from, to)| {
                let (from, to) = (text(from), text(to));
                if from == to {
                    format!("{field}.SrcAddr != {from} and {field}.DstAddr != {from}")
                } else {
                    format!(
                        "({field}.SrcAddr < {from} or {field}.SrcAddr > {to}) and ({field}.DstAddr < {from} or {field}.DstAddr > {to})"
                    )
                }
            })
            .collect();
        format!("({field} and {})", parts.join(" and "))
    };
    format!("{} or {}", family(true), family(false))
}

/// The command line as winws2 gets it: `tail` with `TUN_PLACEHOLDER` filled in by `tun_filter` and the
/// tunnel adapters there are now. The service keeps what it got at «Применить»: apply a TUN twin with the VPN
/// on for a client whose addresses `TUN_DEFAULTS` does not know.
pub fn runtime(tail: &str) -> String {
    if !tail
        .to_ascii_lowercase()
        .contains(&TUN_PLACEHOLDER.to_ascii_lowercase())
    {
        return tail.to_owned();
    }
    let found = probe::tunnels::addresses();
    log::info!(
        "TUN filter: {} tunnel address(es) found on the PC",
        found.len()
    );
    replace_ci(tail, TUN_PLACEHOLDER, &tun_filter(&found))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Strategy {
    /// Without the prefix: `general`.
    pub name: String,
    /// As written: comment lines and placeholders kept.
    pub text: String,
    pub builtin: bool,
    /// A built-in copy of a Flowseal strategy (`FLOWSEAL`), or its TUN twin.
    pub flowseal_copy: bool,
    /// For a PC with a VPN in TUN mode: a name that ends in `-tun` (`is_tun`). The built-in ones
    /// are the twins `tun_twin` makes.
    pub tun: bool,
}

impl Strategy {
    /// `zapret2:<name>`: what lists, tests, the registry and the CLI call it.
    pub fn full_name(&self) -> String {
        format!("{PREFIX}{}", self.name)
    }
}

/// `<zapret2 folder>\strategies`: with the engine, so that a new app version keeps them.
pub fn dir(home: &Path) -> PathBuf {
    home.join("strategies")
}

/// Moves `*.txt` of an older `data\zapret2` into the strategies folder; a name already there
/// stays as it is and its old file is left where it was. Returns the names moved.
pub fn migrate(old: &Path, home: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(old) else {
        return Vec::new();
    };
    let dir = dir(home);
    let mut moved = Vec::new();
    for path in entries.flatten().map(|entry| entry.path()) {
        let Some(file) = path.file_name().map(|file| file.to_owned()) else {
            continue;
        };
        let txt = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"));
        let target = dir.join(&file);
        if !txt || !path.is_file() || target.exists() {
            continue;
        }
        let done = std::fs::create_dir_all(&dir).and_then(|()| {
            std::fs::rename(&path, &target).or_else(|_| {
                // Another drive: copy, then remove.
                std::fs::copy(&path, &target).and_then(|_| std::fs::remove_file(&path))
            })
        });
        match done {
            Ok(()) => {
                log::info!("{} moved to {}", path.display(), target.display());
                moved.push(file.to_string_lossy().into_owned());
            }
            Err(err) => log::warn!(
                "{} not moved to {}: {err}",
                path.display(),
                target.display()
            ),
        }
    }
    moved
}

/// The files of the folder that are not strategies, with the reason: not `.txt`, named like a
/// built-in one, a name `save` would refuse, or unreadable.
pub fn skipped(home: &Path) -> Vec<(String, String)> {
    scan(home).map_or_else(|_| Vec::new(), |(_, skipped)| skipped)
}

/// The built-in ones, then the user's in natural order. A file that is not a strategy (see
/// `skipped`) is left out: logged, so that it does not stop the others from being listed, applied
/// or deleted.
pub fn list(home: &Path) -> anyhow::Result<Vec<Strategy>> {
    Ok(builtin().chain(scan(home)?.0).collect())
}

type Scan = (Vec<Strategy>, Vec<(String, String)>);

fn scan(home: &Path) -> anyhow::Result<Scan> {
    let dir = dir(home);
    let mut own = Vec::new();
    let mut skipped = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((own, skipped)),
        Err(err) => return Err(anyhow::Error::new(err).context(dir.display().to_string())),
    };
    for entry in entries {
        let path = entry?.path();
        if !path.is_file() {
            continue;
        }
        let file = path
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default();
        let txt = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"));
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default();
        let problem = if !txt {
            Some("only .txt files are strategies".to_owned())
        } else if is_builtin(stem) {
            Some("named like a built-in strategy".to_owned())
        } else if let Err(err) = zapret::validate_name(stem) {
            Some(format!("{err:#}"))
        } else {
            None
        };
        if let Some(problem) = problem {
            log::warn!(
                "{} is not a strategy and is skipped: {problem}",
                path.display()
            );
            skipped.push((file, problem));
            continue;
        }
        match zapret::read_text(&path) {
            Ok(text) => own.push(Strategy {
                name: stem.to_owned(),
                text: text.trim_start_matches('\u{feff}').to_owned(),
                builtin: false,
                flowseal_copy: false,
                tun: is_tun(stem),
            }),
            Err(err) => {
                log::warn!("{} cannot be read and is skipped: {err}", path.display());
                skipped.push((file, format!("cannot be read: {err}")));
            }
        }
    }
    own.sort_by_cached_key(|s| zapret::natural_key(&s.name));
    skipped.sort();
    Ok((own, skipped))
}

/// Each built-in strategy, followed on Windows by its TUN twin.
fn builtin() -> impl Iterator<Item = Strategy> {
    let table = |table: &'static [(&str, &str)], flowseal_copy| {
        table.iter().flat_map(move |(name, text)| {
            let strategy = Strategy {
                name: (*name).to_owned(),
                text: (*text).to_owned(),
                builtin: true,
                flowseal_copy,
                tun: false,
            };
            let twin = cfg!(windows).then(|| tun_twin(&strategy));
            std::iter::once(strategy).chain(twin)
        })
    };
    // Natural order: the copies are added in it by hand.
    table(&BUILTIN, false).chain(table(&FLOWSEAL, true))
}

/// `strategy` for a PC with a VPN in TUN mode: the same text, with the tunnel left out of
/// WinDivert's filter (`TUN_PLACEHOLDER`, `tun_filter`) by a line before the first option. Windows only: on Linux
/// nftables, not WinDivert, picks the packets (`nft`), and `--wf-*` options are dropped there.
pub fn tun_twin(strategy: &Strategy) -> Strategy {
    let mut text = String::new();
    let mut added = false;
    for line in strategy.text.trim_start_matches('\u{feff}').lines() {
        let trimmed = line.trim();
        if !added && !trimmed.is_empty() && !trimmed.starts_with('#') {
            text.push_str(&format!(
                "# TUN: the VPN tunnel ({}{}) is left out: winws2 takes its traffic once, on the network card.\n",
                PREFIX, strategy.name
            ));
            text.push_str(&format!("--wf-raw-filter=\"{TUN_PLACEHOLDER}\"\n"));
            added = true;
        }
        text.push_str(line);
        text.push('\n');
    }
    Strategy {
        name: format!("{}{TUN_SUFFIX}", strategy.name),
        text,
        builtin: strategy.builtin,
        flowseal_copy: strategy.flowseal_copy,
        tun: true,
    }
}

/// A name for a PC with a VPN in TUN mode: it ends in `-tun`, built-in or the user's.
pub fn is_tun(name: &str) -> bool {
    let name = name.strip_prefix(PREFIX).unwrap_or(name);
    name.len() > TUN_SUFFIX.len()
        && name
            .get(name.len() - TUN_SUFFIX.len()..)
            .is_some_and(|end| end.eq_ignore_ascii_case(TUN_SUFFIX))
}

fn is_builtin(name: &str) -> bool {
    BUILTIN.iter().chain(&FLOWSEAL).any(|(builtin, _)| {
        builtin.eq_ignore_ascii_case(name)
            || (cfg!(windows)
                && is_tun(name)
                && builtin.eq_ignore_ascii_case(&name[..name.len() - TUN_SUFFIX.len()]))
    })
}

/// The built-in zapret2 strategy that stands for a Flowseal `.bat` of 0.8.0: its copy of the same
/// name (`general (ALT11)` → `zapret2:general (ALT11)`), else `zapret2:general`.
pub fn flowseal_copy(flowseal_name: &str) -> String {
    let name = FLOWSEAL
        .iter()
        .chain(&BUILTIN)
        .map(|(name, _)| *name)
        .find(|name| name.eq_ignore_ascii_case(flowseal_name.trim()))
        .unwrap_or("general");
    format!("{PREFIX}{name}")
}

/// `name` without the prefix.
pub fn find(home: &Path, name: &str) -> anyhow::Result<Strategy> {
    list(home)?
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| anyhow::anyhow!("no zapret2 strategy named {name}"))
}

/// The name a save writes under (spec 5.2): a valid one, not a built-in one; new for `create`,
/// one of the user's otherwise.
pub fn claim(home: &Path, name: &str, create: bool) -> anyhow::Result<String> {
    let name = zapret::validate_name(name)?;
    anyhow::ensure!(
        !is_builtin(&name),
        "{PREFIX}{name} is built in: save a copy under another name"
    );
    let exists = list(home)?
        .iter()
        .any(|s| s.name.eq_ignore_ascii_case(&name));
    if create {
        anyhow::ensure!(!exists, "the name {name} is taken");
    } else {
        anyhow::ensure!(exists, "no zapret2 strategy of yours named {name}");
    }
    Ok(name)
}

/// `<zapret2 folder>\strategies\<name>.txt`, the text as it came.
pub fn write(home: &Path, name: &str, text: &str) -> anyhow::Result<()> {
    let dir = dir(home);
    std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
    let path = dir.join(format!("{name}.txt"));
    std::fs::write(&path, text).with_context(|| path.display().to_string())
}

/// The user's own, and not `active` (the registry's strategy name).
pub fn delete(home: &Path, name: &str, active: Option<&str>) -> anyhow::Result<()> {
    let strategy = find(home, name)?;
    let full = strategy.full_name();
    anyhow::ensure!(!strategy.builtin, "{full} is built in: it stays");
    anyhow::ensure!(
        !active.is_some_and(|active| active.eq_ignore_ascii_case(&full)),
        "{full} is the active strategy: apply another one first"
    );
    let path = dir(home).join(format!("{}.txt", strategy.name));
    std::fs::remove_file(&path).with_context(|| path.display().to_string())
}

/// The text as `winws2` arguments: lines that start with `#` dropped, the rest joined by spaces. A
/// `#` inside a line is zapret2's own (`#var`) and stays (spec 5.1). A BOM before the first line
/// goes too: `trim` keeps it, and it would hide that line's `#`.
pub fn args(text: &str) -> String {
    text.trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The game filter's ports when it is on: the whole unprivileged range, as Flowseal's default.
pub const GAME_PORTS: &str = "1024-65535";
/// The ports the game filter placeholders stand for when it is off: `12` never matches, as
/// `service.bat` writes it.
const GAME_PORTS_OFF: &str = "12";

/// The one command line of a text, for the test, the check and the service alike (spec 5.1):
/// `--chdir="<root>"`, then the arguments with the placeholders filled in. Every path placeholder
/// ends in the path separator. `%LISTS%` and `%BIN%` are the zapret2 folder's `lists` and `bin` (their missing
/// files written first, `ensure_files`); `%GameFilter%`, `%GameFilterTCP%` and `%GameFilterUDP%`
/// are the engine's game filter ports.
pub fn tail(engine: &Engine, text: &str) -> anyhow::Result<String> {
    ensure_files(engine)?;
    let dir = |path: PathBuf| format!("{}{}", path.display(), std::path::MAIN_SEPARATOR);
    let ports = if engine.game_filter() {
        GAME_PORTS
    } else {
        GAME_PORTS_OFF
    };
    let mut args = args(text);
    for (var, value) in [
        ("%LUA%", dir(engine.lua())),
        ("%FILES%", dir(engine.root().join("files"))),
        ("%LISTS%", dir(lists_dir(engine))),
        ("%BIN%", dir(bin_dir(engine))),
        ("%GameFilterTCP%", ports.to_owned()),
        ("%GameFilterUDP%", ports.to_owned()),
        ("%GameFilter%", ports.to_owned()),
    ] {
        args = replace_ci(&args, var, &value);
    }
    Ok(format!("--chdir=\"{}\" {args}", engine.root().display()))
}

/// A lenient first pass over what `--dry-run` cannot see (spec 5.3), not winws2's own option
/// parsing: every `--lua-desync=<function>` must be defined as `function <name>(` in some
/// `lua\*.lua` (one this strategy loads or not), in `--lua-init=<code>` or in a
/// `--lua-init=@<file>`; and the line has no `\"`, which a placeholder right before a quote makes.
/// Only the `--option=value` spelling is read, and quotes just group (`"--lua-desync=x"` and
/// `--lua-init="@C:\My Lua\x.lua"` read as without them): single-dash, abbreviated and
/// space-separated options are not seen. A circular profile must number its variants 1, 2, ...
/// (`circular::analyze`'s errors). `--intercept=0` (step 3) is the real check.
pub fn check(engine: &Engine, tail: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !tail.contains("\\\""),
        "the command line has \\\" (a path ending in \\ right before a quote), which winws2 reads as a quote inside the value: {tail}"
    );
    let lua = engine.lua();
    let mut sources = Vec::new();
    for entry in std::fs::read_dir(&lua).with_context(|| lua.display().to_string())? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "lua") {
            sources.push(zapret::read_text(&path).with_context(|| path.display().to_string())?);
        }
    }
    let tokens: Vec<String> = quoted_tokens(tail)
        .into_iter()
        .map(|token| token.replace('"', ""))
        .collect();
    for init in tokens.iter().filter_map(|t| t.strip_prefix("--lua-init=")) {
        match init.strip_prefix('@') {
            Some(file) => {
                let path = engine.root().join(file);
                sources.push(
                    zapret::read_text(&path)
                        .with_context(|| format!("--lua-init file {}", path.display()))?,
                );
            }
            None => sources.push(init.to_owned()),
        }
    }
    let mut missing: Vec<&str> = tokens
        .iter()
        .filter_map(|t| t.strip_prefix("--lua-desync="))
        .map(|call| call.split(':').next().unwrap_or_default())
        .filter(|function| {
            let definition = format!("function {function}(");
            !sources.iter().any(|source| source.contains(&definition))
        })
        .collect();
    missing.sort_unstable();
    missing.dedup();
    anyhow::ensure!(
        missing.is_empty(),
        "--lua-desync calls {}, which no lua\\*.lua file and no --lua-init defines",
        missing.join(", ")
    );
    let circular = crate::circular::analyze(tail);
    anyhow::ensure!(circular.errors.is_empty(), "{}", circular.errors.join("\n"));
    Ok(())
}

/// The global part (`--wf-*`, `--ipcache-*`, `--lua-init`, `--blob`) and the profiles between
/// `--new`s, for the card (spec 8).
pub fn split(args: &str) -> (String, Vec<String>) {
    let tokens = quoted_tokens(args);
    let global = |token: &String| {
        ["--wf-", "--ipcache-", "--lua-init", "--blob"]
            .iter()
            .any(|prefix| token.starts_with(prefix))
    };
    let profiles = tokens
        .split(|token| token == "--new" || token.starts_with("--new="))
        .map(|profile| {
            profile
                .iter()
                .filter(|token| !global(token))
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|profile| !profile.is_empty())
        .collect();
    let global = tokens
        .iter()
        .filter(|token| global(token))
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    (global, profiles)
}
