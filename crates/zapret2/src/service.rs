//! The check that runs the engine and the `zapret2` service (zapret2 spec 5.3, 6).
//! `zapret::service` does the `sc`/`systemctl` work; this module knows what zapret2 needs from it.
//! On Linux `nfqws2` gets the arguments `nft::translate` makes, and its queue the table
//! `nft::table_for` builds; an install is one root batch (one sudo/pkexec).

use anyhow::Context as _;
#[cfg(windows)]
use std::os::windows::process::CommandExt as _;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use zapret::service::{self, QuickCheck, SERVICE2};

use crate::Engine;
use crate::strategies::{self, Strategy};

/// `--dry-run` goes last: before an option it does not know, it ends with code 1 and says
/// nothing. `--wf-dup-check=0` lets it pass next to a running winws2 with the same filter.
#[cfg(windows)]
pub fn dry_run_args(tail: &str) -> String {
    format!("{tail} --wf-dup-check=0 --dry-run")
}

/// `--dry-run` goes last (see the Windows one); nfqws2 has no WinDivert filter to duplicate.
#[cfg(target_os = "linux")]
pub fn dry_run_args(tail: &str) -> String {
    format!("{tail} --dry-run")
}

/// The tail as this system's engine reads it: on Windows with the TUN filter filled in
/// (`strategies::runtime`); on Linux without `--wf-*`, with the queue (`nft::translate`).
#[cfg(windows)]
fn engine_args(tail: &str) -> anyhow::Result<String> {
    Ok(strategies::runtime(tail))
}

#[cfg(target_os = "linux")]
fn engine_args(tail: &str) -> anyhow::Result<String> {
    Ok(crate::nft::translate(tail)?.args)
}

/// Lua starts for real behind an empty WinDivert filter: traffic is not touched.
pub fn intercept_args(tail: &str) -> String {
    format!("{tail} --intercept=0")
}

/// The service's `binPath`: `"<winws2.exe>" <tail>`, the TUN filter filled in (`strategies::runtime`).
#[cfg(windows)]
pub fn bin_path(engine: &Engine, tail: &str) -> String {
    format!(
        "\"{}\" {}",
        engine.exe().display(),
        strategies::runtime(tail)
    )
}

/// The service's `ExecStart`: the engine and `tail` (as the engine reads it) split the way
/// `run` splits them, quoted so that systemd splits them back the same (`exec_line`).
#[cfg(target_os = "linux")]
pub fn bin_path(engine: &Engine, tail: &str) -> String {
    let mut argv = vec![engine.exe().display().to_string()];
    argv.extend(zapret::spawn_tokens(tail));
    service::exec_line(&argv)
}

/// What a Linux install writes: the unit's `ExecStart` and the nftables table.
#[cfg(target_os = "linux")]
pub fn service_plan(engine: &Engine, tail: &str) -> anyhow::Result<(String, String)> {
    let translated = crate::nft::translate(tail)?;
    let table = crate::nft::table_for(&translated, engine.excluded_ports())?;
    Ok((bin_path(engine, &translated.args), table))
}

/// The whole check (spec 5.3), to the first failure: the static one, `--dry-run`,
/// `--intercept=0`. Runs the engine, so it needs admin rights (Windows) or its capabilities
/// (Linux). An error carries the engine's whole output.
pub fn validate(engine: &Engine, tail: &str) -> anyhow::Result<()> {
    strategies::check(engine, tail)?;
    let tail = &engine_args(tail)?;
    let dry = run(engine, &dry_run_args(tail))?;
    let verified = [&dry.stdout, &dry.stderr]
        .iter()
        .any(|text| text.contains("command line parameters verified"));
    anyhow::ensure!(
        dry.success() && verified,
        "{} --dry-run did not accept the strategy:\n{}",
        crate::EXE,
        dry.describe()
    );
    let init = run(engine, &intercept_args(tail))?;
    anyhow::ensure!(
        init.success(),
        "{} --intercept=0 failed{}:\n{}",
        crate::EXE,
        if init.code == Some(87) {
            " to start the Lua code"
        } else {
            ""
        },
        init.describe()
    );
    Ok(())
}

fn run(engine: &Engine, args: &str) -> anyhow::Result<exec::Output> {
    let mut cmd = Command::new(engine.exe());
    #[cfg(windows)]
    cmd.raw_arg(args);
    #[cfg(target_os = "linux")]
    cmd.args(zapret::spawn_tokens(args));
    cmd.current_dir(engine.root());
    exec::run(&mut cmd, Duration::from_secs(30), None)
        .with_context(|| format!("starting {} {args}", engine.exe().display()))
}

/// Steps 2–5 of spec 6: the previous `zapret2` gone, TCP timestamps on (as Flowseal does),
/// `zapret2` created and started, its strategy recorded. Flowseal's `zapret` is left to the system
/// checks, which name it a conflict and remove it at the user's word. On Linux the queue's table
/// file goes first: the unit applies it at its start.
#[cfg(windows)]
pub fn install(engine: &Engine, strategy: &Strategy, tail: &str) -> anyhow::Result<()> {
    service::stop_and_delete(SERVICE2)?;
    zapret::procs::kill_all(service::WINWS2)?;
    let _ = service::enable_tcp_timestamps();
    service::create(SERVICE2, &bin_path(engine, tail), true)?;
    service::start(SERVICE2)?;
    service::set_strategy_of(SERVICE2, &strategy.full_name())
}

/// Linux: the same in one root batch, so one sudo/pkexec: `zapret2` stopped, every other
/// nfqws2 ended, TCP timestamps on (only when off), the `zapret-bypass` group, the table file
/// the unit applies, the unit written over, reloaded, enabled and restarted.
#[cfg(target_os = "linux")]
pub fn install(engine: &Engine, strategy: &Strategy, tail: &str) -> anyhow::Result<()> {
    let (exec, table) = service_plan(engine, tail)?;
    let mut batch = zapret::root::Batch::new();
    batch.try_run(&["systemctl", "stop", "zapret2.service"]);
    batch.try_run(&["pkill", "-KILL", "-x", service::WINWS2]);
    if service::tcp_timestamps() != Some(true) {
        batch.try_run(&["sysctl", "-w", "net.ipv4.tcp_timestamps=1"]);
    }
    crate::nft::add_group(&mut batch);
    batch.write(Path::new(crate::nft::CONFIG), &table)?;
    service::add_replace(&mut batch, SERVICE2, &exec, true, true)?;
    batch.exec()?;
    service::set_strategy_of(SERVICE2, &strategy.full_name())
}

/// The check of «Применить» (spec 6), run before any snapshot so that a failure changes nothing.
pub fn prepare(engine: &Engine, home: &Path, name: &str) -> anyhow::Result<(Strategy, String)> {
    let strategy = strategies::find(home, name)?;
    let tail = strategies::tail(engine, &strategy.text)?;
    validate(engine, &tail)?;
    windivert_canary(engine)?;
    Ok((strategy, tail))
}

/// The marker of `windivert_canary`'s refusal, for the window's text.
pub const CANARY_REFUSED: &str = "nothing was stopped";

/// Whether WinDivert opens a real filter now, before anything stops zapret2. Once WinDivert is stuck
/// (`FWP_E_IN_USE`) no new handle opens until Windows restarts, while a running service keeps working: stopping it
/// for a test run, an apply or a restart would leave zapret off. `--intercept=0` does not tell (its empty filter
/// opens); this is a winws2 with a real filter no packet matches (TCP from port 1 to port 1), stopped once it
/// captures or after 5 s. Only `FWP_E_IN_USE` refuses: any other failure is logged and the action goes on.
#[cfg(windows)]
pub fn windivert_canary(engine: &Engine) -> anyhow::Result<()> {
    let tail = format!(
        "--chdir=\"{}\" --wf-tcp-out=1 --wf-raw-filter=\"tcp.SrcPort == 1 and tcp.DstPort == 1\" --wf-dup-check=0",
        engine.root().display()
    );
    let mut winws = match zapret::procs::Winws::start(engine.exe(), engine.root(), &tail) {
        Ok(winws) => winws,
        Err(err) => {
            log::warn!("the WinDivert check did not start: {err}");
            return Ok(());
        }
    };
    match winws.wait_ready(Duration::from_secs(5)) {
        Ok(()) => {
            winws.stop();
            Ok(())
        }
        Err(output) if output.contains("referenced by other objects") => anyhow::bail!(
            "WinDivert does not open a new filter (FWP_E_IN_USE) until Windows restarts; {CANARY_REFUSED}: the running zapret2 service keeps working"
        ),
        Err(output) => {
            log::warn!("the WinDivert check failed, going on: {output}");
            Ok(())
        }
    }
}

#[cfg(not(windows))]
pub fn windivert_canary(_engine: &Engine) -> anyhow::Result<()> {
    Ok(())
}

/// «Применить» after `prepare`: the service, and after 2 s the quick check (spec 6).
pub fn install_checked(
    engine: &Engine,
    strategy: &Strategy,
    tail: &str,
) -> anyhow::Result<QuickCheck> {
    install(engine, strategy, tail)?;
    std::thread::sleep(Duration::from_secs(2));
    Ok(service::quick_check())
}

/// «Применить» for `zapret2:<name>`: the check while nothing has changed yet, then the service.
pub fn apply(engine: &Engine, home: &Path, name: &str) -> anyhow::Result<QuickCheck> {
    let (strategy, tail) = prepare(engine, home, name)?;
    install_checked(engine, &strategy, &tail)
}

/// `save_zapret2` before the file (spec 5.2): the name, `create` against what exists, the whole
/// check. Returns the claimed name and the command line.
pub fn check_save(
    engine: &Engine,
    home: &Path,
    name: &str,
    text: &str,
    create: bool,
) -> anyhow::Result<(String, String)> {
    let name = strategies::claim(home, name, create)?;
    let tail = strategies::tail(engine, text)?;
    validate(engine, &tail)?;
    Ok((name, tail))
}

/// `save_zapret2` up to the file (spec 5.2): `check_save`, then the file. Returns what was saved
/// and its command line, for a service that runs it.
pub fn save(
    engine: &Engine,
    home: &Path,
    name: &str,
    text: &str,
    create: bool,
) -> anyhow::Result<(Strategy, String)> {
    let (name, tail) = check_save(engine, home, name, text, create)?;
    strategies::write(home, &name, text)?;
    let saved = Strategy {
        tun: strategies::is_tun(&name),
        name,
        text: text.to_owned(),
        builtin: false,
        flowseal_copy: false,
    };
    Ok((saved, tail))
}
