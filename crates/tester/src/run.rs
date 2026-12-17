//! A test run (spec 7.3): snapshot, zapret2 stopped, each strategy started as winws2 (zapret2
//! spec 7) directly with the arguments «Применить» would install, the checks, everything put back.

use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use probe::curl::CheckKind;
use zapret::service::{SERVICE, SERVICE2};
use zapret::snapshot::{Snapshot, pending_path};
use zapret::targets::Target;
use zapret2::Engine;

use crate::dpi::DpiTarget;
use crate::engine;
use crate::model::{DpiTargetResult, Score, StrategyResult, Suite, TargetResult, TestRun};

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct Request {
    pub suite: Suite,
    /// Strategy names, in the order to run them.
    pub strategies: Vec<String>,
    /// Passes over the list, `1..=MAX_REPEATS`; a request from before repeats has one.
    #[serde(default = "one")]
    pub repeats: u32,
}

fn one() -> u32 {
    1
}

pub const MAX_REPEATS: u32 = 5;

impl Request {
    /// What `run` refuses before it touches anything.
    pub fn check(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.strategies.is_empty(), "no strategies to test");
        anyhow::ensure!(
            (1..=MAX_REPEATS).contains(&self.repeats),
            "repeats must be from 1 to {MAX_REPEATS}, not {}",
            self.repeats
        );
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, specta::Type)]
#[serde(tag = "kind")]
pub enum Progress {
    /// Strategy `index` (from 0) of `total` starts, in pass `pass` (from 0) of `passes`.
    Strategy {
        index: u32,
        total: u32,
        name: String,
        pass: u32,
        passes: u32,
    },
    /// A strategy's passes so far, aggregated (`rank::aggregate`).
    Done {
        result: Box<StrategyResult>,
    },
    Restoring,
}

/// What can fail is checked and fetched first, while zapret still works; then the state is saved,
/// zapret stopped and the strategies run. The state is put back even when something panics (the
/// panic goes on afterwards).
pub fn run(
    engine2: Option<&Engine>,
    data_dir: &Path,
    request: &Request,
    socks5: Option<&str>,
    cancel: &AtomicBool,
    progress: &(dyn Fn(Progress) + Sync),
) -> anyhow::Result<TestRun> {
    request.check()?;
    zapret2_only(request)?;
    let zapret2_version = zapret2_version(engine2, request)?;
    anyhow::ensure!(
        probe::curl::available(),
        "{}",
        if cfg!(windows) {
            "curl.exe was not found: the tests need Windows 10 1803 or newer"
        } else {
            "curl was not found: install it with the package manager"
        }
    );
    let id = exec::LocalTime::now().stamp();
    // A Cancel or Exit while the DPI suite downloads: zapret is not touched at all.
    let not_canceled = || -> anyhow::Result<()> {
        anyhow::ensure!(
            !cancel.load(Ordering::Relaxed),
            "the test run was canceled before anything changed"
        );
        Ok(())
    };
    not_canceled()?;
    let work = prepare(data_dir, request, socks5)?;
    // While zapret2 still runs: a stuck WinDivert would fail every strategy and then the restore.
    if let Some(engine) = engine2 {
        zapret2::service::windivert_canary(engine)?;
    }
    not_canceled()?;
    let pending = pending_path(data_dir);
    // An earlier pending.json is restored first; when that fails nothing starts (spec 10).
    let snapshot = zapret::snapshot::begin("tests", &pending)?;
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let outcome = run_strategies(engine2, request, &work, cancel, progress);
        let canceled = cancel.load(Ordering::Relaxed);
        progress(Progress::Restoring);
        (outcome, canceled)
    }));
    let restore_error = snapshot.restore().err().map(|err| format!("{err:#}"));
    match &restore_error {
        // Put back: the file has done its job.
        None => {
            if let Err(err) = Snapshot::clear(&pending) {
                log::error!("{} not removed: {err:#}", pending.display());
            }
        }
        // Not put back: the file stays, the next start or the next operation restores it.
        Some(err) => log::error!(
            "the state before the tests is not back, {} stays: {err}",
            pending.display()
        ),
    }
    let (outcome, canceled) = match ran {
        Ok(done) => done,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    let mut strategies = match outcome {
        Ok(strategies) => strategies,
        Err(err) => {
            return Err(match restore_error {
                Some(restore) => anyhow::anyhow!(
                    "{err:#}\n\nthe previous state was not restored either: {restore}"
                ),
                None => err,
            });
        }
    };
    crate::rank::sort(request.suite, &mut strategies);
    let run = TestRun {
        id,
        suite: request.suite,
        zapret2_version,
        canceled,
        restore_error,
        strategies,
    };
    crate::history::save(&crate::history::dir(data_dir), &run)?;
    Ok(run)
}

/// The engine version for the run's record. A `zapret2:` strategy without a working engine stops
/// the run here, before anything changes (zapret2 spec 7).
pub fn zapret2_version(
    engine2: Option<&Engine>,
    request: &Request,
) -> anyhow::Result<Option<String>> {
    if !request
        .strategies
        .iter()
        .any(|name| zapret2::strip_prefix(name).is_some())
    {
        return Ok(None);
    }
    let engine = engine2
        .ok_or_else(|| anyhow::anyhow!("the zapret2 folder is not set: choose it in Settings"))?;
    Ok(Some(engine.version()?.text))
}

/// A name without the `zapret2:` prefix (a Flowseal `.bat` of 0.8.0) stops the run here, before
/// anything changes.
pub fn zapret2_only(request: &Request) -> anyhow::Result<()> {
    if let Some(name) = request
        .strategies
        .iter()
        .find(|name| zapret2::strip_prefix(name).is_none())
    {
        anyhow::bail!(
            "{name} is not a zapret2 strategy: Flowseal's strategies are built in as {}<name>",
            zapret2::PREFIX
        );
    }
    Ok(())
}

/// What every strategy is checked against.
enum Work {
    /// Targets with their `extra` flag.
    Standard(Vec<(Target, bool)>),
    Dpi(Vec<DpiTarget>, PathBuf),
}

/// Reads or downloads what the checks need. The DPI suite takes up to a minute to fetch and needs
/// the bypass, so this runs before zapret is stopped, and a failure leaves nothing to restore.
fn prepare(data_dir: &Path, request: &Request, socks5: Option<&str>) -> anyhow::Result<Work> {
    Ok(match request.suite {
        Suite::Standard => {
            let targets = zapret::targets::defaults();
            let extra = crate::rank::extra_targets(&targets);
            Work::Standard(
                targets
                    .into_iter()
                    .map(|t| (t, false))
                    .chain(extra.into_iter().map(|t| (t, true)))
                    .collect(),
            )
        }
        Suite::Dpi => {
            let cache = data_dir.join("cache");
            let targets = crate::dpi::load(&cache, socks5)?;
            let payload = cache.join("dpi-payload.bin");
            probe::curl::write_payload(&payload)?;
            Work::Dpi(targets, payload)
        }
    })
}

fn run_strategies(
    engine2: Option<&Engine>,
    request: &Request,
    work: &Work,
    cancel: &AtomicBool,
    progress: &(dyn Fn(Progress) + Sync),
) -> anyhow::Result<Vec<StrategyResult>> {
    // `zapret` too, when it is there: nothing else may filter while a strategy is measured. On
    // Windows it is Flowseal's, a conflict (the system checks) not started again afterwards; on
    // Linux bol-van's own, which the snapshot starts again if it ran (`foreign_running`).
    for service in [SERVICE, SERVICE2] {
        zapret::service::stop(service)?;
    }
    engine::stop_engines()?;
    // As «Применить» does (`service::install`): strategies with `fooling=ts` need them.
    if zapret::service::tcp_timestamps() == Some(false)
        && let Err(err) = zapret::service::enable_tcp_timestamps()
    {
        log::warn!("TCP timestamps stay off for the tests: {err:#}");
    }
    warm_dns(work);
    // One table for the run, gone when this returns or unwinds: before `run` restores the
    // snapshot, whose service puts its own table back. Refused (pkexec denied): the run fails.
    #[cfg(target_os = "linux")]
    let _queue = engine::queue_table(engine2, &request.strategies)?;
    let total = request.strategies.len() as u32;
    let mut done: Vec<Vec<StrategyResult>> = vec![Vec::new(); request.strategies.len()];
    // N whole passes over the list, not N runs of one strategy back to back: the network drifts
    // over minutes, and interleaving spreads that drift over every strategy instead of handing a
    // bad minute to whichever one ran then.
    'passes: for pass in 0..request.repeats {
        for (index, name) in request.strategies.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                break 'passes;
            }
            progress(Progress::Strategy {
                index: index as u32,
                total,
                name: name.clone(),
                pass,
                passes: request.repeats,
            });
            // Nothing of either engine may filter while this one is measured: the previous
            // strategy's process has exited (`Winws::stop` waits), and this catches any other.
            engine::stop_engines()?;
            let result = run_one(engine2, name, work, cancel);
            if cancel.load(Ordering::Relaxed) {
                break 'passes; // cut short: not a result
            }
            done[index].push(result);
            progress(Progress::Done {
                result: Box::new(crate::rank::aggregate(done[index].clone())),
            });
        }
    }
    Ok(whole_passes(done)
        .into_iter()
        .map(crate::rank::aggregate)
        .collect())
}

/// The passes of a canceled run that count: a strategy with one pass more than another would sum
/// more checks, so a pass cut short is dropped, unless it is the first (then the strategies it
/// reached are the run, as without repeats). Strategies without a pass are left out.
pub fn whole_passes(mut done: Vec<Vec<StrategyResult>>) -> Vec<Vec<StrategyResult>> {
    let whole = done.iter().map(Vec::len).min().unwrap_or(0);
    if whole > 0 {
        for passes in &mut done {
            passes.truncate(whole);
        }
    }
    done.retain(|passes| !passes.is_empty());
    done
}

/// curl's `time_total` includes the name lookup, and Windows caches names for every process: the
/// first strategy to ask would pay it alone. Resolved once here, with neither engine running.
/// ponytail: an entry whose TTL ends mid-run is looked up again by whichever strategy runs then;
/// repeats spread that.
fn warm_dns(work: &Work) {
    use std::net::ToSocketAddrs as _;
    let hosts: Vec<String> = match work {
        Work::Standard(targets) => targets
            .iter()
            .filter_map(|(target, _)| target.url.as_deref())
            .map(|url| zapret::targets::url_host(url).to_owned())
            .collect(),
        Work::Dpi(targets, _) => targets.iter().map(|t| t.host.clone()).collect(),
    };
    par_map(&hosts, parallelism(), |host| {
        let _ = (host.as_str(), 443).to_socket_addrs();
    });
}

fn run_one(
    engine2: Option<&Engine>,
    name: &str,
    work: &Work,
    cancel: &AtomicBool,
) -> StrategyResult {
    let mut result = StrategyResult {
        name: name.to_owned(),
        args_sha256: String::new(),
        launch_error: None,
        targets: Vec::new(),
        dpi: Vec::new(),
        score: Score::default(),
        passes: Vec::new(),
    };
    let launch = match engine::launch(engine2, name) {
        Ok(launch) => launch,
        Err(err) => {
            result.launch_error = Some(format!("{err:#}"));
            return result;
        }
    };
    result.args_sha256 = launch.sha256.clone();
    let mut winws = match engine::start(&launch) {
        Ok(winws) => winws,
        Err(err) => {
            result.launch_error = Some(format!("{err:#}"));
            return result;
        }
    };
    // A winws2 whose Lua failed is gone by now: nothing to check.
    if !(launch.zapret2 && winws.exited().is_some()) {
        let workers = parallelism();
        match work {
            Work::Standard(targets) => {
                result.targets = par_map(targets, workers, |(target, extra)| {
                    check_target(target, *extra, cancel)
                });
                result.score = crate::rank::score_standard(&result.targets);
            }
            Work::Dpi(targets, payload) => {
                result.dpi = par_map(targets, workers, |target| {
                    check_dpi(target, payload, cancel)
                });
                result.score = crate::rank::score_dpi(&result.dpi);
            }
        }
    }
    // Read after `stop`, which waits for the readers: the output is whole.
    let exited = winws.exited();
    let output = winws.stop();
    result.launch_error = if launch.zapret2 {
        lua_failure(exited, &output)
    } else {
        exited.map(|status| format!("winws exited during the checks ({status}):\n{output}"))
    };
    result
}

/// winws2 prints its ready line before its Lua starts. One that has ended, or printed `LUA ERROR`
/// (a strategy that fails on every packet does nothing), did not run the strategy: a launch error
/// with its whole output, or a strategy that did nothing would rank above working ones (zapret2
/// spec 7). Exit code 87 is a failed Lua start.
pub fn lua_failure(exited: Option<ExitStatus>, output: &str) -> Option<String> {
    if let Some(status) = exited {
        return Some(format!("winws2 exited ({status}):\n{output}"));
    }
    output
        .contains("LUA ERROR")
        .then(|| format!("winws2 printed LUA ERROR:\n{output}"))
}

/// The checks a target gets, and whether it is pinged. The DbD game server drops ICMP (a sure 1 s
/// timeout) and does not speak TLS 1.3 (a sure UNSUP): it gets HTTP and TLS 1.2 only.
pub fn checks_for(target: &Target) -> (&'static [CheckKind], bool) {
    let dbd = target.url.as_deref().is_some_and(|url| {
        zapret::targets::url_host(url).eq_ignore_ascii_case(crate::rank::DBD[0])
    });
    if dbd {
        (&[CheckKind::Http, CheckKind::Tls12], false)
    } else {
        (&CheckKind::ALL, true)
    }
}

/// The curl checks and the ping are network waits: run together they take the longest one, not
/// their sum.
fn check_target(target: &Target, extra: bool, cancel: &AtomicBool) -> TargetResult {
    let (kinds, ping) = checks_for(target);
    let (checks, ping_ms) = std::thread::scope(|scope| {
        let checks: Vec<_> = match &target.url {
            Some(url) => kinds
                .iter()
                .map(|kind| scope.spawn(move || probe::curl::check(url, *kind, Some(cancel))))
                .collect(),
            None => Vec::new(),
        };
        let ping_ms = ping
            .then(|| probe::ping::ping(&target.ping, 1000))
            .flatten();
        let checks = checks
            .into_iter()
            .map(|check| check.join().expect("a curl check does not panic"))
            .collect();
        (checks, ping_ms)
    });
    TargetResult {
        name: target.name.clone(),
        url: target.url.clone(),
        extra,
        checks,
        ping_ms,
    }
}

/// One check at a time: each sends the payload to a host of someone else's, and three uploads at
/// once to one server would look like more load than the suite means to put on it.
fn check_dpi(target: &DpiTarget, payload: &Path, cancel: &AtomicBool) -> DpiTargetResult {
    let checks = CheckKind::ALL
        .iter()
        .map(|kind| probe::curl::dpi_check(&target.host, *kind, payload, Some(cancel)))
        .collect();
    DpiTargetResult {
        id: target.id.clone(),
        provider: target.provider.clone(),
        country: target.country.clone(),
        host: target.host.clone(),
        checks,
    }
}

/// `min(32, max(16, cores × 2))` targets at a time (spec 7.1): the workers only wait on the
/// network, so more of them than cores still cut the wall time.
pub fn parallelism() -> usize {
    std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .saturating_mul(2)
        .clamp(16, 32)
}

/// `f` over `items` on `workers` threads; the results keep the input order.
pub fn par_map<T: Sync, R: Send>(
    items: &[T],
    workers: usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<R>>> = items.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..workers.clamp(1, items.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    *slots[i].lock().unwrap() = Some(f(item));
                }
            });
        }
    });
    slots
        .into_iter()
        .map(|slot| slot.into_inner().unwrap().expect("every slot is filled"))
        .collect()
}
