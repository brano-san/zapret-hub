//! Zapret Hub's own updates: the latest release of brano-san/zapret-hub, its package for this
//! system checked against the release's `SHA256SUMS` (else the digest GitHub computed), unpacked
//! next to the hub's program, the files swapped in by renaming (a running program can be renamed,
//! not overwritten), and the new hub started. It waits for this one to end before it takes over:
//! the single-instance lock would hand it back otherwise. Only this repository and its asset names:
//! nothing the page or the pipe sends becomes a URL.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use tauri::{AppHandle, Manager as _};

use crate::actions;
use crate::dto::{NoticeLevel, UpdateStatus};
use crate::settings::UpdateMode;
use crate::state::lock;

const API_URL: &str = "https://api.github.com/repos/brano-san/zapret-hub/releases/latest";
const DOWNLOAD_PREFIX: &str = "https://github.com/brano-san/zapret-hub/releases/download/";

/// `--updated-from=<pid>`: the hub that installed this one; it is waited for.
pub const UPDATED_FROM: &str = "--updated-from=";
/// The window stays closed: it was when the update started.
pub const TRAY: &str = "--tray";

/// Next to the program, so the swap is a rename on one disk.
const STAGING: &str = ".zapret-hub-update";
/// What a replaced file is renamed to, a number after it when an older one is still locked.
const OLD: &str = ".zapret-hub-old";

/// The first check waits for the network and the service to settle after a start.
const FIRST_CHECK: Duration = Duration::from_secs(2 * 60);
/// How often the loop looks at the setting and the clock.
const TICK: Duration = Duration::from_secs(10 * 60);
/// How often GitHub is asked.
const EVERY: Duration = Duration::from_secs(12 * 60 * 60);
/// How long a new hub waits for the old one to end.
const HANDOVER: Duration = Duration::from_secs(60);

/// This system's package of version `version`, as `tools/package.*` names it.
#[cfg(windows)]
fn package(version: &str) -> String {
    format!("zapret-hub-{version}.zip")
}

#[cfg(not(windows))]
fn package(version: &str) -> String {
    format!("zapret-hub-{version}-linux-x86_64.tar.gz")
}

/// `1.2.3` or `v1.2.3`; anything else (a pre-release, a date) is not a version here.
fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let text = text.strip_prefix('v').unwrap_or(text);
    let mut parts = text.split('.').map(|part| {
        (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse().ok())
            .flatten()
    });
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

/// `latest` is a later version than `current`.
fn newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(latest), Some(current)) => latest > current,
        _ => false,
    }
}

fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Where the package's SHA-256 comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Sum {
    /// The URL of the release's `SHA256SUMS`.
    File(String),
    /// The digest GitHub computed for the asset.
    Digest(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Release {
    version: String,
    asset: String,
    url: String,
    sum: Sum,
}

/// The release in the answer of `releases/latest`: its version, this system's package and where
/// its checksum comes from. A package with no checksum is refused; each URL must be a download of
/// this repository.
fn select(json: &str) -> anyhow::Result<Release> {
    let value: serde_json::Value =
        serde_json::from_str(json).context("GitHub answered with something other than JSON")?;
    let tag = value["tag_name"]
        .as_str()
        .context("the GitHub answer has no tag_name")?;
    let (major, minor, patch) =
        parse_version(tag).with_context(|| format!("unexpected release tag {tag:?}"))?;
    let version = format!("{major}.{minor}.{patch}");
    let asset = |name: &str| {
        value["assets"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|asset| asset["name"].as_str() == Some(name))
    };
    let url = |asset: &serde_json::Value| {
        let url = asset["browser_download_url"].as_str().unwrap_or_default();
        anyhow::ensure!(
            url.starts_with(DOWNLOAD_PREFIX),
            "{} points outside brano-san/zapret-hub: {url}",
            asset["name"].as_str().unwrap_or_default()
        );
        Ok(url.to_owned())
    };
    let name = package(&version);
    let build =
        asset(&name).with_context(|| format!("release {tag} has no {name} for this system"))?;
    let sum = match asset("SHA256SUMS") {
        Some(sums) => Sum::File(url(sums)?),
        None => Sum::Digest(
            build["digest"]
                .as_str()
                .and_then(zapret::release::digest_hex)
                .with_context(|| {
                    format!("release {tag} has no SHA256SUMS or digest for {name}: not installed unchecked")
                })?,
        ),
    };
    Ok(Release {
        version,
        url: url(build)?,
        asset: name,
        sum,
    })
}

/// What the last check and install found.
#[derive(Default)]
struct Known {
    latest: Option<Release>,
    checked: Option<String>,
    error: Option<String>,
    /// The version a notice was last given for: one per version, not one per check.
    told: Option<String>,
    /// The version an automatic install last failed for: not tried again until the next check
    /// (12 hours, or «Проверить обновления»).
    failed: Option<String>,
}

static KNOWN: Mutex<Known> = Mutex::new(Known {
    latest: None,
    checked: None,
    error: None,
    told: None,
    failed: None,
});
static INSTALLING: AtomicBool = AtomicBool::new(false);

pub fn status() -> UpdateStatus {
    let known = lock(&KNOWN);
    let latest = known.latest.as_ref().map(|release| release.version.clone());
    UpdateStatus {
        current: current().to_owned(),
        available: latest.as_deref().is_some_and(|v| newer(v, current())),
        latest,
        checked: known.checked.clone(),
        error: known.error.clone(),
        installing: INSTALLING.load(Ordering::SeqCst),
    }
}

fn now() -> String {
    let time = exec::LocalTime::now();
    format!("{} {}", time.date(), time.clock())
}

/// Asks GitHub for the latest release and keeps what it said.
fn fetch_latest(app: &AppHandle) -> anyhow::Result<Release> {
    let socks5 = actions::state(app).socks5();
    let found = probe::curl::fetch_text(API_URL, socks5.as_deref()).and_then(|json| select(&json));
    let mut known = lock(&KNOWN);
    known.checked = Some(now());
    match &found {
        Ok(release) => {
            // A check that went through may install again what failed before.
            known.failed = None;
            known.latest = Some(release.clone());
            known.error = None;
        }
        Err(err) => known.error = Some(format!("{err:#}")),
    }
    drop(known);
    actions::changed(app);
    found
}

pub fn check(app: &AppHandle) -> anyhow::Result<UpdateStatus> {
    let release = fetch_latest(app)?;
    log::info!(
        "update check: Zapret Hub {} is the latest, this is {}",
        release.version,
        current()
    );
    Ok(status())
}

/// The latest release over this hub, which then ends: the new one starts in its place. Refused
/// while tests or diagnostics run.
pub fn install(app: &AppHandle) -> anyhow::Result<UpdateStatus> {
    struct Done;
    impl Drop for Done {
        fn drop(&mut self) {
            INSTALLING.store(false, Ordering::SeqCst);
        }
    }
    anyhow::ensure!(
        INSTALLING
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok(),
        "an update is already being installed"
    );
    let _done = Done;
    actions::changed(app);
    let installed = install_latest(app);
    if let Err(err) = &installed {
        log::error!("update not installed: {err:#}");
        lock(&KNOWN).error = Some(format!("{err:#}"));
    }
    actions::changed(app);
    installed.map(|()| status())
}

fn install_latest(app: &AppHandle) -> anyhow::Result<()> {
    let state = actions::state(app);
    anyhow::ensure!(!state.testing(), "a test run is going: update once it ends");
    state.not_diagnosing()?;
    let release = fetch_latest(app)?;
    anyhow::ensure!(
        newer(&release.version, current()),
        "Zapret Hub {} is the latest version",
        current()
    );
    let exe = crate::exe().context("cannot find the hub's program")?;
    let dir = exe
        .parent()
        .context("the hub's program has no folder")?
        .to_path_buf();
    let name = exe
        .file_name()
        .context("the hub's program has no name")?
        .to_owned();
    let socks5 = state.socks5();
    let root = state.download(|cancel| fetch(&release, &dir, &name, socks5.as_deref(), cancel));
    let swapped = root.and_then(|root| swap(&dir, &root));
    let _ = std::fs::remove_dir_all(dir.join(STAGING));
    let swapped = swapped?;
    let visible = app
        .get_webview_window(crate::window::MAIN)
        .and_then(|window| window.is_visible().ok())
        .unwrap_or(false);
    if let Err(err) = spawn(&exe, visible) {
        rollback(&swapped);
        return Err(err.context("the new Zapret Hub did not start: the old files are back"));
    }
    log::info!(
        "Zapret Hub {} installed over {} in {}: handing over",
        release.version,
        current(),
        dir.display()
    );
    // The answer goes out first (the page, the pipe), then «Выход» as the tray does it.
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        crate::tray::quit(&app);
    });
    Ok(())
}

/// The package downloaded into the staging folder, checked and unpacked: the folder its files are
/// in, which holds the hub's program `name`.
fn fetch(
    release: &Release,
    dir: &Path,
    name: &std::ffi::OsStr,
    socks5: Option<&str>,
    cancel: &AtomicBool,
) -> anyhow::Result<PathBuf> {
    let staging = dir.join(STAGING);
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).with_context(|| {
        format!(
            "cannot write to {}: the hub's folder must be writable to update it",
            dir.display()
        )
    })?;
    let archive = staging.join(&release.asset);
    probe::curl::with_fallback(socks5, |proxy| {
        anyhow::ensure!(!cancel.load(Ordering::Relaxed), "canceled");
        let mut cmd = probe::curl::get(&release.url, proxy);
        cmd.args(["-m", "900", "-o"]).arg(&archive);
        exec::run(&mut cmd, Duration::from_secs(910), Some(cancel))?.check()?;
        Ok(())
    })?;
    anyhow::ensure!(!cancel.load(Ordering::Relaxed), "canceled");
    let expected = match &release.sum {
        Sum::Digest(hash) => hash.clone(),
        Sum::File(url) => zapret::release::parse_sums(&probe::curl::fetch_text(url, socks5)?)
            .into_iter()
            .find(|(_, path)| path.rsplit('/').next() == Some(release.asset.as_str()))
            .map(|(hash, _)| hash)
            .with_context(|| format!("SHA256SUMS does not list {}", release.asset))?,
    };
    let bytes =
        std::fs::read(&archive).with_context(|| format!("cannot read {}", archive.display()))?;
    let sha256 = zapret::sha256_hex(&bytes);
    anyhow::ensure!(
        sha256 == expected,
        "{} SHA-256 is {sha256}, the release lists {expected}: not installed",
        release.asset
    );
    log::info!("{} SHA-256 {sha256} checked", release.asset);
    let raw = staging.join("x");
    crate::tgws::unpack_archive(&archive, &raw, cancel)?;
    let root = content_root(&raw)?;
    anyhow::ensure!(
        root.join(name).is_file(),
        "{} has no {}",
        release.asset,
        Path::new(name).display()
    );
    Ok(root)
}

/// The unpacked package: its one top folder when it has one (the Linux tarball), else everything.
fn content_root(raw: &Path) -> anyhow::Result<PathBuf> {
    let entries: Vec<_> = std::fs::read_dir(raw)?.collect::<Result<_, _>>()?;
    Ok(match entries.as_slice() {
        [only] if only.file_type()?.is_dir() => only.path(),
        _ => raw.to_path_buf(),
    })
}

/// One file put in place: where it went and what it replaced.
#[derive(Debug)]
struct Swapped {
    dest: PathBuf,
    old: Option<PathBuf>,
}

/// A free `<name>.zapret-hub-old[N]` for `name` in `dir`: an older one is removed when it can be.
fn old_path(dir: &Path, name: &std::ffi::OsStr) -> anyhow::Result<PathBuf> {
    let name = name.to_string_lossy();
    for n in 0..10 {
        let suffix = if n == 0 { String::new() } else { n.to_string() };
        let old = dir.join(format!("{name}{OLD}{suffix}"));
        if !old.exists() || std::fs::remove_file(&old).is_ok() {
            return Ok(old);
        }
    }
    anyhow::bail!(
        "{name}: ten old copies are still locked in {}",
        dir.display()
    )
}

/// A just-written file may still be held by an antivirus scan for a moment.
fn rename(from: &Path, to: &Path) -> anyhow::Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(_) if tries < 10 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(300));
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("cannot move {} to {}", from.display(), to.display())
                });
            }
        }
    }
}

/// Every file of `root` into `dir`, each one there before renamed aside. On a failure what was done
/// is undone.
fn swap(dir: &Path, root: &Path) -> anyhow::Result<Vec<Swapped>> {
    let mut done = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let dest = dir.join(entry.file_name());
        let step = (|| {
            let old = if dest.exists() {
                let old = old_path(dir, &entry.file_name())?;
                rename(&dest, &old)?;
                Some(old)
            } else {
                None
            };
            if let Err(err) = rename(&entry.path(), &dest) {
                if let Some(old) = &old {
                    let _ = std::fs::rename(old, &dest);
                }
                return Err(err);
            }
            Ok(old)
        })();
        match step {
            Ok(old) => done.push(Swapped { dest, old }),
            Err(err) => {
                rollback(&done);
                return Err(err);
            }
        }
    }
    #[cfg(not(windows))]
    for swapped in &done {
        use std::os::unix::fs::PermissionsExt as _;
        let program = swapped
            .dest
            .extension()
            .is_none_or(|ext| !["md", "png"].contains(&ext.to_string_lossy().as_ref()));
        if program {
            let _ = std::fs::set_permissions(&swapped.dest, std::fs::Permissions::from_mode(0o755));
        }
    }
    Ok(done)
}

/// The old files back where they were, the new ones gone.
fn rollback(done: &[Swapped]) {
    for swapped in done.iter().rev() {
        let _ = std::fs::remove_file(&swapped.dest);
        if let Some(old) = &swapped.old
            && let Err(err) = std::fs::rename(old, &swapped.dest)
        {
            log::error!(
                "{} did not come back from {}: {err}",
                swapped.dest.display(),
                old.display()
            );
        }
    }
}

/// The new hub, told to wait for this one; its window stays closed when this one's is.
fn spawn(exe: &Path, visible: bool) -> anyhow::Result<()> {
    let mut cmd = Command::new(exe);
    cmd.arg(format!("{UPDATED_FROM}{}", std::process::id()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if !visible {
        cmd.arg(TRAY);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        // Out of a job that may end its processes with this one (a Task Scheduler start); a job
        // that forbids it refuses the flag, and the hub starts without it.
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        cmd.creation_flags(CREATE_BREAKAWAY_FROM_JOB);
        if let Ok(child) = cmd.spawn() {
            log::info!("started {} (pid {})", exe.display(), child.id());
            return Ok(());
        }
        cmd.creation_flags(0);
    }
    let child = cmd
        .spawn()
        .with_context(|| format!("cannot start {}", exe.display()))?;
    log::info!("started {} (pid {})", exe.display(), child.id());
    Ok(())
}

/// At the start, before anything else: an updated hub waits for the one that installed it to end
/// (`args` has `--updated-from=<pid>`), and the old files of an update are removed. Whether this
/// start is such an update.
pub fn on_start(args: &[String]) -> bool {
    let from = args
        .iter()
        .find_map(|arg| arg.strip_prefix(UPDATED_FROM))
        .and_then(|pid| pid.parse::<u32>().ok());
    if let Some(pid) = from
        && !wait_for_exit(pid, HANDOVER)
    {
        log::warn!(
            "the hub that installed this one (pid {pid}) still runs after {} s",
            HANDOVER.as_secs()
        );
    }
    if let Some(dir) = crate::exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        clean(&dir);
    }
    from.is_some()
}

/// The staging folder and the renamed old files of an update in `dir`.
fn clean(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir.join(STAGING));
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let old = name
            .rsplit_once(OLD)
            .is_some_and(|(_, n)| n.bytes().all(|b| b.is_ascii_digit()));
        if old && entry.file_type().is_ok_and(|kind| kind.is_file()) {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => log::info!("removed {} of the last update", entry.path().display()),
                Err(err) => log::warn!("{} not removed: {err}", entry.path().display()),
            }
        }
    }
}

/// Whether process `pid` ended within `wait`.
#[cfg(windows)]
fn wait_for_exit(pid: u32, wait: Duration) -> bool {
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    // SAFETY: a handle of our own, closed once waited on.
    unsafe {
        let Ok(process) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) else {
            // Gone already (or never ours to wait on).
            return true;
        };
        let millis = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX);
        let ended = WaitForSingleObject(process, millis) == WAIT_OBJECT_0;
        let _ = CloseHandle(process);
        ended
    }
}

/// Whether process `pid` ended within `wait`: no `/proc/<pid>`, or a zombie its parent has not
/// reaped yet.
#[cfg(not(windows))]
fn wait_for_exit(pid: u32, wait: Duration) -> bool {
    let until = Instant::now() + wait;
    loop {
        let gone = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat
                .rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
            Err(_) => true,
        };
        if gone {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Nothing the update would cut short: no test run, no diagnostics.
fn idle(app: &AppHandle) -> bool {
    let state = actions::state(app);
    !state.testing() && !state.diagnosing()
}

/// Called once from `setup`: a check after the start settles, then every 12 hours; what it finds
/// goes as the setting says.
pub fn start(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(FIRST_CHECK);
        let mut last: Option<Instant> = None;
        loop {
            let mode = actions::state(&app).settings().updates;
            if mode != UpdateMode::Off {
                if last.is_none_or(|at| at.elapsed() >= EVERY) {
                    last = Some(Instant::now());
                    if let Err(err) = fetch_latest(&app) {
                        log::warn!("update check failed: {err:#}");
                    }
                }
                act(&app, mode);
            }
            std::thread::sleep(TICK);
        }
    });
}

/// A newer release found: installed while the hub is idle (`Auto`), else a notice once per version.
fn act(app: &AppHandle, mode: UpdateMode) {
    let (version, failed) = {
        let known = lock(&KNOWN);
        let Some(release) = known.latest.as_ref() else {
            return;
        };
        if !newer(&release.version, current()) {
            return;
        }
        (
            release.version.clone(),
            known.failed.as_ref() == Some(&release.version),
        )
    };
    if mode == UpdateMode::Auto && !failed {
        if !idle(app) {
            return;
        }
        log::info!("installing Zapret Hub {version} by itself");
        if let Err(err) = install(app) {
            lock(&KNOWN).failed = Some(version.clone());
            actions::notice(
                app,
                NoticeLevel::Error,
                crate::texts::UPDATE_FAILED,
                format!("{err:#}"),
            );
        }
        return;
    }
    let mut known = lock(&KNOWN);
    if known.told.as_ref() == Some(&version) {
        return;
    }
    known.told = Some(version.clone());
    drop(known);
    let text = crate::texts::update_available(&version);
    actions::notice(
        app,
        NoticeLevel::Info,
        crate::texts::UPDATE_AVAILABLE,
        text.clone(),
    );
    crate::notify::show(app, crate::texts::UPDATE_AVAILABLE, &text);
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: &str = "https://github.com/brano-san/zapret-hub/releases/download/v0.11.0/";

    fn release(tag: &str, assets: &[serde_json::Value]) -> String {
        serde_json::json!({"tag_name": tag, "assets": assets}).to_string()
    }

    fn asset(name: &str, url: &str, digest: Option<&str>) -> serde_json::Value {
        serde_json::json!({"name": name, "browser_download_url": url, "digest": digest})
    }

    #[test]
    fn versions_compare_by_number() {
        assert_eq!(parse_version("v0.10.0"), Some((0, 10, 0)));
        assert_eq!(parse_version("1.2.3"), Some((1, 2, 3)));
        for odd in [
            "v1.2",
            "1.2.3.4",
            "1.2.3-rc1",
            "",
            "v",
            "1..3",
            "a.b.c",
            "+1.2.3",
        ] {
            assert_eq!(parse_version(odd), None, "{odd}");
        }
        assert!(newer("0.10.0", "0.9.3"));
        assert!(newer("1.0.0", "0.10.0"));
        assert!(!newer("0.10.0", "0.10.0"));
        assert!(!newer("0.9.9", "0.10.0"));
        assert!(!newer("1.0.0-rc1", "0.10.0"));
    }

    #[test]
    fn picks_this_systems_package_and_its_checksum() {
        let name = package("0.11.0");
        let sums = asset("SHA256SUMS", &format!("{P}SHA256SUMS"), None);
        let build = asset(
            &name,
            &format!("{P}{name}"),
            Some(&format!("sha256:{}", "A".repeat(64))),
        );
        let picked = select(&release("v0.11.0", &[build.clone(), sums])).unwrap();
        assert_eq!(picked.version, "0.11.0");
        assert_eq!(picked.asset, name);
        assert_eq!(picked.sum, Sum::File(format!("{P}SHA256SUMS")));

        let digest = select(&release("v0.11.0", &[build])).unwrap();
        assert_eq!(digest.sum, Sum::Digest("a".repeat(64)));
    }

    #[test]
    fn refuses_unchecked_foreign_or_missing_packages() {
        let name = package("0.11.0");
        let unchecked = asset(&name, &format!("{P}{name}"), None);
        assert!(select(&release("v0.11.0", &[unchecked])).is_err());
        let digest = format!("sha256:{}", "a".repeat(64));
        let foreign = asset(&name, "https://evil.example/x.zip", Some(&digest));
        assert!(select(&release("v0.11.0", &[foreign])).is_err());
        let other = package("0.10.0");
        let wrong = asset(&other, &format!("{P}{other}"), Some(&digest));
        assert!(select(&release("v0.11.0", &[wrong])).is_err());
        let fine = asset(&name, &format!("{P}{name}"), Some(&digest));
        assert!(select(&release("..\\x", std::slice::from_ref(&fine))).is_err());
        assert!(select(&release("v0.11.0-rc1", &[fine])).is_err());
        assert!(select("<html>").is_err());
    }

    #[test]
    fn a_swap_keeps_the_old_files_aside_and_a_rollback_puts_them_back() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("hub");
        let root = tmp.path().join("new");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(dir.join("zapret-hub.exe"), "old").unwrap();
        std::fs::write(dir.join("zapret-hub.toml"), "mine").unwrap();
        std::fs::write(root.join("zapret-hub.exe"), "new").unwrap();
        std::fs::write(root.join("cli.md"), "doc").unwrap();

        let swapped = swap(&dir, &root).unwrap();
        assert_eq!(swapped.len(), 2, "folders are not files to swap");
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
        assert_eq!(read("zapret-hub.exe"), "new");
        assert_eq!(read("cli.md"), "doc");
        assert_eq!(read("zapret-hub.toml"), "mine");
        assert_eq!(read(&format!("zapret-hub.exe{OLD}")), "old");

        rollback(&swapped);
        assert_eq!(read("zapret-hub.exe"), "old");
        assert!(!dir.join("cli.md").exists());
        assert!(!dir.join(format!("zapret-hub.exe{OLD}")).exists());
    }

    #[test]
    fn the_clean_up_takes_only_an_updates_leftovers() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        for name in [
            format!("zapret-hub.exe{OLD}"),
            format!("zapret-hub.exe{OLD}3"),
            "notes.old".to_owned(),
            format!("x{OLD}y"),
            "zapret-hub.exe".to_owned(),
        ] {
            std::fs::write(dir.join(name), "").unwrap();
        }
        std::fs::create_dir_all(dir.join(STAGING).join("x")).unwrap();
        clean(dir);
        let mut left: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["notes.old", "x.zapret-hub-oldy", "zapret-hub.exe"]);
    }

    /// The network and GitHub: `cargo test -p zapret-hub -- --ignored live_`.
    #[test]
    #[ignore = "downloads the latest release from GitHub"]
    fn live_the_latest_release_downloads_checks_and_unpacks() {
        let json = probe::curl::fetch_text(API_URL, None).unwrap();
        let release = select(&json).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let name = if cfg!(windows) {
            "zapret-hub.exe"
        } else {
            "zapret-hub"
        };
        let root = fetch(
            &release,
            tmp.path(),
            std::ffi::OsStr::new(name),
            None,
            &AtomicBool::new(false),
        )
        .unwrap();
        for file in [name, "README.md", "cli.md"] {
            assert!(root.join(file).is_file(), "{file} in {}", root.display());
        }
        let swapped = swap(tmp.path(), &root).unwrap();
        assert!(tmp.path().join(name).is_file());
        assert!(swapped.iter().all(|s| s.old.is_none()));
        clean(tmp.path());
        assert!(!tmp.path().join(STAGING).exists());
    }

    #[test]
    fn a_process_that_is_gone_is_not_waited_for() {
        let mut child = Command::new(if cfg!(windows) { "cmd" } else { "true" })
            .args(if cfg!(windows) {
                &["/c", "exit"][..]
            } else {
                &[][..]
            })
            .spawn()
            .unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert!(wait_for_exit(pid, Duration::from_secs(5)));
        assert!(!wait_for_exit(
            std::process::id(),
            Duration::from_millis(200)
        ));
    }
}
