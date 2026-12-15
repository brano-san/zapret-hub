//! The latest GitHub release of bol-van/zapret2, downloaded with `curl` and unpacked into a new
//! folder. Only this repository and its asset names: nothing the page or the pipe sends becomes a
//! URL.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context as _;

/// Part of every error where a file was removed or could not be written; the page explains it.
#[cfg(windows)]
pub const BLOCKED: &str = "blocked or removed by Windows Defender or another antivirus";
#[cfg(target_os = "linux")]
pub const BLOCKED: &str = "missing or not writable: check the folder's permissions and free space";

/// The engine binaries of this system in a release.
#[cfg(windows)]
const PLATFORM_BINARIES: &str = "binaries/windows-x86_64/";
// ponytail: x86_64 only; other architectures need their `binaries/linux-*` folder here.
#[cfg(target_os = "linux")]
const PLATFORM_BINARIES: &str = "binaries/linux-x86_64/";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, specta::Type)]
pub enum Engine {
    Zapret2,
}

impl Engine {
    fn repo(self) -> &'static str {
        match self {
            Self::Zapret2 => "bol-van/zapret2",
        }
    }

    /// The zip is `<prefix><tag>.zip`, the folder `<prefix><tag>`.
    fn prefix(self) -> &'static str {
        match self {
            Self::Zapret2 => "zapret2-",
        }
    }

    pub fn api_url(self) -> String {
        format!(
            "https://api.github.com/repos/{}/releases/latest",
            self.repo()
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub zip: Asset,
    /// `sha256sum.txt`.
    pub sums: Asset,
}

/// What a finished download left.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct Downloaded {
    pub dir: String,
    pub tag: String,
    /// SHA-256 of the zip as downloaded.
    pub sha256: String,
}

/// The release in the answer of `releases/latest`: the tag, the zip named after it and
/// `sha256sum.txt`; each URL must be a download of the same repository.
pub fn select(engine: Engine, json: &str) -> anyhow::Result<Release> {
    let value: serde_json::Value =
        serde_json::from_str(json).context("GitHub answered with something other than JSON")?;
    let tag = value["tag_name"]
        .as_str()
        .context("the GitHub answer has no tag_name")?;
    anyhow::ensure!(
        !tag.is_empty()
            && tag.len() <= 64
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "unexpected release tag {tag:?}"
    );
    let assets = value["assets"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let find = |name: &str| -> anyhow::Result<Option<Asset>> {
        let Some(asset) = assets.iter().find(|a| a["name"].as_str() == Some(name)) else {
            return Ok(None);
        };
        let url = asset["browser_download_url"].as_str().unwrap_or_default();
        let expected = format!("https://github.com/{}/releases/download/", engine.repo());
        anyhow::ensure!(
            url.starts_with(&expected),
            "{name} points outside {}: {url}",
            engine.repo()
        );
        Ok(Some(Asset {
            name: name.to_owned(),
            url: url.to_owned(),
            size: asset["size"].as_u64().unwrap_or(0),
        }))
    };
    let zip_name = format!("{}{tag}.zip", engine.prefix());
    let zip = find(&zip_name)?
        .with_context(|| format!("release {tag} of {} has no {zip_name}", engine.repo()))?;
    let sums = find("sha256sum.txt")?
        .with_context(|| format!("release {tag} of {} has no sha256sum.txt", engine.repo()))?;
    Ok(Release {
        tag: tag.to_owned(),
        zip,
        sums,
    })
}

/// Where a release goes unless the user picks another folder: `~/.local/share` (XDG), created
/// here, as `target` wants an existing folder.
#[cfg(target_os = "linux")]
pub fn default_parent() -> PathBuf {
    let dir = crate::data_home();
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Where a release goes unless the user picks another folder: next to the app's folder, or the
/// system drive's root when that path has spaces or non-ASCII letters (winws2, a Cygwin program,
/// does not carry them).
#[cfg(windows)]
pub fn default_parent() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.parent()?.to_path_buf()))
        .filter(|dir| plain_path(dir))
        .unwrap_or_else(|| {
            let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
            PathBuf::from(format!("{drive}\\"))
        })
}

#[cfg(windows)]
fn plain_path(dir: &Path) -> bool {
    dir.to_str()
        .is_some_and(|s| s.is_ascii() && !s.contains(' '))
}

/// `<parent>\<prefix><tag>`: refused when it exists and is not an empty folder.
pub fn target(parent: &Path, engine: Engine, tag: &str) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(
        parent.is_absolute() && parent.is_dir(),
        "{} is not an existing folder",
        parent.display()
    );
    let dir = parent.join(format!("{}{tag}", engine.prefix()));
    if dir.exists() {
        let empty = std::fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none());
        anyhow::ensure!(
            empty,
            "{} already exists and is not empty: choose another folder or remove it",
            dir.display()
        );
    }
    Ok(dir)
}

/// A `sha256:<64 hex>` digest, as GitHub gives it for an asset, as lowercase hex.
pub fn digest_hex(digest: &str) -> Option<String> {
    let hex = digest.strip_prefix("sha256:")?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}

/// `<hash>  <path>` lines of `sha256sum.txt`; `*path` (binary mode) and `./` are stripped.
pub fn parse_sums(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let (hash, path) = line.trim().split_once(char::is_whitespace)?;
            let path = path.trim().trim_start_matches('*').replace('\\', "/");
            let path = path.trim_start_matches("./");
            (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| (hash.to_ascii_lowercase(), path.to_owned()))
        })
        .collect()
}

/// The part of a listed path under the release root, for the files that run: this system's
/// binaries and the Lua. The release's own top folder, when listed, is skipped.
fn checked_path(path: &str) -> Option<&str> {
    let wanted = |p: &str| p.starts_with(PLATFORM_BINARIES) || p.starts_with("lua/");
    if wanted(path) {
        return Some(path);
    }
    path.split_once('/')
        .map(|(_, rest)| rest)
        .filter(|p| wanted(p))
}

/// Checks every binary of this system and Lua file `sums` lists under `root`; how many were checked.
pub fn verify(root: &Path, sums: &str) -> anyhow::Result<usize> {
    let mut checked = 0;
    for (hash, path) in parse_sums(sums) {
        let Some(rel) = checked_path(&path) else {
            continue;
        };
        let file = root.join(rel);
        let actual = hash_file(&file)?;
        anyhow::ensure!(
            actual == hash,
            "{} does not match sha256sum.txt: {actual} instead of {hash}",
            file.display()
        );
        checked += 1;
    }
    anyhow::ensure!(
        checked > 0,
        "sha256sum.txt lists no {PLATFORM_BINARIES} or Lua files"
    );
    Ok(checked)
}

fn hash_file(file: &Path) -> anyhow::Result<String> {
    std::fs::read(file)
        .map(|bytes| crate::sha256_hex(&bytes))
        .map_err(|err| io_error(file, &err))
}

/// Windows: ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED, or a file gone: the antivirus took it.
/// Linux: a file gone or a folder closed to this user.
fn io_error(file: &Path, err: &std::io::Error) -> anyhow::Error {
    let blocked = if cfg!(windows) {
        matches!(err.raw_os_error(), Some(225 | 226))
    } else {
        err.kind() == std::io::ErrorKind::PermissionDenied
    };
    if blocked || err.kind() == std::io::ErrorKind::NotFound {
        anyhow::anyhow!("{}: {BLOCKED} ({err})", file.display())
    } else {
        anyhow::anyhow!("{}: {err}", file.display())
    }
}

#[cfg(windows)]
fn mentions_virus(text: &str) -> bool {
    let text = text.to_lowercase();
    ["virus", "вирус", "нежелательное"]
        .iter()
        .any(|word| text.contains(word))
}

/// Downloads and unpacks the latest release into a new folder under `parent`. `progress` gets the
/// bytes so far and the zip's size. On failure or cancel nothing is left but, after a block, the
/// empty folder: the user adds it to the antivirus exclusions (Windows) or fixes its permissions
/// (Linux) and tries again.
pub fn install(
    engine: Engine,
    parent: &Path,
    socks5: Option<&str>,
    cancel: &AtomicBool,
    progress: &dyn Fn(u64, u64),
) -> anyhow::Result<Downloaded> {
    let release = select(engine, &probe::curl::fetch_text(&engine.api_url(), socks5)?)?;
    let sums = probe::curl::fetch_text(&release.sums.url, socks5)?;
    let dir = target(parent, engine, &release.tag)?;
    std::fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let sha256 = match unpack(&release, &sums, &dir, socks5, cancel, progress) {
        Ok(sha256) => {
            let _ = std::fs::remove_dir_all(dir.join(STAGING));
            sha256
        }
        Err(err) => {
            let _ = std::fs::remove_dir_all(&dir);
            if !format!("{err:#}").contains(BLOCKED) {
                return Err(err);
            }
            let _ = std::fs::create_dir_all(&dir);
            let dir = dir.display();
            return Err(err.context(if cfg!(windows) {
                format!("add the folder {dir} to the antivirus exclusions and download again")
            } else {
                format!("make the folder {dir} writable for this user and download again")
            }));
        }
    };
    log::info!(
        "{} {} unpacked into {}, zip SHA-256 {sha256}",
        engine.repo(),
        release.tag,
        dir.display()
    );
    Ok(Downloaded {
        dir: dir.display().to_string(),
        tag: release.tag,
        sha256,
    })
}

/// Inside the new folder: the zip and the raw unpack, so one exclusion covers them.
const STAGING: &str = ".zapret-hub-download";

/// The zip's SHA-256 once the release is in `dir`.
fn unpack(
    release: &Release,
    sums: &str,
    dir: &Path,
    socks5: Option<&str>,
    cancel: &AtomicBool,
    progress: &dyn Fn(u64, u64),
) -> anyhow::Result<String> {
    let staging = dir.join(STAGING);
    std::fs::create_dir_all(&staging)?;
    let zip = staging.join(&release.zip.name);
    probe::curl::with_fallback(socks5, |proxy| {
        anyhow::ensure!(!cancel.load(Ordering::Relaxed), "canceled");
        download(&release.zip, &zip, proxy, cancel, progress)
    })?;
    anyhow::ensure!(!cancel.load(Ordering::Relaxed), "canceled");
    let sha256 = hash_file(&zip)?;
    log::info!("{} SHA-256 {sha256}", release.zip.name);
    if let Some(listed) = parse_sums(sums)
        .into_iter()
        .find(|(_, path)| path.rsplit('/').next() == Some(release.zip.name.as_str()))
    {
        anyhow::ensure!(
            listed.0 == sha256,
            "{} does not match sha256sum.txt: {sha256} instead of {}",
            release.zip.name,
            listed.0
        );
    }
    let raw = staging.join("x");
    expand(&zip, &raw, cancel)?;
    let root = content_root(&raw)?;
    verify(&root, sums)?;
    move_up(&root, dir)?;
    #[cfg(target_os = "linux")]
    prepare_nfqws(dir);
    Ok(sha256)
}

/// `nfqws2` executable again (an unpack may drop the mode), and given the network capabilities
/// its queue needs, so the checks and tests can run it as this user. Best effort: without them
/// the system checks say what to run.
#[cfg(target_os = "linux")]
fn prepare_nfqws(dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let nfqws = dir.join(PLATFORM_BINARIES).join("nfqws2");
    if !nfqws.is_file() {
        return;
    }
    if let Err(err) = std::fs::set_permissions(&nfqws, std::fs::Permissions::from_mode(0o755)) {
        log::warn!("{} did not become executable: {err}", nfqws.display());
    }
    let shown = nfqws.display().to_string();
    match crate::root::run("setcap", &["cap_net_admin,cap_net_raw=eip", &shown]) {
        Ok(out) if out.success() => {}
        Ok(out) => log::warn!("{shown} did not get its capabilities:\n{}", out.describe()),
        Err(err) => log::warn!("{shown} did not get its capabilities: {err:#}"),
    }
}

fn download(
    asset: &Asset,
    dest: &Path,
    proxy: Option<&str>,
    cancel: &AtomicBool,
    progress: &dyn Fn(u64, u64),
) -> anyhow::Result<()> {
    let mut cmd = probe::curl::get(&asset.url, proxy);
    cmd.args(["-m", "900", "-o"]).arg(dest);
    let out = std::thread::scope(|scope| {
        let run = scope.spawn(|| exec::run(&mut cmd, Duration::from_secs(910), Some(cancel)));
        while !run.is_finished() {
            progress(std::fs::metadata(dest).map_or(0, |m| m.len()), asset.size);
            std::thread::sleep(Duration::from_millis(250));
        }
        run.join()
            .unwrap_or_else(|_| Err(std::io::Error::other("curl panicked")))
    })?;
    if out.canceled {
        anyhow::bail!("canceled");
    }
    // 23: curl could not write the file, which an antivirus does to a file it does not like.
    #[cfg(windows)]
    let blocked = out.code == Some(23) || mentions_virus(&out.stderr);
    #[cfg(target_os = "linux")]
    let blocked = out.code == Some(23);
    if blocked {
        anyhow::bail!("{}: {BLOCKED}\n\n{}", dest.display(), out.describe());
    }
    out.check()?;
    let size = std::fs::metadata(dest)
        .map_err(|err| io_error(dest, &err))?
        .len();
    progress(size, asset.size);
    Ok(())
}

/// `bsdtar` (libarchive), else `unzip`: whichever the system has.
#[cfg(target_os = "linux")]
fn expand(zip: &Path, dest: &Path, cancel: &AtomicBool) -> anyhow::Result<()> {
    std::fs::create_dir_all(dest).with_context(|| format!("cannot create {}", dest.display()))?;
    let mut bsdtar = Command::new("bsdtar");
    bsdtar.arg("-xf").arg(zip).arg("-C").arg(dest);
    let mut unzip = Command::new("unzip");
    unzip.arg("-q").arg(zip).arg("-d").arg(dest);
    for cmd in [&mut bsdtar, &mut unzip] {
        let out = match exec::run(cmd, Duration::from_secs(300), Some(cancel)) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            out => out?,
        };
        anyhow::ensure!(!out.canceled, "canceled");
        out.check()?;
        return Ok(());
    }
    anyhow::bail!("neither bsdtar nor unzip was found: install one of them to unpack the release")
}

/// `Expand-Archive` of Windows PowerShell 5.1 (TG WS Proxy's zip goes through it too).
#[cfg(windows)]
pub fn expand(zip: &Path, dest: &Path, cancel: &AtomicBool) -> anyhow::Result<()> {
    let quote = |path: &Path| format!("'{}'", path.display().to_string().replace('\'', "''"));
    let script = format!(
        "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; \
         Expand-Archive -LiteralPath {} -DestinationPath {}",
        quote(zip),
        quote(dest)
    );
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    let out = exec::run(&mut cmd, Duration::from_secs(300), Some(cancel))?;
    if out.canceled {
        anyhow::bail!("canceled");
    }
    if !out.success() && mentions_virus(&format!("{}{}", out.stdout, out.stderr)) {
        anyhow::bail!("{}: {BLOCKED}\n\n{}", zip.display(), out.describe());
    }
    out.check()?;
    Ok(())
}

/// The unpacked release: its one top folder when the zip has one, else everything.
fn content_root(raw: &Path) -> anyhow::Result<PathBuf> {
    let entries: Vec<_> = std::fs::read_dir(raw)?.collect::<Result<_, _>>()?;
    Ok(match entries.as_slice() {
        [only] if only.file_type()?.is_dir() => only.path(),
        _ => raw.to_path_buf(),
    })
}

fn move_up(root: &Path, dir: &Path) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let to = dir.join(entry.file_name());
        std::fs::rename(entry.path(), &to).with_context(|| {
            format!("cannot move {} to {}", entry.path().display(), to.display())
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api(tag: &str, assets: &[(&str, &str)]) -> String {
        let assets: Vec<_> = assets
            .iter()
            .map(|(name, url)| serde_json::json!({"name": name, "browser_download_url": url, "size": 42}))
            .collect();
        serde_json::json!({"tag_name": tag, "assets": assets}).to_string()
    }

    const Z2: &str = "https://github.com/bol-van/zapret2/releases/download/v0.9.4/";

    #[test]
    fn picks_the_zip_named_after_the_tag() {
        let json = api(
            "v0.9.4",
            &[
                ("zapret2-v0.9.4.zip", &format!("{Z2}zapret2-v0.9.4.zip")),
                ("zapret2-v0.9.4.tar.gz", Z2),
                ("sha256sum.txt", &format!("{Z2}sha256sum.txt")),
            ],
        );
        let release = select(Engine::Zapret2, &json).unwrap();
        assert_eq!(release.tag, "v0.9.4");
        assert_eq!(release.zip.name, "zapret2-v0.9.4.zip");
        assert_eq!(release.zip.size, 42);
        assert_eq!(release.sums.name, "sha256sum.txt");
    }

    #[test]
    fn refuses_missing_assets_foreign_urls_and_odd_tags() {
        let no_sums = api("v0.9.4", &[("zapret2-v0.9.4.zip", Z2)]);
        assert!(select(Engine::Zapret2, &no_sums).is_err());
        let sums = ("sha256sum.txt", &*format!("{Z2}sha256sum.txt"));
        let foreign = api(
            "v0.9.4",
            &[("zapret2-v0.9.4.zip", "https://evil.example/x.zip"), sums],
        );
        assert!(select(Engine::Zapret2, &foreign).is_err());
        let other_repo = api(
            "v0.9.4",
            &[
                (
                    "zapret2-v0.9.4.zip",
                    "https://github.com/Flowseal/zapret-discord-youtube/releases/download/1.9.3/x.zip",
                ),
                sums,
            ],
        );
        assert!(select(Engine::Zapret2, &other_repo).is_err());
        let traversal = api("..\\..\\x", &[]);
        assert!(select(Engine::Zapret2, &traversal).is_err());
        assert!(select(Engine::Zapret2, &api("v0.9.4", &[])).is_err());
        assert!(select(Engine::Zapret2, "<html>").is_err());
    }

    #[test]
    fn a_new_folder_or_an_empty_one_and_nothing_else() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = target(tmp.path(), Engine::Zapret2, "v0.9.4").unwrap();
        assert_eq!(dir, tmp.path().join("zapret2-v0.9.4"));
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(target(tmp.path(), Engine::Zapret2, "v0.9.4").unwrap(), dir);
        std::fs::write(dir.join("x"), "").unwrap();
        assert!(target(tmp.path(), Engine::Zapret2, "v0.9.4").is_err());
        let file = tmp.path().join("zapret2-v1.0");
        std::fs::write(&file, "").unwrap();
        assert!(target(tmp.path(), Engine::Zapret2, "v1.0").is_err());
        assert!(target(&tmp.path().join("nope"), Engine::Zapret2, "v1.0").is_err());
        assert!(target(Path::new("relative"), Engine::Zapret2, "v1.0").is_err());
    }

    /// This system's engine and the other's, as a release lists them.
    #[cfg(windows)]
    const MINE: &str = "binaries/windows-x86_64/winws2.exe";
    #[cfg(windows)]
    const OTHER: &str = "binaries/linux-x86_64/nfqws2";
    #[cfg(target_os = "linux")]
    const MINE: &str = "binaries/linux-x86_64/nfqws2";
    #[cfg(target_os = "linux")]
    const OTHER: &str = "binaries/windows-x86_64/winws2.exe";

    #[test]
    fn checks_the_binaries_and_lua_against_sha256sum() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join(MINE);
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("lua")).unwrap();
        std::fs::write(&exe, "exe").unwrap();
        std::fs::write(root.join("lua").join("zapret-lib.lua"), "lua").unwrap();
        let sums = format!(
            "{}  ./zapret2-v0.9.4/{MINE}\n\
             {} *lua/zapret-lib.lua\n\
             {}  {OTHER}\n",
            crate::sha256_hex(b"exe"),
            crate::sha256_hex(b"lua"),
            crate::sha256_hex(b"elsewhere"),
        );
        assert_eq!(
            verify(root, &sums).unwrap(),
            2,
            "the other system's binary is not checked"
        );

        std::fs::write(&exe, "tampered").unwrap();
        let err = verify(root, &sums).unwrap_err().to_string();
        assert!(err.contains("does not match"), "{err}");

        std::fs::remove_file(&exe).unwrap();
        let err = verify(root, &sums).unwrap_err().to_string();
        assert!(err.contains(BLOCKED), "a vanished file is blocked: {err}");

        let none = format!("{}  {OTHER}\n", crate::sha256_hex(b"x"));
        assert!(verify(root, &none).is_err(), "nothing checked is a failure");
    }

    #[cfg(windows)]
    #[test]
    fn only_a_plain_path_is_a_default() {
        assert!(plain_path(Path::new(r"D:\Tools")));
        assert!(!plain_path(Path::new(r"C:\Program Files")));
        assert!(!plain_path(Path::new(r"C:\Users\Иван")));
    }

    #[test]
    fn a_single_top_folder_is_the_release_root() {
        let tmp = tempfile::tempdir().unwrap();
        let raw = tmp.path().join("x");
        std::fs::create_dir_all(raw.join("zapret2-v0.9.4").join("lua")).unwrap();
        assert_eq!(content_root(&raw).unwrap(), raw.join("zapret2-v0.9.4"));
        std::fs::write(raw.join("service.bat"), "").unwrap();
        assert_eq!(content_root(&raw).unwrap(), raw);

        let dir = tmp.path().join("out");
        std::fs::create_dir(&dir).unwrap();
        move_up(&raw, &dir).unwrap();
        assert!(dir.join("service.bat").is_file() && dir.join("zapret2-v0.9.4").is_dir());
    }
}
