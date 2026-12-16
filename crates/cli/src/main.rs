//! `zapret-hub-cli`: one command to the running Zapret Hub, one JSON document on stdout, fixed
//! exit codes (CLI spec 6, 7).

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, ExitCode};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};
use cli::{Live, Outcome, PROTOCOL, Request, Response, TestsStatus};
use diag::evaluate::{Answer, Score, rank, works};
use diag::paths::PathKind;
use diag::run::{DiagStep, Live as DiagLive, Mode, Request as DiagRequest};
use probe::curl::{CheckStatus, DpiStatus};
use router::rules::{Preset, parse_rule_file};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tester::catalog::StrategyRow;
use tester::model::{Pass, Suite, TestRun};
use tester::run::Request as TestRequest;
use zapret::checks::CheckAction;

/// The app ran the command and it failed, or the test run failed.
const FAILED: u8 = 1;
/// Bad arguments, or `--yes` missing.
const USAGE: u8 = 2;
/// The app is not running, refused (the CLI is off, another protocol) or cannot be read: fix the
/// setup, not the command.
const UNAVAILABLE: u8 = 3;
/// `tests wait`, `tests run --wait` or `diag run --wait` reached `--timeout`.
const TIMED_OUT: u8 = 4;

/// Windows: every instance of the pipe stayed taken.
const ERROR_PIPE_BUSY: i32 = 231;

/// The app's program, as the user knows it.
const APP: &str = if cfg!(windows) {
    "zapret-hub.exe"
} else {
    "zapret-hub"
};

/// How long a busy pipe is tried again (spec 7).
const BUSY: Duration = Duration::from_secs(10);
/// How long `start` waits for the pipe after the task ran (spec 4).
const START_WAIT: Duration = Duration::from_secs(30);
/// How often `tests wait` asks (spec 7.1).
const POLL: Duration = Duration::from_secs(2);
/// `diag run --wait` asks this often; tests do not wait.
const DIAG_POLL: Duration = if cfg!(test) { Duration::ZERO } else { POLL };

#[derive(Debug, Parser)]
#[command(
    name = "zapret-hub-cli",
    about = "Controls the running Zapret Hub. Prints one JSON document.",
    after_help = "Exit codes: 0 done; 1 the command failed; 2 bad arguments or no --yes; \
                  3 Zapret Hub not running, the CLI off in its Settings, or another protocol; \
                  4 --timeout reached."
)]
struct Cli {
    /// Confirm what the window asks to confirm: zapret2 delete, hosts apply, checks
    /// fix remove-windivert|remove-conflicts, discord clear-cache, service remove, routes remove.
    #[arg(long, global = true)]
    yes: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Service, strategy, last quick check and test run.
    Status,
    /// Versions of this CLI, of its protocol and of the running app.
    Version,
    /// Start Zapret Hub through its autostart task and wait up to 30 s for it.
    Start,
    /// zapret-hub.toml.
    #[command(subcommand)]
    Settings(SettingsCommand),
    /// SOCKS5 proxy.
    #[command(subcommand)]
    Proxy(ProxyCommand),
    /// Zapret folders and SOCKS5 proxies found on this computer.
    Candidates,
    /// zapret2's strategies.
    #[command(subcommand)]
    Strategies(StrategiesCommand),
    /// Install a strategy as the zapret2 service, then run a quick check.
    Apply { name: String },
    /// Apply the best strategy of the newest standard test run.
    ApplyBest,
    /// Restart the zapret2 service, then run a quick check.
    Restart,
    /// Check that zapret works now.
    QuickCheck,
    /// zapret2: its folder and your own strategies (zapret2:<name>).
    #[command(subcommand)]
    Zapret2(Zapret2Command),
    /// Strategy test runs.
    #[command(subcommand)]
    Tests(TestsCommand),
    /// The zapret-hub block in hosts.
    #[command(subcommand)]
    Hosts(HostsCommand),
    /// service.bat's diagnostics.
    Checks {
        #[command(subcommand)]
        command: Option<ChecksCommand>,
    },
    /// Discord.
    #[command(subcommand)]
    Discord(DiscordCommand),
    /// The zapret2 service.
    #[command(subcommand)]
    Service(ServiceCommand),
    /// The nftables table the engine's queue runs through (Linux).
    Nft,
    /// Flush the system's DNS cache.
    DnsFlush,
    /// What zapret2 leaves alone: domains, addresses and (Linux) ports.
    #[command(subcommand)]
    Exclusions(ExclusionsCommand),
    /// TG WS Proxy: Telegram through a local MTProto proxy over WebSocket.
    #[command(subcommand)]
    TgWs(TgWsCommand),
    /// Route UDP through the local SOCKS5 proxy.
    #[command(subcommand)]
    Router(RouterCommand),
    /// The routing rules of data\routes.toml.
    #[command(subcommand)]
    Routes(RoutesCommand),
    /// Diagnostics: find what breaks a program or a profile and which path fixes it.
    #[command(subcommand)]
    Diag(DiagCommand),
    /// Zapret Hub's own updates: none: what the last check found.
    Update {
        #[command(subcommand)]
        command: Option<UpdateCommand>,
    },
    /// Where a domain or URL resolves, which zapret2 lists and route take it, and whether HTTP,
    /// TLS 1.2, TLS 1.3 and ping get through now. Prints text; --json the document.
    Probe {
        target: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SettingsCommand {
    /// All settings.
    Get,
    /// Change one setting; an empty value clears socks5. The zapret and zapret2 folders are
    /// changed only in the Zapret Hub window.
    Set { key: Key, value: String },
}

#[derive(Debug, Subcommand)]
enum ProxyCommand {
    /// Check an address, or the socks5 setting when none is given.
    Check { addr: Option<String> },
}

#[derive(Debug, Subcommand)]
enum StrategiesCommand {
    /// Every strategy with its last test result.
    List,
    /// Arguments and last result.
    Show { name: String },
}

#[derive(Debug, Subcommand)]
enum Zapret2Command {
    /// The zapret2 folder, its version and Lua compatibility, or why it cannot be used.
    Info,
    /// Check a strategy's text (a file, or - for stdin) with winws2, without saving it.
    Validate { file: PathBuf },
    /// Save a strategy's text (a file, or - for stdin) as zapret2:<name>.
    Save {
        name: String,
        file: PathBuf,
        /// A new strategy rather than a change to one.
        #[arg(long)]
        create: bool,
    },
    /// Delete one of your zapret2 strategies by its own name: mine for zapret2:mine (needs --yes).
    Delete { name: String },
}

#[derive(Debug, Subcommand)]
enum TestsCommand {
    /// Start a run of the named strategies, or of every one that parses.
    Run {
        /// The DPI suite instead of the standard one.
        #[arg(long)]
        dpi: bool,
        /// Wait for the end and print the ranking.
        #[arg(long)]
        wait: bool,
        /// Stop waiting after this many seconds (exit code 4); the run goes on.
        #[arg(long, requires = "wait")]
        timeout: Option<u64>,
        /// Passes over the list (1-5): each strategy is measured this many times and ranked by
        /// the aggregate.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=5))]
        repeats: u32,
        /// Strategy names in the order to run them; none: every strategy that parses.
        names: Vec<String>,
    },
    /// Whether a run is going, its progress and how the last one ended.
    Status,
    /// Wait for the run to end and print its ranking.
    Wait {
        /// Stop waiting after this many seconds (exit code 4); the run goes on.
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Cancel the run.
    Cancel,
    /// The saved runs.
    List,
    /// A run's ranking; --full prints every check.
    Show {
        id: String,
        #[arg(long)]
        full: bool,
        /// Instead: every check that did not pass, over all passes, counted per strategy.
        #[arg(long, conflicts_with = "full")]
        failures: bool,
    },
    /// A run as test zapret.ps1 writes it (text).
    Report { id: String },
}

#[derive(Debug, Subcommand)]
enum DiagCommand {
    /// The profiles.
    Profiles,
    /// Start diagnostics of a profile or of a program (one of --profile and --app).
    Run {
        /// A profile id from `diag profiles`.
        #[arg(long, conflicts_with = "app")]
        profile: Option<String>,
        /// A program's exe name, e.g. game.exe.
        #[arg(long)]
        app: Option<String>,
        /// auto: every culprit is tried without you; ask: it asks "does it work?" (`diag answer`).
        #[arg(long, value_enum, default_value_t = DiagMode::Auto)]
        mode: DiagMode,
        /// Seconds to watch the program (10-120); none: the setting.
        #[arg(long)]
        observe: Option<u32>,
        /// Minutes the paths may take (1-60); none: the setting.
        #[arg(long)]
        budget: Option<u32>,
        /// reach: any working path; latency: the fastest (games). None: the profile's.
        #[arg(long, value_enum)]
        goal: Option<DiagGoal>,
        /// Wait for the end and print the report; the progress goes to stderr.
        #[arg(long)]
        wait: bool,
        /// Stop waiting after this many seconds (exit code 4); the diagnostics go on.
        #[arg(long, requires = "wait")]
        timeout: Option<u64>,
        /// Print the whole report instead of the compact one.
        #[arg(long, requires = "wait")]
        full: bool,
    },
    /// The step, the progress and the question, if it waits for an answer.
    Status,
    /// Answer "does it work?" of a run in the ask mode.
    Answer { answer: DiagAnswer },
    /// Check only these culprit groups (their keys, from `diag status`) instead of all.
    Choose {
        #[arg(required = true)]
        keys: Vec<String>,
    },
    /// Cancel the diagnostics; the changes are rolled back.
    Cancel,
    /// Stop: observation ends early, or the path search ends and the report keeps what was measured.
    Stop,
    /// The saved reports, newest first.
    List,
    /// A report; none: the newest.
    Show {
        id: Option<String>,
        /// Print the whole report instead of the compact one.
        #[arg(long)]
        full: bool,
    },
    /// Apply a fix of a report (needs --yes); none: the newest report, fix 0.
    Apply {
        id: Option<String>,
        #[arg(long)]
        fix: Option<u32>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DiagMode {
    Auto,
    Ask,
}

impl From<DiagMode> for Mode {
    fn from(mode: DiagMode) -> Self {
        match mode {
            DiagMode::Auto => Mode::Auto,
            DiagMode::Ask => Mode::Ask,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DiagGoal {
    Reach,
    Latency,
}

impl From<DiagGoal> for diag::profiles::Goal {
    fn from(goal: DiagGoal) -> Self {
        match goal {
            DiagGoal::Reach => Self::Reach,
            DiagGoal::Latency => Self::Latency,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DiagAnswer {
    Yes,
    No,
    Skip,
}

impl From<DiagAnswer> for Answer {
    fn from(answer: DiagAnswer) -> Self {
        match answer {
            DiagAnswer::Yes => Answer::Yes,
            DiagAnswer::No => Answer::No,
            DiagAnswer::Skip => Answer::Unknown,
        }
    }
}

#[derive(Debug, Subcommand)]
enum HostsCommand {
    /// What applying would change; nothing is written.
    Plan,
    /// Write the zapret-hub block into hosts (needs --yes).
    Apply,
}

#[derive(Debug, Subcommand)]
enum ChecksCommand {
    /// Apply a fix; remove-windivert and remove-conflicts need --yes.
    Fix { action: Fix },
}

#[derive(Debug, Subcommand)]
enum DiscordCommand {
    /// Close Discord and clear its caches (needs --yes).
    ClearCache,
}

#[derive(Debug, Subcommand)]
enum RouterCommand {
    /// Start routing.
    On,
    /// Stop routing.
    Off,
    /// Whether it runs, the proxy and the counters.
    Status,
}

#[derive(Debug, Subcommand)]
enum RoutesCommand {
    /// The rules, their state and what is wrong with the file.
    List,
    /// One rule.
    Show {
        name: String,
    },
    /// Add a rule from a TOML file with a [rule] table (- is stdin).
    Add {
        name: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Replace a rule from a TOML file with a [rule] table (- is stdin).
    Edit {
        name: String,
        #[arg(long)]
        file: PathBuf,
    },
    Enable {
        name: String,
    },
    Disable {
        name: String,
    },
    /// Delete a rule (needs --yes).
    Remove {
        name: String,
    },
    /// Add a ready-made rule.
    Preset {
        preset: PresetArg,
    },
    /// The open flows and those closed in the last 30 s; --all adds flows without a rule (seen for app rules).
    Flows {
        #[arg(long)]
        all: bool,
    },
    /// Linux: give Zapret Hub the capabilities routing needs (asks for the password once); restart it then.
    Grant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PresetArg {
    DiscordVoice,
    Discord,
    Cloudflare,
    Telegram,
    Twitch,
    Dbd,
}

impl From<PresetArg> for Preset {
    fn from(preset: PresetArg) -> Self {
        match preset {
            PresetArg::DiscordVoice => Preset::DiscordVoice,
            PresetArg::Discord => Preset::Discord,
            PresetArg::Cloudflare => Preset::Cloudflare,
            PresetArg::Telegram => Preset::Telegram,
            PresetArg::Twitch => Preset::Twitch,
            PresetArg::Dbd => Preset::Dbd,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ServiceCommand {
    /// Remove the zapret2 service (and Flowseal's zapret) and WinDivert (needs --yes).
    Remove,
    Start,
    Stop,
    Restart,
    /// The last lines of its journal (Linux).
    Logs,
}

#[derive(Debug, Subcommand)]
enum ExclusionsCommand {
    /// The domains (list-exclude-user.txt), addresses (ipset-exclude-user.txt) and ports.
    Show,
    /// Add an entry, then install the active strategy again.
    Add { list: ExclusionList, value: String },
    /// Remove an entry, then install the active strategy again.
    Remove { list: ExclusionList, value: String },
    /// Empty all three (needs --yes).
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ExclusionList {
    /// A domain and its subdomains.
    Domains,
    /// An IPv4 address or subnet.
    Ips,
    /// A port or a range (6881-6889) whose traffic skips the engine (Linux).
    Ports,
}

#[derive(Debug, Subcommand)]
enum UpdateCommand {
    /// Ask GitHub for the latest release.
    Check,
    /// Install the latest release; the hub restarts into it (needs --yes).
    Install,
}

#[derive(Debug, Subcommand)]
enum TgWsCommand {
    /// Installed, running, the port, the secret and the tg://proxy link.
    Status,
    /// Download the latest tg-ws-proxy-rs release.
    Install,
    On,
    Off,
    /// Change the port, the secret (32 hex characters) or the extra flags; the rest stays.
    Config {
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        secret: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        args: Option<String>,
    },
}

/// The keys of zapret-hub.toml the CLI may change (spec 7.2). Not `zapret2_dir`: the SYSTEM
/// service runs that folder's winws2.exe, so the app takes a new one only from its window (zapret2
/// spec 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
enum Key {
    Socks5,
    Autostart,
    StartMinimized,
    Theme,
    CliEnabled,
    DiagObserveSecs,
    DiagBudgetMin,
    GameFilter,
    Updates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Fix {
    EnableTcpTimestamps,
    RemoveWindivert,
    RemoveConflicts,
    /// Linux: nfqws2 executable, with its network capabilities.
    GrantCapabilities,
}

impl From<Fix> for CheckAction {
    fn from(fix: Fix) -> Self {
        match fix {
            Fix::EnableTcpTimestamps => Self::EnableTcpTimestamps,
            Fix::RemoveWindivert => Self::RemoveWinDivert,
            Fix::RemoveConflicts => Self::RemoveConflicts,
            Fix::GrantCapabilities => Self::GrantCapabilities,
        }
    }
}

/// What goes to stdout on success.
#[derive(Debug, PartialEq)]
enum Done {
    Json(Value),
    /// `tests report`: the text as the app sent it.
    Text(String),
}

/// `{"error": …}` on stdout, and the exit code.
#[derive(Debug, PartialEq)]
struct Fail {
    code: u8,
    error: String,
}

impl Fail {
    fn new(code: u8, error: impl Into<String>) -> Self {
        Self {
            code,
            error: error.into(),
        }
    }
}

/// One request to the app and its answer's `data`.
type Call<'a> = &'a mut dyn FnMut(Request) -> Result<Value, Fail>;
/// Where progress lines go: stderr, so that stdout stays one JSON document.
type Note<'a> = &'a mut dyn FnMut(&str);

fn main() -> ExitCode {
    // The launcher of the hub (router::linux::caps): the file capabilities `routes grant` gives
    // this exe are for the hub, the CLI's own commands drop them.
    #[cfg(target_os = "linux")]
    {
        use router::linux::caps;
        let mut args = std::env::args_os().skip(1);
        if args.next().is_some_and(|a| a == caps::LAUNCH_ARG) {
            let err = caps::launch(args);
            return finish(Err(Fail::new(UNAVAILABLE, format!("{err:#}"))));
        }
        if let Err(err) = caps::drop_all() {
            return finish(Err(Fail::new(
                UNAVAILABLE,
                format!("cannot drop the routing capabilities: {err}"),
            )));
        }
    }
    let args = match Cli::try_parse() {
        Ok(args) => args,
        // --help, as clap prints it.
        Err(err) if !err.use_stderr() => err.exit(),
        Err(err) => return finish(Err(Fail::new(USAGE, err.render().to_string()))),
    };
    finish(run(
        args,
        &mut |request| answer(send(&request)),
        &mut |line| {
            let _ = writeln!(io::stderr(), "{line}");
        },
    ))
}

fn send(request: &Request) -> io::Result<Vec<u8>> {
    cli::pipe::request(&cli::pipe::name(), cli::encode(request).as_bytes(), BUSY)
}

/// Prints the outcome and turns it into the exit code (spec 7).
fn finish(outcome: Result<Done, Fail>) -> ExitCode {
    let (text, code) = match outcome {
        Ok(Done::Json(value)) => (pretty(&value), 0),
        Ok(Done::Text(text)) => (text, 0),
        Err(fail) => (pretty(&json!({ "error": fail.error })), fail.code),
    };
    // A closed stdout is the caller's business, not a panic.
    let _ = io::stdout().lock().write_all(text.as_bytes());
    ExitCode::from(code)
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).expect("a JSON value prints") + "\n"
}

/// The app's answer line → its `data`, or the exit code it means (spec 6, 7).
fn answer(line: io::Result<Vec<u8>>) -> Result<Value, Fail> {
    let line = line.map_err(|err| Fail::new(UNAVAILABLE, unavailable(&err)))?;
    let response: Response = serde_json::from_slice(&line).map_err(foreign)?;
    match response {
        Response { ok: true, data, .. } => Ok(data),
        Response { refused, error, .. } => Err(Fail::new(
            if refused { UNAVAILABLE } else { FAILED },
            error.unwrap_or_default(),
        )),
    }
}

fn unavailable(err: &io::Error) -> String {
    match err.raw_os_error() {
        // Also an app whose pipe stopped: `start` would only show its window.
        _ if err.kind() == io::ErrorKind::NotFound => format!(
            "Zapret Hub is not running: start it with `zapret-hub-cli start` or run {APP} \
             (if it is in the tray, its CLI pipe is closed: quit it from the tray and start it again)"
        ),
        _ if err.kind() == io::ErrorKind::PermissionDenied && cfg!(windows) => {
            "Zapret Hub's pipe did not let this program in: it answers only the Windows user who \
             started Zapret Hub, outside sandboxes"
                .to_owned()
        }
        _ if err.kind() == io::ErrorKind::PermissionDenied => {
            "Zapret Hub's socket did not let this program in: it answers only the user who \
             started Zapret Hub, and root"
                .to_owned()
        }
        Some(ERROR_PIPE_BUSY) if cfg!(windows) => {
            "Zapret Hub's pipe stayed busy for 10 s: try again".to_owned()
        }
        // `pipe::request` had sent the whole line: the app may have run it before it stopped.
        None if err.kind() == io::ErrorKind::UnexpectedEof => {
            "Zapret Hub closed the connection without a full answer, so the command may have run: \
             check with `zapret-hub-cli status`"
                .to_owned()
        }
        _ => format!("cannot reach Zapret Hub: {err}"),
    }
}

/// An answer of another shape: the CLI and the app do not match.
fn foreign(err: serde_json::Error) -> Fail {
    Fail::new(
        UNAVAILABLE,
        format!("Zapret Hub sent an answer this CLI does not read: {err}"),
    )
}

fn read<T: DeserializeOwned>(value: Value) -> Result<T, Fail> {
    serde_json::from_value(value).map_err(foreign)
}

/// What the window confirms before it runs it (spec 6).
fn needs_yes(command: &Command) -> bool {
    matches!(
        command,
        Command::Zapret2(Zapret2Command::Delete { .. })
            | Command::Hosts(HostsCommand::Apply)
            | Command::Checks {
                command: Some(ChecksCommand::Fix {
                    action: Fix::RemoveWindivert | Fix::RemoveConflicts
                })
            }
            | Command::Discord(DiscordCommand::ClearCache)
            | Command::Service(ServiceCommand::Remove)
            | Command::Exclusions(ExclusionsCommand::Reset)
            | Command::Routes(RoutesCommand::Remove { .. })
            | Command::Diag(DiagCommand::Apply { .. })
            | Command::Update {
                command: Some(UpdateCommand::Install)
            }
    )
}

fn run(args: Cli, call: Call, note: Note) -> Result<Done, Fail> {
    if needs_yes(&args.command) && !args.yes {
        return Err(Fail::new(
            USAGE,
            "the window asks to confirm this: add --yes",
        ));
    }
    let request = match args.command {
        Command::Version => {
            return Ok(Done::Json(json!({
                "cli": env!("CARGO_PKG_VERSION"),
                "protocol": PROTOCOL,
                "app": call(Request::AppVersion).ok(),
            })));
        }
        Command::Start => return start(),
        Command::Settings(SettingsCommand::Set { key, value }) => {
            let value = setting(key, &value)?;
            let mut settings = call(Request::GetSettings)?;
            settings
                .as_object_mut()
                .ok_or_else(|| {
                    Fail::new(
                        UNAVAILABLE,
                        "Zapret Hub sent settings that are not an object",
                    )
                })?
                .insert(key_name(key), value);
            Request::SaveSettings { settings }
        }
        Command::Proxy(ProxyCommand::Check { addr: None }) => {
            let addr = call(Request::GetSettings)?["socks5"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| {
                    Fail::new(USAGE, "no address given and no socks5 in the settings")
                })?;
            Request::CheckProxy { addr }
        }
        Command::Zapret2(Zapret2Command::Validate { file }) => Request::ValidateZapret2 {
            text: read_text(&file)?,
        },
        Command::Zapret2(Zapret2Command::Save { name, file, create }) => Request::SaveZapret2 {
            name,
            text: read_text(&file)?,
            create,
        },
        Command::Tests(TestsCommand::Run {
            dpi,
            wait,
            timeout,
            repeats,
            names,
        }) => {
            let strategies = if names.is_empty() {
                runnable(call(Request::ListStrategies)?)?
            } else {
                names
            };
            let suite = if dpi { Suite::Dpi } else { Suite::Standard };
            let count = strategies.len();
            call(Request::StartTests {
                request: TestRequest {
                    suite,
                    strategies,
                    repeats,
                },
            })?;
            if wait {
                return wait_for_run(call, timeout, note);
            }
            return Ok(Done::Json(json!({
                "started": true,
                "suite": suite_name(suite),
                "strategies": count,
                "repeats": repeats,
            })));
        }
        Command::Diag(DiagCommand::Run {
            profile,
            app,
            mode,
            observe,
            budget,
            goal,
            wait,
            timeout,
            full,
        }) => {
            let request = DiagRequest {
                profile,
                app,
                mode: mode.into(),
                observe_secs: observe,
                budget_min: budget,
                goal: goal.map(Into::into),
            };
            request
                .check()
                .map_err(|err| Fail::new(USAGE, format!("{err:#}")))?;
            let before = if wait { newest_report(call)? } else { None };
            call(Request::StartDiag {
                request: request.clone(),
            })?;
            if wait {
                return wait_for_diag(call, before, request.mode, timeout, full, note);
            }
            return Ok(Done::Json(json!({ "started": true, "request": request })));
        }
        Command::Diag(DiagCommand::Status) => {
            return Ok(Done::Json(json!({
                "live": call(Request::DiagStatus)?,
                "failed": call(Request::DiagFailed)?,
            })));
        }
        Command::Diag(DiagCommand::Show { id, full }) => {
            let id = report_id(call, id)?;
            return diag_report(call, id, full);
        }
        Command::Diag(DiagCommand::Apply { id, fix }) => Request::DiagApply {
            id: report_id(call, id)?,
            fix: fix.unwrap_or(0),
        },
        Command::Probe { target, json } => {
            cli::probe::target(&target).map_err(|err| Fail::new(USAGE, format!("{err:#}")))?;
            let dir = call(Request::GetSettings)?["zapret2_dir"]
                .as_str()
                .map(str::to_owned);
            let routes: router::RoutesView = read(call(Request::ListRoutes)?)?;
            let rules: Vec<router::rules::Rule> =
                routes.rules.into_iter().map(|r| r.rule).collect();
            let report = cli::probe::run(&target, dir.as_deref(), &rules)
                .map_err(|err| Fail::new(USAGE, format!("{err:#}")))?;
            return Ok(if json {
                Done::Json(serde_json::to_value(&report).expect("a report is JSON"))
            } else {
                Done::Text(cli::probe::text(&report))
            });
        }
        Command::Tests(TestsCommand::Wait { timeout }) => {
            return wait_for_run(call, timeout, note);
        }
        Command::Tests(TestsCommand::Show { id, full, failures }) => {
            return show(call, id, full, failures);
        }
        Command::Tests(TestsCommand::Report { id }) => {
            return Ok(Done::Text(read(call(Request::RunReport { id })?)?));
        }
        // One command, one request: the table of spec 6.
        Command::Status => Request::GetOverview,
        Command::Settings(SettingsCommand::Get) => Request::GetSettings,
        Command::Proxy(ProxyCommand::Check { addr: Some(addr) }) => Request::CheckProxy { addr },
        Command::Candidates => Request::WizardCandidates,
        Command::Strategies(StrategiesCommand::List) => Request::ListStrategies,
        Command::Strategies(StrategiesCommand::Show { name }) => Request::GetStrategy { name },
        Command::Apply { name } => Request::ApplyStrategy { name },
        Command::ApplyBest => Request::ApplyBest,
        Command::Restart => Request::RestartZapret,
        Command::QuickCheck => Request::QuickCheck,
        Command::Zapret2(Zapret2Command::Info) => Request::Zapret2Info,
        Command::Zapret2(Zapret2Command::Delete { name }) => Request::DeleteZapret2 { name },
        Command::Tests(TestsCommand::Status) => Request::TestsStatus,
        Command::Tests(TestsCommand::Cancel) => Request::CancelTests,
        Command::Tests(TestsCommand::List) => Request::ListRuns,
        Command::Hosts(HostsCommand::Plan) => Request::HostsPlan,
        Command::Hosts(HostsCommand::Apply) => Request::ApplyHosts,
        Command::Checks { command: None } => Request::SystemChecks,
        Command::Checks {
            command: Some(ChecksCommand::Fix { action }),
        } => Request::FixCheck {
            action: action.into(),
        },
        Command::Discord(DiscordCommand::ClearCache) => Request::ClearDiscordCache,
        Command::Service(ServiceCommand::Remove) => Request::RemoveService,
        Command::Service(ServiceCommand::Start) => Request::StartService,
        Command::Service(ServiceCommand::Stop) => Request::StopService,
        Command::Service(ServiceCommand::Restart) => Request::RestartService,
        Command::Service(ServiceCommand::Logs) => return text(call(Request::ServiceLogs)?),
        Command::Nft => return text(call(Request::NftRules)?),
        Command::DnsFlush => Request::FlushDns,
        Command::Exclusions(ExclusionsCommand::Show) => Request::GetExclusions,
        Command::Exclusions(ExclusionsCommand::Add { list, value }) => {
            let value = exclusion(list, &value)?;
            let mut exclusions = call(Request::GetExclusions)?;
            let mut entries = entries(&exclusions, list)?;
            if entries
                .iter()
                .any(|entry| entry.eq_ignore_ascii_case(&value))
            {
                return Err(Fail::new(FAILED, format!("{value} is excluded already")));
            }
            entries.push(value);
            exclusions[list_name(list)] = json!(entries);
            Request::SaveExclusions { exclusions }
        }
        Command::Exclusions(ExclusionsCommand::Remove { list, value }) => {
            let mut exclusions = call(Request::GetExclusions)?;
            let entries = entries(&exclusions, list)?;
            let left: Vec<&String> = entries
                .iter()
                .filter(|entry| !entry.eq_ignore_ascii_case(value.trim()))
                .collect();
            if left.len() == entries.len() {
                return Err(Fail::new(FAILED, format!("{value} is not excluded")));
            }
            exclusions[list_name(list)] = json!(left);
            Request::SaveExclusions { exclusions }
        }
        Command::Exclusions(ExclusionsCommand::Reset) => Request::SaveExclusions {
            exclusions: json!({ "domains": [], "ips": [], "ports": [] }),
        },
        Command::Update { command: None } => Request::UpdateStatus,
        Command::Update {
            command: Some(UpdateCommand::Check),
        } => Request::CheckUpdate,
        Command::Update {
            command: Some(UpdateCommand::Install),
        } => Request::InstallUpdate,
        Command::TgWs(TgWsCommand::Status) => Request::TgWsStatus,
        Command::TgWs(TgWsCommand::Install) => Request::InstallTgWs,
        Command::TgWs(TgWsCommand::On) => Request::SetTgWsEnabled { enabled: true },
        Command::TgWs(TgWsCommand::Off) => Request::SetTgWsEnabled { enabled: false },
        Command::TgWs(TgWsCommand::Config { port, secret, args }) => {
            if port.is_none() && secret.is_none() && args.is_none() {
                return Err(Fail::new(
                    USAGE,
                    "nothing to change: give --port, --secret or --args",
                ));
            }
            let status = call(Request::TgWsStatus)?;
            let held = |key: &str| status[key].as_str().unwrap_or_default().to_owned();
            Request::SaveTgWsConfig {
                port: port
                    .or_else(|| status["port"].as_u64().and_then(|p| u16::try_from(p).ok()))
                    .ok_or_else(|| Fail::new(UNAVAILABLE, "Zapret Hub sent no TG WS port"))?,
                secret: secret.unwrap_or_else(|| held("secret")),
                args: args.unwrap_or_else(|| held("args")),
            }
        }
        Command::Router(RouterCommand::On) => Request::SetRouterEnabled { enabled: true },
        Command::Router(RouterCommand::Off) => Request::SetRouterEnabled { enabled: false },
        Command::Router(RouterCommand::Status) => Request::RouterStatus,
        Command::Routes(RoutesCommand::List) => Request::ListRoutes,
        Command::Routes(RoutesCommand::Show { name }) => Request::GetRoute { name },
        Command::Routes(RoutesCommand::Add { name, file }) => Request::SaveRoute {
            rule: read_rule(&name, &file)?,
            create: true,
        },
        Command::Routes(RoutesCommand::Edit { name, file }) => Request::SaveRoute {
            rule: read_rule(&name, &file)?,
            create: false,
        },
        Command::Routes(RoutesCommand::Enable { name }) => Request::SetRouteEnabled {
            name,
            enabled: true,
        },
        Command::Routes(RoutesCommand::Disable { name }) => Request::SetRouteEnabled {
            name,
            enabled: false,
        },
        Command::Routes(RoutesCommand::Remove { name }) => Request::DeleteRoute { name },
        Command::Routes(RoutesCommand::Preset { preset }) => Request::AddRoutePreset {
            preset: preset.into(),
        },
        Command::Routes(RoutesCommand::Flows { all }) => Request::RouteFlows { all },
        Command::Routes(RoutesCommand::Grant) => Request::GrantRouting,
        Command::Diag(DiagCommand::Profiles) => Request::DiagProfiles,
        Command::Diag(DiagCommand::Answer { answer }) => Request::DiagAnswer {
            answer: answer.into(),
        },
        Command::Diag(DiagCommand::Choose { keys }) => Request::DiagChoose { keys },
        Command::Diag(DiagCommand::Cancel) => Request::CancelDiag,
        Command::Diag(DiagCommand::Stop) => Request::StopDiag,
        Command::Diag(DiagCommand::List) => Request::DiagReports,
    };
    call(request).map(|data| {
        Done::Json(if data.is_null() {
            json!({ "ok": true })
        } else {
            data
        })
    })
}

/// A text the app answers with (a journal, a table), printed as it is.
fn text(data: Value) -> Result<Done, Fail> {
    Ok(Done::Text(read(data)?))
}

fn list_name(list: ExclusionList) -> &'static str {
    match list {
        ExclusionList::Domains => "domains",
        ExclusionList::Ips => "ips",
        ExclusionList::Ports => "ports",
    }
}

/// One list of the app's exclusions.
fn entries(exclusions: &Value, list: ExclusionList) -> Result<Vec<String>, Fail> {
    read(exclusions[list_name(list)].clone())
}

/// An entry of `list`, checked before the app is asked.
fn exclusion(list: ExclusionList, value: &str) -> Result<String, Fail> {
    let value = value.trim();
    let ok = match list {
        ExclusionList::Domains => {
            let labels: Vec<&str> = value.trim_end_matches('.').split('.').collect();
            labels.len() >= 2
                && labels.iter().all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
        ExclusionList::Ips => router::rules::parse_net(value).is_some(),
        ExclusionList::Ports => zapret2::port_range(value),
    };
    if ok {
        Ok(value.to_owned())
    } else {
        let what = match list {
            ExclusionList::Domains => "a domain like example.com",
            ExclusionList::Ips => "an IPv4 address or subnet like 10.0.0.0/8",
            ExclusionList::Ports => "a port or a range like 6881-6889",
        };
        Err(Fail::new(
            USAGE,
            format!("{} takes {what}, not {value:?}", list_name(list)),
        ))
    }
}

fn key_name(key: Key) -> String {
    key.to_possible_value()
        .expect("no key is skipped")
        .get_name()
        .to_owned()
}

/// A value for `settings set`, checked before anything is sent (spec 7.2).
fn setting(key: Key, value: &str) -> Result<Value, Fail> {
    let bad = |what: &str| {
        Fail::new(
            USAGE,
            format!("{} takes {what}, not {value:?}", key_name(key)),
        )
    };
    match key {
        Key::Socks5 if value.trim().is_empty() => Ok(Value::Null),
        Key::Socks5 => Ok(value.into()),
        Key::Autostart | Key::StartMinimized | Key::CliEnabled | Key::GameFilter => value
            .parse::<bool>()
            .map(Value::Bool)
            .map_err(|_| bad("true or false")),
        Key::Theme if ["system", "light", "dark"].contains(&value) => Ok(value.into()),
        Key::Theme => Err(bad("system, light or dark")),
        Key::Updates if ["off", "notify", "auto"].contains(&value) => Ok(value.into()),
        Key::Updates => Err(bad("off, notify or auto")),
        // The ranges save_settings enforces, so the app does not have to refuse them.
        Key::DiagObserveSecs => in_range(value, 10..=120)
            .map(Value::from)
            .ok_or_else(|| bad("10 to 120")),
        Key::DiagBudgetMin => in_range(value, 1..=60)
            .map(Value::from)
            .ok_or_else(|| bad("1 to 60")),
    }
}

fn in_range(value: &str, range: std::ops::RangeInclusive<u32>) -> Option<u32> {
    value.parse().ok().filter(|n| range.contains(n))
}

/// A file, or stdin for `-` (spec 7.3). PowerShell 5.1 and Notepad start the file with a BOM: a
/// UTF-8 one is dropped, and a UTF-16LE one (`>`, `Out-File`) is decoded.
fn read_text(file: &Path) -> Result<String, Fail> {
    let fail = |err: &dyn std::fmt::Display| {
        Fail::new(USAGE, format!("cannot read {}: {err}", file.display()))
    };
    let mut bytes = Vec::new();
    if file == Path::new("-") {
        io::Read::read_to_end(&mut io::stdin(), &mut bytes).map_err(|err| fail(&err))?;
    } else {
        bytes = std::fs::read(file).map_err(|err| fail(&err))?;
    }
    let text = if let Some(utf16) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units = utf16
            .chunks(2)
            .map(|pair| match pair {
                [lo, hi] => Ok(u16::from_le_bytes([*lo, *hi])),
                _ => Err(fail(&"truncated UTF-16 text")),
            })
            .collect::<Result<Vec<_>, _>>()?;
        String::from_utf16(&units).map_err(|err| fail(&err))?
    } else {
        String::from_utf8(bytes).map_err(|err| fail(&err))?
    };
    Ok(text.trim_start_matches('\u{feff}').to_owned())
}

/// One rule from a file with a `[rule]` table, or stdin for `-`; checked before anything is sent.
fn read_rule(name: &str, file: &Path) -> Result<router::rules::Rule, Fail> {
    parse_rule_file(name, &read_text(file)?).map_err(|err| Fail::new(USAGE, err.to_string()))
}

/// `tests run` without names: every strategy that passes its check, in the list's order (spec 7.1),
/// the built-in copies of Flowseal's too: since Flowseal left they are the main set. The `-tun`
/// ones are left out: run with the VPN's TUN off, as tests should be, each tests like its twin.
fn runnable(rows: Value) -> Result<Vec<String>, Fail> {
    let rows: Vec<StrategyRow> = read(rows)?;
    Ok(rows
        .into_iter()
        .filter(|row| row.error.is_none() && !row.tun)
        .map(|row| row.name)
        .collect())
}

fn suite_name(suite: Suite) -> &'static str {
    match suite {
        Suite::Standard => "standard",
        Suite::Dpi => "dpi",
    }
}

/// Asks `tests_status` every 2 s until the run is over; the progress goes to stderr (spec 7.1).
fn wait_for_run(call: Call, timeout: Option<u64>, note: Note) -> Result<Done, Fail> {
    // A deadline the clock cannot reach (a `--timeout` near u64::MAX) is no deadline.
    let deadline = timeout.and_then(|secs| Instant::now().checked_add(Duration::from_secs(secs)));
    let mut shown = None;
    loop {
        let status: TestsStatus = read(call(Request::TestsStatus)?)?;
        if !status.testing {
            return match status.last {
                None => Ok(Done::Json(json!({ "last": null }))),
                Some(Outcome::Failed { error }) => Err(Fail::new(FAILED, error)),
                Some(Outcome::Run { run_id }) => show(call, run_id, false, false),
            };
        }
        if let Some(line) = status
            .live
            .as_ref()
            .and_then(|live| progress(live, &mut shown))
        {
            note(&line);
        }
        let left = deadline.map_or(POLL, |deadline| {
            deadline.saturating_duration_since(Instant::now())
        });
        if left.is_zero() {
            return Err(Fail::new(
                TIMED_OUT,
                format!(
                    "the test run is still going after {} s: wait again with `zapret-hub-cli tests wait`",
                    timeout.unwrap_or_default()
                ),
            ));
        }
        std::thread::sleep(left.min(POLL));
    }
}

/// The id of the newest saved diagnostics report, if there is one.
fn newest_report(call: Call) -> Result<Option<String>, Fail> {
    let reports: Vec<(String, String)> = read(call(Request::DiagReports)?)?;
    Ok(reports.into_iter().next().map(|(id, _)| id))
}

/// `id`, or the newest report's.
fn report_id(call: Call, id: Option<String>) -> Result<String, Fail> {
    match id {
        Some(id) => Ok(id),
        None => newest_report(call)?
            .ok_or_else(|| Fail::new(FAILED, "there are no diagnostics reports yet")),
    }
}

/// What a diagnostics step says on stderr; a question has its own line.
fn diag_step(step: &DiagStep) -> Option<String> {
    Some(match step {
        DiagStep::Observing { .. } => "watching the program's connections".to_owned(),
        DiagStep::Culprits { groups } => format!(
            "culprits: {}",
            groups
                .iter()
                .map(|group| {
                    let ports: Vec<String> = group.ports.iter().map(u16::to_string).collect();
                    let protocol = serde_json::to_value(group.protocol).unwrap_or_default();
                    format!(
                        "{} ({} {})",
                        group.key,
                        protocol.as_str().unwrap_or_default(),
                        ports.join(",")
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        ),
        DiagStep::Path {
            group,
            index,
            total,
            label,
            ..
        } => format!("culprit {}: path {}/{total} {label}", group + 1, index + 1),
        DiagStep::Question { .. } => return None,
        DiagStep::Rechecking => "rechecking the other profiles".to_owned(),
        DiagStep::RollingBack => "rolling back".to_owned(),
    })
}

/// `работает, 3/3, 26 ms`
fn score_text(s: &Score) -> String {
    let verdict = if works(s) {
        "работает"
    } else {
        "не работает"
    };
    let ms = s
        .median_ms
        .map(|ms| format!(", {ms} ms"))
        .unwrap_or_default();
    format!("{verdict}, {}/{}{ms}", s.ok, s.total)
}

/// What `diag run --wait` printed of the path search: a line per finished path (from
/// `Live::results`, new rows only) and one per finished group with its best path.
// ponytail: rows a group finishes within one poll before the next group starts are not printed;
// the report has them. Upgrade: per-group results in `Live`.
#[derive(Default)]
struct Search {
    /// (index, key) of the group being tried.
    group: Option<(u32, String)>,
    /// (label, index, total) of its paths seen starting.
    started: Vec<(String, u32, u32)>,
    rows: Vec<(PathKind, Score)>,
}

impl Search {
    fn lines(&mut self, live: &DiagLive) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(DiagStep::Path {
            group,
            key,
            index,
            total,
            label,
        }) = &live.progress
        {
            if self.group.as_ref().map(|g| g.0) != Some(*group) {
                out.extend(self.end());
                self.group = Some((*group, key.clone()));
            }
            self.started.push((label.clone(), *index, *total));
        }
        if let Some((group, key)) = &self.group
            && live.results.len() >= self.rows.len()
        {
            for (path, score) in &live.results[self.rows.len()..] {
                let label = path.label();
                let at = self
                    .started
                    .iter()
                    .find(|s| s.0 == label)
                    .map(|(_, i, t)| format!(" · path {}/{t}", i + 1))
                    .unwrap_or_else(|| " ·".into());
                out.push(format!(
                    "culprit {} {key}{at} {label}: {}",
                    group + 1,
                    score_text(score)
                ));
            }
            self.rows = live.results.clone();
        }
        if matches!(
            live.progress,
            Some(DiagStep::Rechecking | DiagStep::RollingBack)
        ) {
            out.extend(self.end());
        }
        out
    }

    /// The group's line: its best path, if one works.
    fn end(&mut self) -> Option<String> {
        let (group, key) = self.group.take()?;
        let mut rows = std::mem::take(&mut self.rows);
        self.started.clear();
        rank(&mut rows);
        let what = match rows.first() {
            Some((path, s)) if works(s) => {
                format!("лучший путь — {} ({})", path.label(), score_text(s))
            }
            Some(_) => "ни один проверенный путь не работает".to_owned(),
            None => "пути не проверены".to_owned(),
        };
        Some(format!("culprit {} {key}: {what}", group + 1))
    }
}

/// A saved report: the compact one an agent reads, or with `--full` the whole `Summary`.
fn diag_report(call: Call, id: String, full: bool) -> Result<Done, Fail> {
    let report = call(Request::DiagReport { id })?;
    if full {
        return Ok(Done::Json(report));
    }
    let summary: diag::summary::Summary = read(report)?;
    Ok(Done::Json(cli::compact::compact(&summary)))
}

/// Asks `diag_status` every 2 s until the run is over, then prints its report. The progress and the
/// question go to stderr, each once. In `auto` the app takes every culprit itself; in `ask` the
/// culprits wait for `diag choose` (else all after 120 s).
fn wait_for_diag(
    call: Call,
    before: Option<String>,
    mode: Mode,
    timeout: Option<u64>,
    full: bool,
    note: Note,
) -> Result<Done, Fail> {
    // As in `wait_for_run`: a deadline the clock cannot reach is no deadline.
    let deadline = timeout.and_then(|secs| Instant::now().checked_add(Duration::from_secs(secs)));
    let mut last = (None, None, false);
    let mut search = Search::default();
    loop {
        let live: Option<DiagLive> = read(call(Request::DiagStatus)?)?;
        let Some(live) = live else {
            search.end().inspect(|line| note(line));
            break;
        };
        // What finished since the last poll, then what runs now.
        for line in search.lines(&live) {
            note(&line);
        }
        let step = live.progress.as_ref().and_then(diag_step);
        if step.is_some() && step != last.0 {
            note(step.as_deref().unwrap_or_default());
            last.0 = step;
        }
        if live.question != last.1 {
            if let Some(question) = &live.question {
                note(question);
            }
            last.1 = live.question;
        }
        let choosing = live.choosing.is_some();
        if choosing && !last.2 && mode == Mode::Ask {
            note(
                "choose the culprits with `zapret-hub-cli diag choose <key>…`: all are checked after 120 s",
            );
        }
        last.2 = choosing;
        let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        if left.is_some_and(|left| left.is_zero()) {
            return Err(Fail::new(
                TIMED_OUT,
                format!(
                    "the diagnostics are still going after {} s: follow them with `zapret-hub-cli diag status`",
                    timeout.unwrap_or_default()
                ),
            ));
        }
        std::thread::sleep(left.map_or(DIAG_POLL, |left| left.min(DIAG_POLL)));
    }
    match newest_report(call)? {
        Some(id) if Some(&id) != before.as_ref() => diag_report(call, id, full),
        _ => {
            let failed: Option<String> = read(call(Request::DiagFailed)?)?;
            Err(Fail::new(
                FAILED,
                failed.unwrap_or_else(|| "the diagnostics ended without a report: canceled".into()),
            ))
        }
    }
}

/// `3/33 general (ALT2)`, once per strategy and pass; with repeats `pass 2/3: 3/33 general (ALT2)`.
fn progress(live: &Live, shown: &mut Option<(u32, u32)>) -> Option<String> {
    let index = live.current?;
    let at = (live.pass, index);
    if *shown == Some(at) {
        return None;
    }
    *shown = Some(at);
    let names = &live.request.strategies;
    let pass = if live.request.repeats > 1 {
        format!("pass {}/{}: ", live.pass + 1, live.request.repeats)
    } else {
        String::new()
    };
    Some(format!(
        "{pass}{}/{} {}",
        index + 1,
        names.len(),
        names.get(index as usize)?
    ))
}

fn show(call: Call, id: String, full: bool, failures: bool) -> Result<Done, Fail> {
    let run = call(Request::GetRun { id })?;
    if full {
        return Ok(Done::Json(run));
    }
    if failures {
        return Ok(Done::Json(failures_of(&read(run)?)));
    }
    Ok(Done::Json(compact(&read(run)?)))
}

/// `{strategy: {"<target> <kind> <status>": {count, sample_error}}}` for every check that did not
/// pass, over all passes; `sample_error` is the first line curl wrote (a DPI check has none: its
/// code). A launch failure is the key `launch_error`. Strategies without failures are left out.
fn failures_of(run: &TestRun) -> Value {
    let mut out = serde_json::Map::new();
    for strategy in &run.strategies {
        let mut groups: BTreeMap<String, (u32, Option<String>)> = BTreeMap::new();
        let mut add = |key: String, error: Option<String>| {
            let entry = groups.entry(key).or_default();
            entry.0 += 1;
            entry.1 = entry.1.take().or(error);
        };
        // A single pass keeps its checks in the strategy itself.
        let single;
        let passes: Vec<&Pass> = if strategy.passes.is_empty() {
            single = Pass {
                launch_error: strategy.launch_error.clone(),
                targets: strategy.targets.clone(),
                dpi: strategy.dpi.clone(),
                score: strategy.score.clone(),
            };
            vec![&single]
        } else {
            strategy.passes.iter().collect()
        };
        for pass in passes {
            if let Some(error) = &pass.launch_error {
                add("launch_error".into(), Some(error.clone()));
            }
            for target in &pass.targets {
                for check in target.checks.iter().filter(|c| c.status != CheckStatus::Ok) {
                    let error = check
                        .stderr
                        .lines()
                        .map(str::trim)
                        .find(|line| !line.is_empty())
                        .map(str::to_owned);
                    add(
                        format!("{} {:?} {:?}", target.name, check.kind, check.status),
                        error,
                    );
                }
            }
            for target in &pass.dpi {
                for check in target.checks.iter().filter(|c| c.status != DpiStatus::Ok) {
                    add(
                        format!("{} {:?} {:?}", target.id, check.kind, check.status),
                        Some(check.code.clone()),
                    );
                }
            }
        }
        if !groups.is_empty() {
            let found: serde_json::Map<String, Value> = groups
                .into_iter()
                .map(|(key, (count, sample))| {
                    (key, json!({ "count": count, "sample_error": sample }))
                })
                .collect();
            out.insert(strategy.name.clone(), Value::Object(found));
        }
    }
    Value::Object(out)
}

/// The ranking without the checks (spec 7.1); a saved run is ranked already.
fn compact(run: &TestRun) -> Value {
    let ranking: Vec<Value> = run
        .strategies
        .iter()
        .enumerate()
        .map(|(i, strategy)| {
            json!({
                "place": i + 1,
                "name": strategy.name,
                "score": strategy.score,
                "launch_error": strategy.launch_error,
            })
        })
        .collect();
    json!({
        "id": run.id,
        "suite": suite_name(run.suite),
        "canceled": run.canceled,
        "restore_error": run.restore_error,
        "ranking": ranking,
    })
}

/// `{"app": <version>}` once the app answers; when it is not running, its autostart task starts
/// it first (spec 4).
fn start() -> Result<Done, Fail> {
    let started = |version| Done::Json(json!({ "app": version }));
    if let Some(version) = running()? {
        return Ok(started(version));
    }
    launch()?;
    let deadline = Instant::now() + START_WAIT;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        if let Some(version) = running()? {
            return Ok(started(version));
        }
    }
    Err(Fail::new(
        UNAVAILABLE,
        "Zapret Hub did not answer within 30 s of its task starting",
    ))
}

/// Runs the app's autostart task: the app as the user set it up, elevated if it asked to be.
#[cfg(windows)]
fn launch() -> Result<(), Fail> {
    exec::run(
        Process::new("schtasks.exe").args(["/Run", "/TN", cli::AUTOSTART_TASK]),
        START_WAIT,
        None,
    )
    .map_err(anyhow::Error::from)
    .and_then(exec::Output::check)
    .map(drop)
    .map_err(|err| {
        Fail::new(
            UNAVAILABLE,
            format!(
                "the autostart task «{}» did not run: start {APP} yourself or turn \
                 autostart on in its Settings\n\n{err:#}",
                cli::AUTOSTART_TASK
            ),
        )
    })
}

/// Starts the app from this CLI's folder, on its own: it outlives the CLI, so not through `exec`.
#[cfg(not(windows))]
fn launch() -> Result<(), Fail> {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;
    let app = std::env::current_exe()
        .ok()
        .and_then(|cli| Some(cli.parent()?.join(APP)))
        .unwrap_or_else(|| PathBuf::from(APP));
    Process::new(&app)
        .arg("--autostart")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map(drop)
        .map_err(|err| {
            Fail::new(
                UNAVAILABLE,
                format!("{} did not start: {err}", app.display()),
            )
        })
}

/// The app's version; `None` while there is no pipe.
fn running() -> Result<Option<Value>, Fail> {
    match send(&Request::AppVersion) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        exchanged => answer(exchanged).map(Some),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;
    use tester::model::{Score, StrategyResult};

    use super::*;

    /// Runs `args` against a fake app that gives `answers` in turn (then `null`); returns the
    /// outcome and what the app was asked.
    fn drive(
        args: &[&str],
        answers: Vec<Result<Value, Fail>>,
    ) -> (Result<Done, Fail>, Vec<Request>) {
        let (outcome, asked, _) = drive_noted(args, answers);
        (outcome, asked)
    }

    /// `drive`, and the progress lines the CLI wrote besides its JSON.
    fn drive_noted(
        args: &[&str],
        answers: Vec<Result<Value, Fail>>,
    ) -> (Result<Done, Fail>, Vec<Request>, Vec<String>) {
        let mut notes = Vec::new();
        let args =
            Cli::try_parse_from(std::iter::once("zapret-hub-cli").chain(args.iter().copied()))
                .unwrap();
        let mut asked = Vec::new();
        let mut answers = answers.into_iter();
        let outcome = run(
            args,
            &mut |request| {
                asked.push(request);
                answers.next().unwrap_or(Ok(Value::Null))
            },
            &mut |line| notes.push(line.to_owned()),
        );
        (outcome, asked, notes)
    }

    fn code(outcome: Result<Done, Fail>) -> u8 {
        outcome.map_or_else(|fail| fail.code, |_| 0)
    }

    #[test]
    fn probe_reads_the_folder_and_the_routes_then_checks_the_host() {
        let (outcome, asked) = drive(&["probe", "a b"], vec![]);
        assert_eq!(code(outcome), USAGE);
        assert!(asked.is_empty());
        let routes = json!({
            "rules": [{
                "rule": {
                    "name": "Local", "enabled": true, "protocol": "both", "ports": [],
                    "ips": ["127.0.0.0/8"], "domains": [], "apps": []
                },
                "traffic": { "flows": 0, "up": 0.0, "down": 0.0 }
            }],
            "error": null,
            "system_doh": false
        });
        let (outcome, asked) = drive(
            &["probe", "127.0.0.1:9", "--json"],
            vec![Ok(json!({ "zapret2_dir": null })), Ok(routes)],
        );
        assert_eq!(asked, [Request::GetSettings, Request::ListRoutes]);
        let Ok(Done::Json(report)) = outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(report["host"], "127.0.0.1");
        assert_eq!(report["url"], "https://127.0.0.1:9");
        assert_eq!(report["dns"], json!(["127.0.0.1"]));
        assert_eq!(report["route"], "Local");
        assert_eq!(report["lists_error"], "the zapret2 folder is not set");
        assert_eq!(report["checks"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn the_arguments_are_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn every_command_sends_its_window_command() {
        let general = || "general (ALT11)".to_owned();
        let table: Vec<(&[&str], Request)> = vec![
            (&["status"], Request::GetOverview),
            (
                &["router", "on"],
                Request::SetRouterEnabled { enabled: true },
            ),
            (
                &["router", "off"],
                Request::SetRouterEnabled { enabled: false },
            ),
            (&["router", "status"], Request::RouterStatus),
            (&["routes", "list"], Request::ListRoutes),
            (
                &["routes", "show", "Discord голос"],
                Request::GetRoute {
                    name: "Discord голос".into(),
                },
            ),
            (
                &["routes", "enable", "v"],
                Request::SetRouteEnabled {
                    name: "v".into(),
                    enabled: true,
                },
            ),
            (
                &["routes", "disable", "v"],
                Request::SetRouteEnabled {
                    name: "v".into(),
                    enabled: false,
                },
            ),
            (
                &["routes", "remove", "v", "--yes"],
                Request::DeleteRoute { name: "v".into() },
            ),
            (
                &["routes", "preset", "discord-voice"],
                Request::AddRoutePreset {
                    preset: Preset::DiscordVoice,
                },
            ),
            (
                &["routes", "preset", "discord"],
                Request::AddRoutePreset {
                    preset: Preset::Discord,
                },
            ),
            (
                &["routes", "preset", "telegram"],
                Request::AddRoutePreset {
                    preset: Preset::Telegram,
                },
            ),
            (
                &["routes", "preset", "dbd"],
                Request::AddRoutePreset {
                    preset: Preset::Dbd,
                },
            ),
            (&["routes", "flows"], Request::RouteFlows { all: false }),
            (&["routes", "grant"], Request::GrantRouting),
            (
                &["routes", "flows", "--all"],
                Request::RouteFlows { all: true },
            ),
            (&["settings", "get"], Request::GetSettings),
            (
                &["proxy", "check", "127.0.0.1:2080"],
                Request::CheckProxy {
                    addr: "127.0.0.1:2080".into(),
                },
            ),
            (&["candidates"], Request::WizardCandidates),
            (&["strategies", "list"], Request::ListStrategies),
            (
                &["strategies", "show", "general (ALT11)"],
                Request::GetStrategy { name: general() },
            ),
            (
                &["apply", "general (ALT11)"],
                Request::ApplyStrategy { name: general() },
            ),
            (&["apply-best"], Request::ApplyBest),
            (&["restart"], Request::RestartZapret),
            (&["quick-check"], Request::QuickCheck),
            (&["zapret2", "info"], Request::Zapret2Info),
            (
                &["zapret2", "delete", "mine", "--yes"],
                Request::DeleteZapret2 {
                    name: "mine".into(),
                },
            ),
            (&["tests", "status"], Request::TestsStatus),
            (&["tests", "cancel"], Request::CancelTests),
            (&["tests", "list"], Request::ListRuns),
            (
                &["tests", "show", "2026-10-10_05-03-34", "--full"],
                Request::GetRun {
                    id: "2026-10-10_05-03-34".into(),
                },
            ),
            (
                &["tests", "report", "2026-10-10_05-03-34"],
                Request::RunReport {
                    id: "2026-10-10_05-03-34".into(),
                },
            ),
            (&["hosts", "plan"], Request::HostsPlan),
            (&["hosts", "apply", "--yes"], Request::ApplyHosts),
            (&["checks"], Request::SystemChecks),
            (
                &["checks", "fix", "enable-tcp-timestamps"],
                Request::FixCheck {
                    action: CheckAction::EnableTcpTimestamps,
                },
            ),
            (
                &["--yes", "checks", "fix", "remove-windivert"],
                Request::FixCheck {
                    action: CheckAction::RemoveWinDivert,
                },
            ),
            (
                &["checks", "fix", "remove-conflicts", "--yes"],
                Request::FixCheck {
                    action: CheckAction::RemoveConflicts,
                },
            ),
            (
                &["discord", "clear-cache", "--yes"],
                Request::ClearDiscordCache,
            ),
            (&["service", "remove", "--yes"], Request::RemoveService),
            (&["service", "start"], Request::StartService),
            (&["service", "stop"], Request::StopService),
            (&["service", "restart"], Request::RestartService),
            (&["service", "logs"], Request::ServiceLogs),
            (&["nft"], Request::NftRules),
            (&["dns-flush"], Request::FlushDns),
            (&["exclusions", "show"], Request::GetExclusions),
            (
                &["exclusions", "reset", "--yes"],
                Request::SaveExclusions {
                    exclusions: json!({ "domains": [], "ips": [], "ports": [] }),
                },
            ),
            (&["update"], Request::UpdateStatus),
            (&["update", "check"], Request::CheckUpdate),
            (&["update", "install", "--yes"], Request::InstallUpdate),
            (&["tg-ws", "status"], Request::TgWsStatus),
            (&["tg-ws", "install"], Request::InstallTgWs),
            (&["tg-ws", "on"], Request::SetTgWsEnabled { enabled: true }),
            (
                &["tg-ws", "off"],
                Request::SetTgWsEnabled { enabled: false },
            ),
        ];
        for (args, expected) in table {
            let (_, asked) = drive(args, Vec::new());
            assert_eq!(asked, [expected], "{args:?}");
        }
    }

    #[test]
    fn logs_and_nft_print_the_text_the_app_sends() {
        let (outcome, asked) = drive(&["service", "logs"], vec![Ok(json!("line 1\nline 2"))]);
        assert_eq!(asked, [Request::ServiceLogs]);
        assert_eq!(outcome, Ok(Done::Text("line 1\nline 2".into())));
        let (outcome, _) = drive(&["nft"], vec![Ok(json!("table inet zapret_hub {}"))]);
        assert_eq!(outcome, Ok(Done::Text("table inet zapret_hub {}".into())));
    }

    #[test]
    fn exclusions_are_read_changed_and_written_back() {
        let held = || {
            Ok(json!({
                "domains": ["vk.com"],
                "ips": ["10.0.0.0/8"],
                "ports": ["51413"],
            }))
        };
        let saved = |asked: &[Request]| -> Value {
            let [
                Request::GetExclusions,
                Request::SaveExclusions { exclusions },
            ] = asked
            else {
                panic!("{asked:?}")
            };
            exclusions.clone()
        };
        let (_, asked) = drive(
            &["exclusions", "add", "domains", "example.com"],
            vec![held()],
        );
        assert_eq!(saved(&asked)["domains"], json!(["vk.com", "example.com"]));
        assert_eq!(saved(&asked)["ports"], json!(["51413"]), "the rest stays");
        let (_, asked) = drive(&["exclusions", "add", "ports", "6881-6889"], vec![held()]);
        assert_eq!(saved(&asked)["ports"], json!(["51413", "6881-6889"]));
        let (_, asked) = drive(&["exclusions", "remove", "domains", "VK.com"], vec![held()]);
        assert_eq!(saved(&asked)["domains"], json!([]));
        // Already there, or not there: nothing is saved.
        let (outcome, asked) = drive(&["exclusions", "add", "ips", "10.0.0.0/8"], vec![held()]);
        assert_eq!(
            (code(outcome), asked),
            (FAILED, vec![Request::GetExclusions])
        );
        let (outcome, asked) = drive(&["exclusions", "remove", "ips", "1.2.3.4"], vec![held()]);
        assert_eq!(
            (code(outcome), asked),
            (FAILED, vec![Request::GetExclusions])
        );
        // Not an entry of its list: refused before the app is asked.
        for (list, value) in [
            ("domains", "localhost"),
            ("domains", "a b.com"),
            ("ips", "example.com"),
            ("ips", "10.0.0.0/33"),
            ("ports", "0"),
            ("ports", "9-1"),
            ("ports", "http"),
        ] {
            let (outcome, asked) = drive(&["exclusions", "add", list, value], Vec::new());
            assert_eq!(code(outcome), USAGE, "{list} {value}");
            assert!(asked.is_empty(), "{list} {value}");
        }
    }

    #[test]
    fn tg_ws_config_changes_only_what_is_given() {
        let status = || Ok(json!({"port": 1443, "secret": "ab", "args": "-v"}));
        let sent = |args: &[&str]| {
            let (_, asked) = drive(args, vec![status()]);
            let [
                Request::TgWsStatus,
                Request::SaveTgWsConfig { port, secret, args },
            ] = asked.as_slice()
            else {
                panic!("{asked:?}")
            };
            (*port, secret.clone(), args.clone())
        };
        assert_eq!(
            sent(&["tg-ws", "config", "--port", "9000"]),
            (9000, "ab".into(), "-v".into())
        );
        assert_eq!(
            sent(&["tg-ws", "config", "--secret", "cd"]),
            (1443, "cd".into(), "-v".into())
        );
        assert_eq!(
            sent(&["tg-ws", "config", "--args", "--dc-ip 2:149.154.167.220"]),
            (1443, "ab".into(), "--dc-ip 2:149.154.167.220".into())
        );
        let (outcome, asked) = drive(&["tg-ws", "config"], Vec::new());
        assert_eq!(code(outcome), USAGE);
        assert!(asked.is_empty());
    }

    #[test]
    fn what_the_window_confirms_needs_yes() {
        for args in [
            &["zapret2", "delete", "mine"][..],
            &["hosts", "apply"],
            &["checks", "fix", "remove-windivert"],
            &["checks", "fix", "remove-conflicts"],
            &["discord", "clear-cache"],
            &["service", "remove"],
            &["routes", "remove", "v"],
            &["exclusions", "reset"],
            &["update", "install"],
        ] {
            let (outcome, asked) = drive(args, Vec::new());
            assert_eq!(code(outcome), USAGE, "{args:?}");
            assert!(asked.is_empty(), "{args:?} reached the app");
        }
    }

    #[test]
    fn routes_add_and_edit_read_one_rule_from_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rule.toml");
        std::fs::write(
            &file,
            "[rule]\nprotocol = \"udp\"\nips = [\"104.29.0.0/16\"]\n",
        )
        .unwrap();
        let path = file.to_str().unwrap();
        let (_, asked) = drive(&["routes", "add", "v", "--file", path], Vec::new());
        let rule = parse_rule_file(
            "v",
            "[rule]\nprotocol = \"udp\"\nips = [\"104.29.0.0/16\"]\n",
        )
        .unwrap();
        assert_eq!(
            asked,
            [Request::SaveRoute {
                rule: rule.clone(),
                create: true
            }]
        );
        let (_, asked) = drive(&["routes", "edit", "v", "--file", path], Vec::new());
        assert_eq!(
            asked,
            [Request::SaveRoute {
                rule,
                create: false
            }]
        );
        std::fs::write(
            &file,
            "[rule]\nprotocol = \"udp\"\napps = [\"Discord.exe\"]\n",
        )
        .unwrap();
        let (_, asked) = drive(&["routes", "add", "v", "--file", path], Vec::new());
        let [Request::SaveRoute { rule, create: true }] = asked.as_slice() else {
            panic!("{asked:?}")
        };
        assert_eq!(rule.apps, ["Discord.exe"]);
        std::fs::write(
            &file,
            "[rule]\nprotocol = \"udp\"\nips = [\"1.1.1.1\"]\napps = [\"Disc*rd\"]\n",
        )
        .unwrap();
        let (outcome, asked) = drive(&["routes", "add", "v", "--file", path], Vec::new());
        assert!(asked.is_empty());
        let fail = outcome.err().unwrap();
        assert_eq!(fail.code, 2);
        assert!(fail.error.contains("is not a program"), "{}", fail.error);
        std::fs::write(
            &file,
            "[rule]\nprotocol = \"tcp\"\ndomains = [\"discord.com\"]\n",
        )
        .unwrap();
        let (_, asked) = drive(&["routes", "add", "v", "--file", path], Vec::new());
        let [Request::SaveRoute { rule, create: true }] = asked.as_slice() else {
            panic!("{asked:?}")
        };
        assert_eq!(rule.domains, ["discord.com"]);
    }

    #[test]
    fn answers_become_exit_codes() {
        let line = |text: &str| Ok(text.as_bytes().to_vec());
        assert_eq!(
            answer(line(r#"{"ok":true,"data":{"app":"0.2.0"}}"#)),
            Ok(json!({ "app": "0.2.0" }))
        );
        assert_eq!(answer(line(r#"{"ok":true}"#)), Ok(Value::Null));
        assert_eq!(
            answer(line(r#"{"ok":false,"error":"no test results yet"}"#)),
            Err(Fail::new(FAILED, "no test results yet"))
        );
        assert_eq!(
            answer(line(
                r#"{"ok":false,"refused":true,"error":"the CLI is off"}"#
            )),
            Err(Fail::new(UNAVAILABLE, "the CLI is off"))
        );
        assert_eq!(code(answer(line("<html>")).map(Done::Json)), UNAVAILABLE);
        let absent = answer(Err(io::ErrorKind::NotFound.into())).unwrap_err();
        assert_eq!(absent.code, UNAVAILABLE);
        assert!(absent.error.contains("not running"), "{}", absent.error);
        // An app whose pipe stopped is not running for the CLI, and `start` only shows its window.
        assert!(
            absent.error.contains("quit it from the tray"),
            "{}",
            absent.error
        );
        if cfg!(windows) {
            let busy = answer(Err(io::Error::from_raw_os_error(ERROR_PIPE_BUSY))).unwrap_err();
            assert!(busy.error.contains("busy"), "{}", busy.error);
        }
        let denied = answer(Err(io::ErrorKind::PermissionDenied.into())).unwrap_err();
        assert_eq!(denied.code, UNAVAILABLE);
        assert!(denied.error.contains("user who"), "{}", denied.error);
        // The pipe's "closed without a full answer" is no os error, and the app may have run the
        // command by then: the text says how to find out.
        let closed = answer(Err(io::ErrorKind::UnexpectedEof.into())).unwrap_err();
        assert_eq!(
            closed,
            Fail::new(
                UNAVAILABLE,
                "Zapret Hub closed the connection without a full answer, so the command may have \
                 run: check with `zapret-hub-cli status`"
            )
        );
    }

    #[test]
    fn bad_arguments_are_refused_by_clap() {
        for args in [
            &["settings", "set", "colour", "red"][..],
            // Only the window moves the folder whose winws2.exe SYSTEM runs; zapret_dir is gone.
            &["settings", "set", "zapret_dir", r"C:\Users\me\winws"],
            &["settings", "set", "zapret2_dir", r"D:\zapret2"],
            &["lists", "add", "everything", "x"],
            &["tests", "run", "--timeout", "5"],
            &["frobnicate"],
        ] {
            let parsed =
                Cli::try_parse_from(std::iter::once("zapret-hub-cli").chain(args.iter().copied()));
            assert!(parsed.is_err(), "{args:?}");
        }
        let err = Cli::try_parse_from(["zapret-hub-cli", "settings", "set", "colour", "red"])
            .unwrap_err()
            .render()
            .to_string();
        assert!(
            err.contains("socks5")
                && err.contains("cli_enabled")
                && !err.contains("zapret_dir")
                && !err.contains("zapret2_dir")
                && !err.contains('\u{1b}'),
            "{err}"
        );
    }

    fn settings() -> Value {
        json!({
            "zapret2_dir": "D:\\zapret2",
            "socks5": "127.0.0.1:2080",
            "autostart": false,
            "start_minimized": true,
            "theme": "system",
            "wizard_done": true,
            "cli_enabled": true,
        })
    }

    #[test]
    fn settings_set_changes_one_key_and_sends_all_of_them() {
        for (key, value, expected) in [
            ("socks5", "", Value::Null),
            ("socks5", "  ", Value::Null),
            ("theme", "dark", json!("dark")),
            ("cli_enabled", "false", json!(false)),
            ("start_minimized", "false", json!(false)),
            ("diag_observe_secs", "10", json!(10)),
            ("diag_observe_secs", "120", json!(120)),
            ("diag_budget_min", "1", json!(1)),
            ("diag_budget_min", "60", json!(60)),
            ("game_filter", "false", json!(false)),
            ("updates", "notify", json!("notify")),
        ] {
            let (outcome, asked) = drive(&["settings", "set", key, value], vec![Ok(settings())]);
            assert_eq!(outcome, Ok(Done::Json(json!({ "ok": true }))), "{key}");
            let mut changed = settings();
            changed[key] = expected;
            assert_eq!(
                asked,
                [
                    Request::GetSettings,
                    Request::SaveSettings { settings: changed }
                ]
            );
        }
    }

    #[test]
    fn settings_set_checks_the_value_before_asking() {
        for (key, value) in [
            ("theme", "blue"),
            ("updates", "daily"),
            ("autostart", "yes"),
            ("cli_enabled", "1"),
            ("diag_observe_secs", "9"),
            ("diag_observe_secs", "121"),
            ("diag_observe_secs", "fast"),
            ("diag_budget_min", "0"),
            ("diag_budget_min", "61"),
        ] {
            let (outcome, asked) = drive(&["settings", "set", key, value], vec![Ok(settings())]);
            assert_eq!(code(outcome), USAGE, "{key} {value}");
            assert!(asked.is_empty());
        }
    }

    #[test]
    fn proxy_check_without_an_address_takes_the_setting() {
        let (_, asked) = drive(&["proxy", "check"], vec![Ok(settings())]);
        assert_eq!(
            asked,
            [
                Request::GetSettings,
                Request::CheckProxy {
                    addr: "127.0.0.1:2080".into()
                }
            ]
        );
        let (outcome, asked) = drive(&["proxy", "check"], vec![Ok(json!({ "socks5": null }))]);
        assert_eq!(code(outcome), USAGE);
        assert_eq!(asked, [Request::GetSettings]);
    }

    #[test]
    fn zapret2_save_and_validate_send_the_text_of_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mine.txt");
        let text = "# mine\n--wf-tcp-out=443\n--lua-desync=fake:blob=fake_default_tls\n";
        std::fs::write(&file, format!("\u{feff}{text}")).unwrap();
        let path = file.to_str().unwrap();
        let (_, asked) = drive(&["zapret2", "save", "mine", path, "--create"], Vec::new());
        assert_eq!(
            asked,
            [Request::SaveZapret2 {
                name: "mine".into(),
                text: text.into(),
                create: true
            }]
        );
        let (_, asked) = drive(&["zapret2", "validate", path], Vec::new());
        assert_eq!(asked, [Request::ValidateZapret2 { text: text.into() }]);
        // PowerShell 5.1 `>` / `Out-File`: UTF-16LE with an FF FE BOM.
        let utf16: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        std::fs::write(&file, utf16).unwrap();
        let (_, asked) = drive(&["zapret2", "validate", path], Vec::new());
        assert_eq!(asked, [Request::ValidateZapret2 { text: text.into() }]);
        let missing = dir.path().join("none.txt");
        let (outcome, asked) = drive(
            &["zapret2", "validate", missing.to_str().unwrap()],
            Vec::new(),
        );
        assert_eq!(code(outcome), USAGE);
        assert!(asked.is_empty());
    }

    fn rows() -> Value {
        json!([
            { "name": "zapret2:general", "custom": false, "active": true, "error": null, "last": null, "flowseal_copy": false },
            { "name": "zapret2:broken", "custom": true, "active": false, "error": "--lua-desync calls nosuch", "last": null, "flowseal_copy": false },
            { "name": "zapret2:mine", "custom": true, "active": false, "error": null, "last": null, "flowseal_copy": false },
            { "name": "zapret2:general (ALT11)", "custom": false, "active": false, "error": null, "last": null, "flowseal_copy": true },
            { "name": "zapret2:general (ALT11)-tun", "custom": false, "active": false, "error": null, "last": null, "flowseal_copy": true, "tun": true },
        ])
    }

    #[test]
    fn tests_run_without_names_takes_every_strategy_that_passes() {
        let (outcome, asked) = drive(&["tests", "run"], vec![Ok(rows())]);
        assert_eq!(
            outcome,
            Ok(Done::Json(
                json!({ "started": true, "suite": "standard", "strategies": 3, "repeats": 1 })
            ))
        );
        assert_eq!(
            asked,
            [
                Request::ListStrategies,
                Request::StartTests {
                    request: TestRequest {
                        suite: Suite::Standard,
                        strategies: vec![
                            "zapret2:general".into(),
                            "zapret2:mine".into(),
                            "zapret2:general (ALT11)".into(),
                        ],
                        repeats: 1,
                    }
                }
            ]
        );
    }

    fn result(name: &str, launch_error: Option<&str>) -> StrategyResult {
        StrategyResult {
            name: name.into(),
            args_sha256: String::new(),
            launch_error: launch_error.map(str::to_owned),
            targets: Vec::new(),
            dpi: Vec::new(),
            score: Score {
                ok: 35,
                total: 36,
                ..Score::default()
            },
            passes: Vec::new(),
        }
    }

    fn test_run() -> TestRun {
        TestRun {
            id: "2026-10-11_10-00-00".into(),
            suite: Suite::Dpi,
            zapret2_version: None,
            canceled: false,
            restore_error: None,
            strategies: vec![
                result("general (ALT11)", None),
                result("general", Some("exit 1")),
            ],
        }
    }

    #[test]
    fn tests_run_wait_ends_with_the_ranking() {
        let finished =
            json!({ "testing": false, "live": null, "last": { "run_id": "2026-10-11_10-00-00" } });
        let (outcome, asked) = drive(
            &[
                "tests",
                "run",
                "--dpi",
                "--wait",
                "--repeats",
                "3",
                "general (ALT11)",
                "general",
            ],
            vec![
                Ok(Value::Null),
                Ok(finished),
                Ok(serde_json::to_value(test_run()).unwrap()),
            ],
        );
        assert_eq!(
            asked,
            [
                Request::StartTests {
                    request: TestRequest {
                        suite: Suite::Dpi,
                        strategies: vec!["general (ALT11)".into(), "general".into()],
                        repeats: 3,
                    }
                },
                Request::TestsStatus,
                Request::GetRun {
                    id: "2026-10-11_10-00-00".into()
                },
            ]
        );
        assert_eq!(outcome, Ok(Done::Json(compact(&test_run()))));
    }

    #[test]
    fn the_compact_ranking_keeps_places_scores_and_launch_errors() {
        let compact = compact(&test_run());
        assert_eq!(compact["suite"], "dpi");
        assert_eq!(compact["ranking"][0]["place"], 1);
        assert_eq!(compact["ranking"][0]["name"], "general (ALT11)");
        assert_eq!(compact["ranking"][0]["score"]["ok"], 35);
        assert_eq!(compact["ranking"][1]["launch_error"], "exit 1");
        assert!(compact["ranking"][0].get("targets").is_none());
    }

    fn diag_live(step: DiagStep, question: Option<&str>, choosing: bool) -> Value {
        serde_json::to_value(DiagLive {
            request: DiagRequest {
                profile: Some("discord".into()),
                app: None,
                mode: Mode::Auto,
                observe_secs: None,
                budget_min: None,
                goal: None,
            },
            progress: Some(step),
            question: question.map(str::to_owned),
            choosing: choosing.then(Vec::new),
            results: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn diag_run_requires_profile_or_app() {
        let (outcome, asked) = drive(&["diag", "run"], Vec::new());
        assert_eq!(code(outcome), USAGE);
        assert!(asked.is_empty());
    }

    #[test]
    fn diag_observe_out_of_range() {
        for flag in [
            ["--observe", "5"],
            ["--observe", "121"],
            ["--budget", "0"],
            ["--budget", "61"],
        ] {
            let (outcome, asked) = drive(
                &["diag", "run", "--profile", "discord", flag[0], flag[1]],
                Vec::new(),
            );
            assert_eq!(code(outcome), USAGE, "{flag:?}");
            assert!(asked.is_empty());
        }
    }

    #[test]
    fn diag_run_starts_with_the_request() {
        let (outcome, asked) = drive(
            &[
                "diag",
                "run",
                "--app",
                "game.exe",
                "--mode",
                "ask",
                "--observe",
                "10",
                "--budget",
                "5",
            ],
            Vec::new(),
        );
        assert_eq!(code(outcome), 0);
        assert_eq!(
            asked,
            [Request::StartDiag {
                request: DiagRequest {
                    profile: None,
                    app: Some("game.exe".into()),
                    mode: Mode::Ask,
                    observe_secs: Some(10),
                    budget_min: Some(5),
                    goal: None,
                }
            }]
        );
    }

    #[test]
    fn diag_apply_needs_yes() {
        let (outcome, asked) = drive(&["diag", "apply"], Vec::new());
        assert_eq!(code(outcome), USAGE);
        assert!(asked.is_empty());
        // No id: the newest report; no --fix: fix 0.
        let (_, asked) = drive(
            &["diag", "apply", "--yes"],
            vec![Ok(json!([
                ["2026-10-22_10-00-00", "discord"],
                ["2026-10-21_10-00-00", "dbd"]
            ]))],
        );
        assert_eq!(
            asked,
            [
                Request::DiagReports,
                Request::DiagApply {
                    id: "2026-10-22_10-00-00".into(),
                    fix: 0
                }
            ]
        );
        let (_, asked) = drive(&["diag", "apply", "a", "--fix", "2", "--yes"], Vec::new());
        assert_eq!(
            asked,
            [Request::DiagApply {
                id: "a".into(),
                fix: 2
            }]
        );
    }

    #[test]
    fn diag_show_takes_the_newest_report_without_an_id() {
        let (_, asked) = drive(&["diag", "show"], vec![Ok(json!([["b", "x"], ["a", "y"]]))]);
        assert_eq!(
            asked,
            [Request::DiagReports, Request::DiagReport { id: "b".into() }]
        );
        let (outcome, _) = drive(&["diag", "show"], vec![Ok(json!([]))]);
        assert_eq!(code(outcome), FAILED);
    }

    #[test]
    fn diag_answer_and_choose_send_their_replies() {
        let (_, asked) = drive(&["diag", "answer", "skip"], Vec::new());
        assert_eq!(
            asked,
            [Request::DiagAnswer {
                answer: Answer::Unknown
            }]
        );
        let (_, asked) = drive(&["diag", "choose", "a.com", "b.com"], Vec::new());
        assert_eq!(
            asked,
            [Request::DiagChoose {
                keys: vec!["a.com".into(), "b.com".into()]
            }]
        );
    }

    #[test]
    fn diag_run_wait_prints_progress_and_summary() {
        let step = |index| DiagStep::Path {
            group: 0,
            key: "1.2.3.0/24".into(),
            index,
            total: 4,
            label: "zapret".into(),
        };
        let summary = json!({ "id": "2026-10-22_10-00-00", "verdict_text": "готово" });
        let (outcome, asked, notes) = drive_noted(
            &["diag", "run", "--profile", "discord", "--wait", "--full"],
            vec![
                Ok(json!([["2026-10-21_10-00-00", "discord"]])),
                Ok(Value::Null),
                Ok(diag_live(step(0), None, false)),
                Ok(diag_live(step(1), None, false)),
                Ok(Value::Null),
                Ok(json!([
                    ["2026-10-22_10-00-00", "discord"],
                    ["2026-10-21_10-00-00", "discord"]
                ])),
                Ok(summary.clone()),
            ],
        );
        assert_eq!(outcome, Ok(Done::Json(summary)));
        assert_eq!(
            notes,
            [
                "culprit 1: path 1/4 zapret",
                "culprit 1: path 2/4 zapret",
                "culprit 1 1.2.3.0/24: пути не проверены"
            ]
        );
        assert_eq!(asked.len(), 7);
        assert_eq!(
            asked[6],
            Request::DiagReport {
                id: "2026-10-22_10-00-00".into()
            }
        );
    }

    #[test]
    fn diag_run_wait_prints_each_finished_path_and_each_group_once() {
        let step = |index, label: &str| DiagStep::Path {
            group: 0,
            key: "35.217.19.0/24".into(),
            index,
            total: 36,
            label: label.into(),
        };
        let score = |ok, median_ms| diag::evaluate::Score {
            ok,
            total: 3,
            median_ms,
            loss_pct: None,
            answer: None,
            probes: Vec::new(),
        };
        let with = |step, results: Vec<(PathKind, diag::evaluate::Score)>| {
            let mut live = diag_live(step, None, false);
            live["results"] = serde_json::to_value(results).unwrap();
            live
        };
        let current = (PathKind::Current, score(3, Some(26)));
        let direct = (PathKind::Direct, score(0, None));
        let (_, _, notes) = drive_noted(
            &["diag", "run", "--profile", "discord", "--wait"],
            vec![
                Ok(json!([])),
                Ok(Value::Null),
                Ok(with(step(0, "Как сейчас"), vec![])),
                Ok(with(step(1, "Напрямую мимо всего"), vec![current.clone()])),
                // Read again: nothing new.
                Ok(with(step(1, "Напрямую мимо всего"), vec![current.clone()])),
                Ok(with(DiagStep::RollingBack, vec![current, direct])),
                Ok(Value::Null),
            ],
        );
        assert_eq!(
            notes,
            [
                "culprit 1: path 1/36 Как сейчас",
                "culprit 1 35.217.19.0/24 · path 1/36 Как сейчас: работает, 3/3, 26 ms",
                "culprit 1: path 2/36 Напрямую мимо всего",
                "culprit 1 35.217.19.0/24 · path 2/36 Напрямую мимо всего: не работает, 0/3",
                "culprit 1 35.217.19.0/24: лучший путь — Как сейчас (работает, 3/3, 26 ms)",
                "rolling back",
            ]
        );
    }

    #[test]
    fn diag_stop_sends_its_request() {
        let (_, asked) = drive(&["diag", "stop"], Vec::new());
        assert_eq!(asked, [Request::StopDiag]);
    }

    #[test]
    fn diag_run_wait_stops_at_the_timeout() {
        let (outcome, asked) = drive(
            &[
                "diag",
                "run",
                "--profile",
                "discord",
                "--wait",
                "--timeout",
                "0",
            ],
            vec![
                Ok(json!([])),
                Ok(Value::Null),
                Ok(diag_live(DiagStep::Rechecking, None, false)),
            ],
        );
        assert_eq!(code(outcome), TIMED_OUT);
        assert_eq!(asked.len(), 3);
    }

    #[test]
    fn diag_run_wait_after_a_cancel_without_a_report_is_neutral() {
        let old = json!([["2026-10-21_10-00-00", "discord"]]);
        let (outcome, _) = drive(
            &["diag", "run", "--profile", "discord", "--wait"],
            vec![
                Ok(old.clone()),
                Ok(Value::Null),
                Ok(Value::Null),
                Ok(old),
                Ok(Value::Null),
            ],
        );
        assert_eq!(
            outcome,
            Err(Fail::new(
                FAILED,
                "the diagnostics ended without a report: canceled"
            ))
        );
    }

    #[test]
    fn diag_run_wait_prints_why_the_diagnostics_failed() {
        let old = json!([["2026-10-21_10-00-00", "discord"]]);
        let (outcome, _) = drive(
            &["diag", "run", "--profile", "discord", "--wait"],
            vec![
                Ok(old.clone()),
                Ok(Value::Null),
                Ok(Value::Null),
                Ok(old),
                Ok(json!("WinDivert refused the sniff handle")),
            ],
        );
        assert_eq!(
            outcome,
            Err(Fail::new(FAILED, "WinDivert refused the sniff handle"))
        );
    }

    #[test]
    fn diag_run_wait_prints_a_question_once_and_fails_without_a_new_report() {
        let asking = || diag_live(DiagStep::Rechecking, Some("Работает?"), false);
        let old = json!([["2026-10-21_10-00-00", "discord"]]);
        let (outcome, _, notes) = drive_noted(
            &[
                "diag",
                "run",
                "--profile",
                "discord",
                "--mode",
                "ask",
                "--wait",
            ],
            vec![
                Ok(old.clone()),
                Ok(Value::Null),
                Ok(asking()),
                Ok(asking()),
                Ok(Value::Null),
                Ok(old),
            ],
        );
        assert_eq!(code(outcome), FAILED);
        assert_eq!(notes, ["rechecking the other profiles", "Работает?"]);
    }

    #[test]
    fn tests_wait_reports_how_the_run_ended() {
        let idle = |last: Value| json!({ "testing": false, "live": null, "last": last });
        let (outcome, _) = drive(
            &["tests", "wait"],
            vec![Ok(idle(json!({ "error": "curl.exe was not found" })))],
        );
        assert_eq!(outcome, Err(Fail::new(FAILED, "curl.exe was not found")));
        let (outcome, _) = drive(&["tests", "wait"], vec![Ok(idle(Value::Null))]);
        assert_eq!(outcome, Ok(Done::Json(json!({ "last": null }))));
        let going = json!({ "testing": true, "live": null, "last": null });
        let (outcome, asked) = drive(&["tests", "wait", "--timeout", "0"], vec![Ok(going)]);
        assert_eq!(code(outcome), TIMED_OUT);
        assert_eq!(asked, [Request::TestsStatus]);
    }

    #[test]
    fn a_timeout_past_the_end_of_the_clock_means_no_limit() {
        // `Instant + Duration` panics there; only u64::MAX seconds gets that far.
        let huge = u64::MAX.to_string();
        let ended = json!({ "testing": false, "live": null, "last": null });
        let (outcome, asked) = drive(
            &["tests", "wait", "--timeout", &huge],
            vec![Ok(ended.clone())],
        );
        assert_eq!(outcome, Ok(Done::Json(json!({ "last": null }))));
        assert_eq!(asked, [Request::TestsStatus]);
        // The run has started by then.
        let (outcome, asked) = drive(
            &["tests", "run", "--wait", "--timeout", &huge, "general"],
            vec![Ok(Value::Null), Ok(ended)],
        );
        assert_eq!(outcome, Ok(Done::Json(json!({ "last": null }))));
        assert_eq!(
            asked,
            [
                Request::StartTests {
                    request: TestRequest {
                        suite: Suite::Standard,
                        strategies: vec!["general".into()],
                        repeats: 1,
                    }
                },
                Request::TestsStatus
            ]
        );
    }

    #[test]
    fn progress_goes_to_notes_and_never_into_the_json() {
        let live = json!({ "request": { "suite": "Standard", "strategies": ["a", "b"], "repeats": 3 },
            "current": 1, "restoring": false, "pass": 0, "results": [] });
        let going = json!({ "testing": true, "live": live, "last": null });
        let ended = json!({ "testing": false, "live": null, "last": null });
        let (outcome, _, notes) = drive_noted(
            &["tests", "run", "--wait", "a", "b"],
            vec![Ok(Value::Null), Ok(going), Ok(ended)],
        );
        assert_eq!(notes, ["pass 1/3: 2/2 b"]);
        assert_eq!(outcome, Ok(Done::Json(json!({ "last": null }))));
    }

    #[test]
    fn silent_commands_print_ok() {
        for args in [&["tests", "cancel"][..], &["restart"]] {
            let (outcome, _) = drive(args, Vec::new());
            assert_eq!(outcome, Ok(Done::Json(json!({ "ok": true }))), "{args:?}");
        }
    }

    #[test]
    fn failures_count_every_bad_check_over_all_passes() {
        use probe::curl::{CheckKind, CheckResult};
        use tester::model::TargetResult;
        let check = |kind, status, stderr: &str| CheckResult {
            kind,
            status,
            http_code: "000".into(),
            time_ms: None,
            stderr: stderr.into(),
        };
        let pass = |checks| Pass {
            launch_error: None,
            targets: vec![TargetResult {
                name: "YouTube".into(),
                url: None,
                extra: false,
                checks,
                ping_ms: None,
            }],
            dpi: Vec::new(),
            score: Score::default(),
        };
        let bad = pass(vec![
            check(CheckKind::Http, CheckStatus::Ok, ""),
            check(
                CheckKind::Tls12,
                CheckStatus::Error,
                "
curl: (28) timeout
more",
            ),
        ]);
        let mut worse = bad.clone();
        worse.targets[0].checks[1].stderr = "curl: (35) reset".into();
        let mut strategy = result("general", None);
        strategy.passes = vec![bad, worse];
        let mut run = test_run();
        run.strategies = vec![strategy, result("clean", None)];
        assert_eq!(
            failures_of(&run),
            json!({ "general": { "YouTube Tls12 Error":
                { "count": 2, "sample_error": "curl: (28) timeout" } } })
        );
    }

    #[test]
    fn progress_names_each_strategy_once() {
        let live = Live {
            request: TestRequest {
                suite: Suite::Standard,
                strategies: vec!["general".into(), "general (ALT2)".into()],
                repeats: 1,
            },
            current: Some(1),
            restoring: false,
            pass: 0,
        };
        let mut shown = None;
        assert_eq!(
            progress(&live, &mut shown).as_deref(),
            Some("2/2 general (ALT2)")
        );
        assert_eq!(progress(&live, &mut shown), None);
    }

    #[test]
    fn progress_names_each_pass_of_one_strategy() {
        let mut live = Live {
            request: TestRequest {
                suite: Suite::Standard,
                strategies: vec!["general".into()],
                repeats: 3,
            },
            current: Some(0),
            restoring: false,
            pass: 0,
        };
        let mut shown = None;
        assert_eq!(
            progress(&live, &mut shown).as_deref(),
            Some("pass 1/3: 1/1 general")
        );
        live.pass = 1;
        assert_eq!(
            progress(&live, &mut shown).as_deref(),
            Some("pass 2/3: 1/1 general")
        );
        assert_eq!(progress(&live, &mut shown), None);
    }

    #[test]
    fn version_answers_without_the_app() {
        let (outcome, _) = drive(
            &["version"],
            vec![Err(Fail::new(UNAVAILABLE, "Zapret Hub is not running"))],
        );
        assert_eq!(
            outcome,
            Ok(Done::Json(json!({
                "cli": env!("CARGO_PKG_VERSION"),
                "protocol": 6,
                "app": null,
            })))
        );
    }
}
