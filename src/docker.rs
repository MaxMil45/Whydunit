//! Runs each experiment in a pair of disposable containers.
//!
//! The first container is a fake internet with no network of its own. The second
//! shares that network, so the code under test can reach nothing else.

use crate::{
    image,
    model::{Behaviour, Factor, Project, RunResult, RunSpec, Runner},
    policy::normalise,
    progress::Progress,
    strace::parse_traces,
    verdict::check_baseline,
};
use anyhow::{Context, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, sleep},
    time::{Duration, Instant},
};
use tempfile::TempDir;

const SINK_START_LIMIT: Duration = Duration::from_secs(30);
const DOWNLOADS: &str = "downloads";
const FETCH_LIMIT: Duration = Duration::from_secs(600);
/// Nothing else is copied, so tokens in `.npmrc` or `.env` stay on the host.
pub const PROJECT_FILES: [&str; 2] = ["package.json", "package-lock.json"];
const MAX_EVIDENCE_FILE: u64 = 64 * 1024 * 1024;
/// Bound what is read from a failing container, since the package controls its output.
const MAX_LOG_LINES: &str = "100";
const MAX_RAW_OUTPUT: usize = 64 * 1024;
const MAX_DRAIN_OUTPUT: u64 = 16 * 1024 * 1024;
const MAX_OUTPUT_LINES: usize = 15;
const MAX_OUTPUT_CHARS: usize = 1200;
const MAX_LINE_CHARS: usize = 300;
const NPM_LOG_NOTE: &str = "npm error A complete log of this run can be found in:";
/// Emitted by npm 11 because the image sets `npm_config_nodedir` for native builds.
const NPM_NODEDIR_WARN: &str = "npm warn Unknown env config \"nodedir\".";
const POLL: Duration = Duration::from_millis(50);
/// Docker sometimes fails for a moment, which should not waste an hour of experiments.
const ATTEMPTS: usize = 3;
/// What the tracer needs to run the install as another user, and to read what it leaves.
const TRACER_POWERS: [&str; 6] = ["SETUID", "SETGID", "SYS_PTRACE", "DAC_OVERRIDE", "CHOWN", "FOWNER"];
/// Containers that use the real internet must not trust the fake one's certificates.
const REAL_INTERNET: [&str; 6] = ["--cap-drop", "ALL", "--user", "node", "-e", "NODE_EXTRA_CA_CERTS="];

static STOPPED: AtomicBool = AtomicBool::new(false);

/// Makes all work end soon with an error, so that containers are still cleaned up.
pub fn stop() {
    STOPPED.store(true, Ordering::Relaxed);
}

pub fn check_not_stopped() -> anyhow::Result<()> {
    if STOPPED.load(Ordering::Relaxed) {
        bail!("stopped");
    }
    Ok(())
}

/// Names a reason only when it is certain. Otherwise it repeats what is known.
#[derive(Debug)]
pub enum DockerUnavailable {
    NotInstalled,
    NotRunning,
    Denied,
    NotStarted(String),
    Other(String),
}

impl DockerUnavailable {
    fn from_start(error: &std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::NotFound => Self::NotInstalled,
            _ => Self::NotStarted(error.to_string()),
        }
    }

    /// Only a local Docker can be called stopped. One elsewhere may just be out of reach.
    fn from_message(message: &str) -> Self {
        let lines: Vec<_> = message.lines().map(|line| line.trim().to_lowercase()).collect();
        let local = |signs: &[&str]| {
            lines.iter().any(|line| {
                ["unix://", "dial unix", "npipe:", "//./pipe/"].iter().any(|place| line.contains(place))
                    && signs.iter().any(|sign| line.contains(sign))
            })
        };
        if local(&["permission denied", "access is denied"]) {
            Self::Denied
        } else if local(&["is the docker daemon running", "no such file or directory", "connection refused", "cannot find the file"]) {
            Self::NotRunning
        } else {
            Self::Other(message.split_whitespace().collect::<Vec<_>>().join(" "))
        }
    }
}

impl std::fmt::Display for DockerUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInstalled => f.write_str(
                "Docker is not installed, or its `docker` command is not on the PATH. Install it from https://www.docker.com/ and try again.",
            ),
            Self::NotRunning => f.write_str("Docker is not running. Start it (on Windows or macOS, open Docker Desktop) and try again."),
            Self::Denied => f.write_str("Access to Docker was denied. Check that your account is allowed to use Docker, then try again."),
            Self::NotStarted(error) => write!(f, "The `docker` command could not be started: {error}"),
            Self::Other(said) if said.is_empty() => f.write_str("Docker could not be used, so nothing was run. It gave no reason."),
            Self::Other(said) => write!(f, "Docker could not be used, so nothing was run. It said: {said}"),
        }
    }
}

impl std::error::Error for DockerUnavailable {}

pub struct DockerRunner {
    program: PathBuf,
    timeout: Duration,
    /// Holds the DNS settings and replayed downloads mounted into containers.
    settings: TempDir,
    next_id: AtomicU64,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum SinkEvent {
    /// `every_port` says whether it also reads ports that have no server of their own.
    Ready { every_port: bool },
    /// Traffic arrived that could not be read.
    Unread,
    Dns { host: String },
    /// Raw bytes that are no such request come with an empty method and address.
    Http { host: String, method: String, url: String, replayed: bool, request_b64: String },
}

#[derive(Deserialize)]
struct Exit {
    exit_code: i32,
}

/// Checks everything that can be checked without Docker, and returns the parsed lockfile.
pub fn check_project(folder: &Path) -> anyhow::Result<serde_json::Value> {
    if !folder.try_exists().with_context(|| format!("could not read {}", folder.display()))? {
        bail!("{} does not exist", folder.display());
    }
    if !folder.is_dir() {
        bail!("{} is not a folder. Choose the one that holds package.json.", folder.display());
    }
    let read = |file: &str, advice: &str| match fs::read(folder.join(file)) {
        Ok(contents) => {
            // npm skips this mark too.
            let json = contents.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&contents);
            match serde_json::from_slice::<serde_json::Value>(json) {
                Ok(value) if value.is_object() => Ok(value),
                Ok(_) => bail!("{} is empty, damaged or not a JSON object: expected a JSON object. Repair it and try again.", folder.join(file).display()),
                Err(error) => bail!("{} is empty, damaged or not a JSON object: {error}. Repair it and try again.", folder.join(file).display()),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => bail!("{} has no {file}. {advice}", folder.display()),
        Err(error) => Err(error).with_context(|| format!("could not read {}", folder.join(file).display())),
    };
    let [package, lock] = PROJECT_FILES;
    read(package, "Choose the folder of an npm project.")?;
    let lock = read(lock, &lockfile_advice(folder))?;
    let local = crate::lockfile::local_packages_in(&lock);
    if let Some(first) = local.first() {
        let more = if local.len() > 1 { format!(" and {} more", local.len() - 1) } else { String::new() };
        bail!(
            "{} uses packages from folders or files on this computer: {first}{more}. \
             Whydunit does not support workspaces or `file:` packages yet, so nothing was tested.",
            folder.display()
        );
    }
    Ok(lock)
}

/// What to do about a missing `package-lock.json`.
fn lockfile_advice(folder: &Path) -> String {
    if folder.join("npm-shrinkwrap.json").is_file() {
        return "Whydunit does not read its npm-shrinkwrap.json. Both files have the same format, so you can check a copy named package-lock.json.".into();
    }
    let other = ["pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"].into_iter().find(|file| folder.join(file).is_file());
    other.map_or_else(
        || "Run `npm install --package-lock-only` there first.".into(),
        |file| {
            format!(
                "Whydunit reads only npm lockfiles, not {file}. In a copy of the project, `npm install --package-lock-only` can make one, \
                 but it may choose other versions than you install now."
            )
        },
    )
}

/// Differences on disk between the start and end of a run, however they were made.
#[derive(Deserialize)]
struct Changes {
    written: Vec<String>,
    deleted: Vec<String>,
    /// Fake secrets that were given a second name, which allows reading them unseen.
    linked: Vec<String>,
    /// Files inside the project that no install script owns.
    altered: Vec<String>,
}

impl DockerRunner {
    pub fn new(timeout: Duration) -> anyhow::Result<Self> {
        Self::with_program(Path::new("docker"), timeout)
    }

    pub fn with_program(program: &Path, timeout: Duration) -> anyhow::Result<Self> {
        let answers = |args: &[&str]| {
            Command::new(program)
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        };
        let asked = Command::new(program).args(["version", "--format", "{{.Server.Version}}"]).output();
        let asked = asked.map_err(|error| DockerUnavailable::from_start(&error))?;
        if !asked.status.success() {
            return Err(DockerUnavailable::from_message(&String::from_utf8_lossy(&asked.stderr)).into());
        }
        if !answers(&["image", "inspect", image::tag()]) {
            let folder = tempfile::tempdir()?;
            image::write_to(folder.path())?;
            let mut build = Command::new(program);
            build.args(["build", "--quiet", "--tag", image::tag(), path(folder.path())?]);
            let progress = Progress::new("Building the container image, once, which takes a few minutes");
            let built = progress.during(|| build.output())?;
            if !built.status.success() {
                bail!("the container image could not be built:\n{}", String::from_utf8_lossy(&built.stderr).trim());
            }
        }
        // Interrupted sessions leave containers that stop themselves; clear old ones.
        answers(&["container", "prune", "--force", "--filter", "label=whydunit=1", "--filter", "until=10m"]);
        answers(&["image", "prune", "--all", "--force", "--filter", "label=whydunit-project=1", "--filter", "until=24h"]);
        let settings = tempfile::tempdir()?;
        fs::create_dir(settings.path().join(DOWNLOADS))?;
        fs::write(settings.path().join("resolv.conf"), "nameserver 127.0.0.1\n")?;
        Ok(Self { program: program.to_owned(), timeout, settings, next_id: AtomicU64::new(0) })
    }

    fn docker(&self, args: &[&str]) -> anyhow::Result<String> {
        let out = Command::new(&self.program).args(args).output().context("could not start docker")?;
        if !out.status.success() {
            bail!("docker {} failed: {}", args[0], String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Creates a stopped container that is removed when the guard is dropped.
    fn create(&self, image: &str, role: &str, options: &[&str], script: &str, limit: Duration) -> anyhow::Result<Container<'_>> {
        let number = self.next_id.fetch_add(1, Ordering::Relaxed);
        let owner = format!("whydunit-owner={}", std::process::id());
        let container = Container { runner: self, name: format!("whydunit-{}-{number}-{role}", std::process::id()) };
        let mut args = vec![
            "create", "--label", "whydunit=1", "--label", &owner, "--name", &container.name,
            "--memory", "1g", "--pids-limit", "512", "--security-opt", "no-new-privileges",
        ];
        args.extend(options);
        // The container stops itself even if this program is killed first.
        let lifetime = (limit + SINK_START_LIMIT * 2).as_secs().to_string();
        args.extend([image, "timeout", "--signal=KILL", &lifetime, "node", script]);
        self.docker(&args)?;
        Ok(container)
    }

    /// Downloads a project's packages, without running any of their code.
    pub fn fetch(&self, folder: &Path) -> anyhow::Result<Fetched<'_>> {
        check_project(folder)?;
        let container = self.create(image::tag(), "fetch", &REAL_INTERNET, "/opt/whydunit/fetch.js", FETCH_LIMIT)?;
        for file in PROJECT_FILES {
            self.docker(&["cp", path(&folder.join(file))?, &format!("{}:/input/{file}", container.name)])?;
        }
        container.start()?;
        if !container.finishes_within(FETCH_LIMIT)? {
            bail!("downloading the packages took too long");
        }
        let logs = Command::new(&self.program).args(["logs", &container.name]).output()?;
        if self.docker(&["inspect", "--format", "{{.State.ExitCode}}", &container.name])?.trim() != "0" {
            bail!("the packages could not be downloaded:\n{}", String::from_utf8_lossy(&logs.stderr).trim());
        }
        let packages = serde_json::from_slice(&logs.stdout).context("unexpected output from the download step")?;
        let image = format!("whydunit-project:{}", container.name);
        // The runs use the fake internet, so they must trust its certificates again.
        let trust = "ENV NODE_EXTRA_CA_CERTS=/opt/whydunit/ca/ca.pem";
        self.docker(&["commit", "--change", "LABEL whydunit-project=1", "--change", trust, &container.name, &image])?;
        Ok(Fetched { runner: self, image, packages, installed: false })
    }

    /// Fetches public files, so that every later run is given the same copy, and asks for
    /// each again to see whether it stays the same. Nothing the install sent is passed on
    /// except the address. Redirects are followed only to `hosts`, unless that is empty.
    /// `servers` stands in for the real internet in the planted cases.
    pub fn download(&self, wanted: &BTreeSet<String>, hosts: &BTreeSet<String>, servers: Option<&serde_json::Value>) -> anyhow::Result<Downloaded> {
        let store = self.settings.path().join(DOWNLOADS);
        let batch = self.next_id.fetch_add(1, Ordering::Relaxed).to_string();
        let offline = [&REAL_INTERNET[..], &["--network", "none"]].concat();
        let options = if servers.is_some() { &offline } else { &REAL_INTERNET[..] };
        let container = self.create(image::tag(), "download", options, "/opt/whydunit/download.js", FETCH_LIMIT)?;
        let folder = tempfile::tempdir()?;
        let list = folder.path().join("wanted.json");
        fs::write(&list, serde_json::json!({ "urls": wanted, "hosts": hosts, "servers": servers }).to_string())?;
        self.docker(&["cp", path(&list)?, &format!("{}:/input/wanted.json", container.name)])?;
        container.start()?;
        if !container.finishes_within(FETCH_LIMIT)? {
            bail!("a download took too long");
        }
        self.docker(&["cp", &format!("{}:/files", container.name), path(&store.join(&batch))?])?;
        let result = fs::read(store.join(&batch).join("result.json"));
        if result.is_err() {
            // The fake internet reads every folder here, so leave none without a list.
            fs::remove_dir_all(store.join(&batch))?;
        }
        let Index { index, failed, changed } = serde_json::from_slice(&result.context("the download step failed")?)?;
        Ok(Downloaded { answered: index.into_keys().collect(), failed, changed })
    }

    /// Later runs get no replayed downloads until there are new ones.
    pub fn forget_downloads(&self) -> anyhow::Result<()> {
        let store = self.settings.path().join(DOWNLOADS);
        fs::remove_dir_all(&store)?;
        Ok(fs::create_dir(store)?)
    }

    /// Installs once with everything in `spec`, and keeps the outcome for loading packages from.
    pub fn install(&self, spec: &RunSpec) -> anyhow::Result<Fetched<'_>> {
        let image = format!("whydunit-project:{}-installed-{}", std::process::id(), self.next_id.fetch_add(1, Ordering::Relaxed));
        // Made first, so that the image is removed even if a later step fails.
        let installed = Fetched { runner: self, image, packages: Vec::new(), installed: true };
        let result = self.attempt(spec, Some(&installed.image))?;
        check_baseline(&[result], spec.project.doing())?;
        Ok(installed)
    }

    fn attempt(&self, spec: &RunSpec, keep: Option<&str>) -> anyhow::Result<RunResult> {
        let mut attempt = 1;
        loop {
            check_not_stopped()?;
            match self.run_once(spec, keep) {
                Err(_) if attempt < ATTEMPTS && !STOPPED.load(Ordering::Relaxed) => attempt += 1,
                result => return result,
            }
        }
    }

    /// A run that ends well is kept as an image with the name in `keep`.
    fn run_once(&self, spec: &RunSpec, keep: Option<&str>) -> anyhow::Result<RunResult> {
        let resolv = format!("{}:/etc/resolv.conf:ro", path(&self.settings.path().join("resolv.conf"))?);
        let downloads = format!("{}:/downloads:ro", path(&self.settings.path().join(DOWNLOADS))?);
        let options = [
            "--network", "none", "-v", &resolv, "-v", &downloads, "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
            // The downloads may belong to another user on the computer they came from.
            "--cap-add", "DAC_OVERRIDE",
            // It moves traffic for unusual ports to one it reads, in its own network only.
            "--cap-add", "NET_ADMIN",
        ];
        // Servers must agree with the moved clock, or their certificates would look too old.
        let clock = ["-e", "LD_PRELOAD=/opt/whydunit/clock.so"];
        let options = [&options[..], if spec.enabled.contains(&Factor::Later) { &clock } else { &[] }].concat();
        let sink = self.create(image::tag(), "sink", &options, "/opt/whydunit/sink.js", self.timeout)?;
        sink.start()?;
        let deadline = Instant::now() + SINK_START_LIMIT;
        while !sink.sink_events()?.iter().any(|event| matches!(event, SinkEvent::Ready { .. })) {
            if Instant::now() >= deadline {
                bail!("the fake internet did not start");
            }
            sleep(POLL);
        }

        let network = format!("container:{}", sink.name);
        let mut options = vec!["--network", &network, "-v", &resolv, "--user", "root", "--cap-drop", "ALL"];
        options.extend(TRACER_POWERS.iter().flat_map(|power| ["--cap-add", power]));
        let image = match &spec.project {
            Project::Folder(_) => image::tag(),
            Project::Image(name) | Project::Installed(name) => name,
        };
        let target = self.create(image, "target", &options, "/opt/whydunit/entry.js", self.timeout)?;
        let folder = tempfile::tempdir()?;
        let config = folder.path().join("run.json");
        fs::write(&config, run_config(spec).to_string())?;
        self.docker(&["cp", path(&config)?, &format!("{}:/input/run.json", target.name)])?;
        if let Project::Folder(tree) = &spec.project {
            self.docker(&["cp", path(tree)?, &format!("{}:/input/tree", target.name)])?;
        }
        target.start()?;
        if !target.finishes_within(self.timeout)? {
            let problem = Some(format!("it was still running after {} seconds", self.timeout.as_secs()));
            return Ok(RunResult { problem, ..Default::default() });
        }

        let output = folder.path().join("out");
        self.docker(&["cp", &format!("{}:/out", target.name), path(&output)?])?;
        let events = sink.sink_events()?;
        if self.docker(&["inspect", "--format", "{{.State.Running}}", &sink.name])?.trim() != "true" {
            // Only the code under test talks to it, so this is its doing and may happen again.
            return Ok(RunResult { problem: Some("it brought down the fake internet".into()), ..Default::default() });
        }
        let mut result = collect(&output, events, user_of(spec))?;
        if result.exit_code != Some(0) {
            match target.tail_output() {
                Ok(text) => result.output = text,
                Err(()) => result.output_unreadable = true,
            }
        } else if let Some(image) = keep.filter(|_| result.completed) {
            self.docker(&["commit", "--change", "LABEL whydunit-project=1", &target.name, image])?;
        }
        Ok(result)
    }
}

/// What came of the addresses that an install asked for.
#[derive(Debug, Default)]
pub struct Downloaded {
    /// Includes the addresses that these redirected to.
    pub answered: BTreeSet<String>,
    /// Why each of the others was not fetched.
    pub failed: BTreeMap<String, String>,
    /// Those that were not answered in the same way twice.
    pub changed: BTreeSet<String>,
}

#[derive(Deserialize)]
struct Index {
    index: BTreeMap<String, serde_json::Value>,
    failed: BTreeMap<String, String>,
    changed: BTreeSet<String>,
}

/// A package that runs code when it is installed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    /// The install path below `node_modules`.
    pub location: String,
    pub name: String,
    pub version: String,
    /// The text of each script npm runs on install. Missing in older saved results.
    #[serde(default)]
    pub scripts: Option<BTreeMap<String, String>>,
    /// Checksums of the package's own files that those scripts name. Missing in older saved results.
    #[serde(default)]
    pub files: Option<BTreeMap<String, String>>,
    /// Dev dependencies of a git package with a `prepare` script that are not installed offline.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_dev_dependencies: Vec<String>,
    pub chain: Option<crate::lockfile::Chain>,
}

/// A downloaded or installed project, kept as an image until this is dropped.
pub struct Fetched<'a> {
    runner: &'a DockerRunner,
    image: String,
    pub packages: Vec<Package>,
    installed: bool,
}

impl Fetched<'_> {
    pub fn project(&self) -> Project {
        if self.installed { Project::Installed(self.image.clone()) } else { Project::Image(self.image.clone()) }
    }
}

impl Drop for Fetched<'_> {
    fn drop(&mut self) {
        let _ = self.runner.docker(&["rmi", "-f", &self.image]);
    }
}

struct Container<'a> {
    runner: &'a DockerRunner,
    name: String,
}

impl Container<'_> {
    fn start(&self) -> anyhow::Result<()> {
        self.runner.docker(&["start", &self.name]).map(drop)
    }

    fn sink_events(&self) -> anyhow::Result<Vec<SinkEvent>> {
        self.runner
            .docker(&["logs", &self.name])?
            .lines()
            .map(|line| serde_json::from_str(line).with_context(|| format!("unexpected sink output: {line}")))
            .collect()
    }

    /// Reads a bounded tail of the container's stdout and stderr after it exits.
    fn tail_output(&self) -> Result<Option<String>, ()> {
        let child = Command::new(&self.runner.program)
            .args(["logs", "--tail", MAX_LOG_LINES, &self.name])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| ())?;
        let (out, out_cut, err, err_cut) = read_command_tail(child, MAX_RAW_OUTPUT, MAX_DRAIN_OUTPUT)?;
        Ok(clean_install_output_bytes(&out, out_cut, &err, err_cut))
    }

    /// Returns false if the container is still running when time runs out.
    fn finishes_within(&self, limit: Duration) -> anyhow::Result<bool> {
        let deadline = Instant::now() + limit;
        let mut wait = Command::new(&self.runner.program)
            .args(["wait", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        loop {
            if check_not_stopped().is_err() {
                wait.kill()?;
                wait.wait()?;
                bail!("stopped");
            }
            if let Some(status) = wait.try_wait()? {
                if !status.success() {
                    bail!("lost contact with container {}", self.name);
                }
                return Ok(true);
            }
            if Instant::now() >= deadline {
                wait.kill()?;
                wait.wait()?;
                return Ok(false);
            }
            sleep(POLL);
        }
    }
}

impl Drop for Container<'_> {
    fn drop(&mut self) {
        let _ = self.runner.docker(&["rm", "-f", &self.name]);
    }
}

impl Runner for DockerRunner {
    fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
        self.attempt(spec, None)
    }
}

fn path(path: &Path) -> anyhow::Result<&str> {
    path.to_str().with_context(|| format!("path is not valid text: {}", path.display()))
}

fn run_config(spec: &RunSpec) -> serde_json::Value {
    let locations = |factors: &mut dyn Iterator<Item = &Factor>| -> Vec<String> {
        factors
            .filter_map(|factor| match factor {
                Factor::Package(location) => Some(location.clone()),
                _ => None,
            })
            .collect()
    };
    let mut env = spec.secrets.environment();
    env.extend(spec.enabled.iter().filter_map(|factor| match factor {
        Factor::Env(name) => Some((name.as_str(), "true".to_owned())),
        _ => None,
    }));
    let user = user_of(spec);
    let files: BTreeMap<_, _> = spec.secrets.files().into_iter().map(|(file, text)| (rename_home(file, "node", user), text)).collect();
    serde_json::json!({
        "user": user,
        "load": matches!(spec.project, Project::Installed(_)),
        "later": spec.enabled.contains(&Factor::Later),
        "packages": locations(&mut spec.all.iter()),
        "disabled": locations(&mut spec.all.difference(&spec.enabled)),
        "env": env,
        "files": files,
    })
}

fn user_of(spec: &RunSpec) -> &str {
    let chosen = spec.enabled.iter().find_map(|factor| match factor {
        Factor::User(name) => Some(name.as_str()),
        _ => None,
    });
    chosen.unwrap_or("node")
}

/// Exchanges two users' home folders wherever they are mentioned. The same file in the
/// home folder then has one name whoever ran the install, so that runs can be compared.
fn rename_home<'a>(text: &'a str, a: &str, b: &str) -> Cow<'a, str> {
    if a == b {
        return text.into();
    }
    let mut parts = text.split("/home/");
    let mut renamed = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let end = part.find(|c: char| !c.is_alphanumeric() && !matches!(c, '.' | '_' | '-')).unwrap_or(part.len());
        let (user, rest) = part.split_at(end);
        let user = if user == a { b } else if user == b { a } else { user };
        renamed.extend(["/home/", user, rest]);
    }
    renamed.into()
}

fn read_command_tail(mut child: Child, max_raw: usize, max_drain: u64) -> Result<(Vec<u8>, bool, Vec<u8>, bool), ()> {
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(());
    };
    let Some(stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(());
    };
    let stop = Arc::new(AtomicBool::new(false));
    let (out_stop, err_stop) = (Arc::clone(&stop), Arc::clone(&stop));
    let out_handle = thread::spawn(move || read_stream_tail(stdout, &out_stop, max_raw, max_drain));
    let err_handle = thread::spawn(move || read_stream_tail(stderr, &err_stop, max_raw, max_drain));
    // Stop the child before joining both readers so a silent sibling pipe cannot hang.
    let status = loop {
        if stop.load(Ordering::Relaxed) {
            let _ = child.kill();
            break child.wait();
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => sleep(POLL),
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(err);
            }
        }
    };
    let hit_limit = stop.load(Ordering::Relaxed);
    let (out, out_cut) = out_handle.join().unwrap_or_default();
    let (err, err_cut) = err_handle.join().unwrap_or_default();
    if !hit_limit && !status.is_ok_and(|s| s.success()) {
        return Err(());
    }
    Ok((out, out_cut, err, err_cut))
}

fn read_stream_tail(mut reader: impl Read, stop: &AtomicBool, max_raw: usize, max_drain: u64) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                kept.extend_from_slice(&buf[..n]);
                if kept.len() > max_raw * 2 {
                    let drop_n = kept.len() - max_raw;
                    kept.drain(..drop_n);
                    truncated = true;
                }
                if total >= max_drain {
                    stop.store(true, Ordering::Relaxed);
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if kept.len() > max_raw {
        let drop_n = kept.len() - max_raw;
        kept.drain(..drop_n);
        truncated = true;
    }
    (kept, truncated)
}

fn fits_budget(lines: &[String]) -> bool {
    if lines.len() > MAX_OUTPUT_LINES {
        return false;
    }
    let chars: usize = lines.iter().map(|line| line.chars().count()).sum();
    chars + lines.len().saturating_sub(1) <= MAX_OUTPUT_CHARS
}

/// Cleans and bounds hostile stdout/stderr bytes from a failing install.
pub fn clean_install_output(stdout: &[u8], stderr: &[u8]) -> Option<String> {
    clean_install_output_bytes(stdout, false, stderr, false)
}

fn clean_install_output_bytes(stdout: &[u8], stdout_cut: bool, stderr: &[u8], stderr_cut: bool) -> Option<String> {
    let mut lines = clean_lines(&decode_tail(stdout, stdout_cut));
    lines.extend(clean_lines(&decode_tail(stderr, stderr_cut)));
    if lines.is_empty() {
        return None;
    }
    let useful: Vec<String> = lines
        .iter()
        .filter(|line| !line.starts_with(NPM_LOG_NOTE) && !line.starts_with(NPM_NODEDIR_WARN))
        .cloned()
        .collect();
    let lines = if useful.is_empty() { lines } else { useful };
    let lines = if !fits_budget(&lines) && lines.iter().any(|line| line.starts_with("npm error ")) {
        let without_warnings: Vec<String> = lines.iter().filter(|line| !line.starts_with("npm warn ")).cloned().collect();
        if without_warnings.is_empty() { lines } else { without_warnings }
    } else {
        lines
    };
    let start = lines.len().saturating_sub(MAX_OUTPUT_LINES);
    let mut tail: Vec<String> = lines[start..].iter().map(|line| truncate_tail(line, MAX_LINE_CHARS)).collect();
    let mut kept = Vec::new();
    let mut used = 0usize;
    let mut cut = start > 0;
    for line in tail.drain(..).rev() {
        let sep = usize::from(!kept.is_empty());
        let len = line.chars().count();
        if !kept.is_empty() && used + sep + len > MAX_OUTPUT_CHARS {
            cut = true;
            break;
        }
        let line = if used + sep + len > MAX_OUTPUT_CHARS {
            cut = true;
            truncate_tail(&line, MAX_OUTPUT_CHARS.saturating_sub(sep + used))
        } else {
            line
        };
        used += sep + line.chars().count();
        kept.push(line);
    }
    kept.reverse();
    let mut joined = kept.join("\n");
    if cut && !joined.starts_with("...") {
        if joined.chars().count() + 3 <= MAX_OUTPUT_CHARS {
            joined.insert_str(0, "...");
        } else {
            let keep = MAX_OUTPUT_CHARS.saturating_sub(3);
            let chars: Vec<char> = joined.chars().collect();
            let rest: String = chars[chars.len().saturating_sub(keep)..].iter().collect();
            joined = format!("...{rest}");
        }
    }
    Some(joined)
}

fn decode_tail(raw: &[u8], truncated: bool) -> Cow<'_, str> {
    let mut start = 0;
    if truncated {
        // Skip a partial UTF-8 character left when the front of the buffer was dropped.
        while start < raw.len() && start < 3 && (raw[start] & 0b1100_0000) == 0b1000_0000 {
            start += 1;
        }
    }
    String::from_utf8_lossy(&raw[start..])
}

fn strip_escape_sequences(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    skip_csi(&mut chars);
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    chars.next();
                    skip_string_sequence(&mut chars);
                }
                Some(next) if (' '..='/').contains(&next) => {
                    chars.next();
                    while let Some(&ch) = chars.peek() {
                        if !(' '..='~').contains(&ch) {
                            break;
                        }
                        chars.next();
                        if ('0'..='~').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(next) if ('0'..='~').contains(&next) => {
                    chars.next();
                }
                _ => {}
            },
            '\u{9b}' => skip_csi(&mut chars),
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => skip_string_sequence(&mut chars),
            _ => out.push(c),
        }
    }
    out
}

fn skip_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&next) = chars.peek() {
        if !(' '..='~').contains(&next) {
            break;
        }
        chars.next();
        if ('@'..='~').contains(&next) {
            break;
        }
    }
}

fn skip_string_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&ch) = chars.peek() {
        if matches!(ch, '\n' | '\r') {
            break;
        }
        chars.next();
        if ch == '\x07' || ch == '\u{9c}' {
            break;
        }
        if ch == '\x1b' && chars.peek() == Some(&'\\') {
            chars.next();
            break;
        }
    }
}

fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
        )
}

fn clean_lines(text: &str) -> Vec<String> {
    let stripped = strip_escape_sequences(text);
    let normalized = stripped.replace("\r\n", "\n").replace('\r', "\n");
    normalized
        .split('\n')
        .map(|line| {
            let cleaned: String = line
                .chars()
                .filter_map(|c| {
                    if c == '\t' {
                        Some(' ')
                    } else if is_hidden(c) {
                        None
                    } else {
                        Some(c)
                    }
                })
                .collect();
            cleaned.trim().to_owned()
        })
        .filter(|line| !line.is_empty())
        .collect()
}

fn truncate_tail(line: &str, max_chars: usize) -> String {
    let count = line.chars().count();
    if count <= max_chars {
        return line.to_owned();
    }
    if max_chars <= 3 {
        return line.chars().skip(count.saturating_sub(max_chars)).collect();
    }
    let tail: String = line.chars().skip(count - (max_chars - 3)).collect();
    format!("...{tail}")
}

/// Reads the evidence. Only the tracer can write to this folder, so anything missing or
/// unexpected leaves the run marked as not completed.
fn collect(output: &Path, events: Vec<SinkEvent>, user: &str) -> anyhow::Result<RunResult> {
    let mut result = RunResult::default();
    let mut traces = BTreeMap::new();
    let mut changes: Option<Changes> = None;
    let mut intact = true;
    let mut loading = false;
    for entry in fs::read_dir(output)? {
        let entry = entry?;
        let about = fs::symlink_metadata(entry.path())?;
        if !about.is_file() || about.len() > MAX_EVIDENCE_FILE {
            intact = false;
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "exit.json" {
            let exit: Option<Exit> = serde_json::from_slice(&fs::read(entry.path())?).ok();
            result.exit_code = exit.map(|exit| exit.exit_code);
        } else if name == "changes.json" {
            let text = String::from_utf8_lossy(&fs::read(entry.path())?).into_owned();
            changes = serde_json::from_str(&rename_home(&text, "node", user)).ok();
        } else if name == "loads.json" {
            loading = true;
            match serde_json::from_slice(&fs::read(entry.path())?) {
                Ok(not_loaded) => result.not_loaded = not_loaded,
                Err(_) => intact = false,
            }
        } else if let Some(pid) = name.strip_prefix("trace.").and_then(|pid| pid.parse().ok()) {
            let text = String::from_utf8_lossy(&fs::read(entry.path())?).into_owned();
            traces.insert(pid, rename_home(&text, "node", user).into_owned());
        } else {
            intact = false;
        }
    }

    let trace = parse_traces(&traces, "/work", loading);
    let every_port = events.iter().any(|event| matches!(event, SinkEvent::Ready { every_port: true }));
    result.uncaptured = trace.uncaptured || (trace.other_port && !every_port);
    result.behaviours = trace.behaviours.into_iter().map(normalise).collect();
    result.problem = if let Some(problem) = trace.problem {
        Some(problem.to_owned())
    } else if !intact || traces.is_empty() || changes.is_none() || result.exit_code.is_none() {
        Some("part of its evidence is missing or too large".to_owned())
    } else {
        None
    };
    result.completed = result.problem.is_none();
    if let Some(changes) = changes {
        result.behaviours.extend(changes.written.into_iter().map(Behaviour::Write));
        result.behaviours.extend(changes.deleted.into_iter().map(Behaviour::Delete));
        result.behaviours.extend(changes.linked.into_iter().map(Behaviour::Read));
        result.behaviours.extend(changes.altered.into_iter().map(Behaviour::Tamper));
    }

    for event in events {
        match event {
            SinkEvent::Ready { .. } => {}
            SinkEvent::Unread => result.uncaptured = true,
            SinkEvent::Dns { host } => {
                result.behaviours.insert(normalise(Behaviour::Connect(host)));
            }
            SinkEvent::Http { host, method, url, replayed, request_b64 } => {
                if !replayed {
                    result.unanswered.insert(host.clone());
                }
                if matches!(method.as_str(), "GET" | "HEAD") && !url.is_empty() {
                    result.downloads.insert(url);
                }
                result.payloads.entry(host.clone()).or_default().push(STANDARD.decode(request_b64)?);
                result.behaviours.insert(normalise(Behaviour::Connect(host)));
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::Stage, secrets::Secrets};

    fn evidence(files: &[(&str, &str)]) -> TempDir {
        let folder = tempfile::tempdir().unwrap();
        for (name, text) in files {
            fs::write(folder.path().join(name), text).unwrap();
        }
        folder
    }

    fn collected(files: &[(&str, &str)], events: Vec<SinkEvent>) -> RunResult {
        collect(evidence(files).path(), events, "node").unwrap()
    }

    const EXIT: (&str, &str) = ("exit.json", r#"{"exit_code":0}"#);

    #[test]
    fn a_port_the_fake_internet_could_not_read_is_noticed() {
        let to = |ip| format!(r#"1.0 connect(3<socket:[1]>, {{sa_family=AF_INET, sin_port=htons(8000), sin_addr=inet_addr("{ip}")}}, 16) = 0"#);
        for (ip, event, uncaptured) in [
            ("127.1.0.0", r#"{"kind":"ready","every_port":true}"#, false),
            ("127.1.0.0", r#"{"kind":"ready","every_port":false}"#, true),
            // A script's own server is never read.
            ("127.0.0.1", r#"{"kind":"ready","every_port":true}"#, true),
        ] {
            let result = collected(&[EXIT, ("trace.7", &to(ip))], vec![serde_json::from_str(event).unwrap()]);
            assert_eq!(result.uncaptured, uncaptured, "{ip} {event}");
        }
    }
    const UNCHANGED: (&str, &str) = ("changes.json", r#"{"written":[],"deleted":[],"linked":[],"altered":[]}"#);

    #[test]
    fn intact_evidence_completes_the_run() {
        let result = collected(&[EXIT, UNCHANGED, ("trace.7", "unlink(\"a\") = 0")], Vec::new());
        assert!(result.completed && result.problem.is_none());
    }

    #[test]
    fn missing_or_damaged_evidence_does_not() {
        for files in [
            &[UNCHANGED, ("trace.7", "")][..],
            &[EXIT, ("trace.7", "")],
            &[EXIT, UNCHANGED],
            &[EXIT, UNCHANGED, ("trace.7", "vfork() = 8")],
            &[EXIT, UNCHANGED, ("trace.7", ""), ("trace.x", "")],
            &[EXIT, UNCHANGED, ("trace.7", "unlink(\"a")],
        ] {
            let result = collected(files, Vec::new());
            assert!(!result.completed && result.problem.is_some(), "{files:?}");
        }
    }

    #[test]
    fn only_ordinary_files_are_read() {
        let folder = evidence(&[EXIT, UNCHANGED, ("trace.7", "")]);
        fs::create_dir(folder.path().join("trace.8")).unwrap();
        assert!(!collect(folder.path(), Vec::new(), "node").unwrap().completed);
    }

    #[test]
    fn changes_on_disk_count_even_when_the_trace_shows_none() {
        let changes = r#"{"written":["/home/node/.bashrc"],"deleted":["/home/node/.profile"],"linked":["/home/node/.npmrc"],"altered":["/work/index.js"]}"#;
        let expected = [
            Behaviour::Read("/home/node/.npmrc".into()),
            Behaviour::Write("/home/node/.bashrc".into()),
            Behaviour::Delete("/home/node/.profile".into()),
            Behaviour::Tamper("/work/index.js".into()),
        ];
        assert_eq!(collected(&[EXIT, ("changes.json", changes), ("trace.7", "")], Vec::new()).behaviours, BTreeSet::from(expected));
    }

    #[test]
    fn docker_problems_are_told_apart_only_when_that_is_certain() {
        let failed = |text: &str| DockerUnavailable::from_message(text).to_string();
        for text in [
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
            "failed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct and if the daemon is running: dial unix /var/run/docker.sock: connect: no such file or directory",
            "failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine; check if the path is correct and if the daemon is running: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.",
            "error during connect: Get \"http://%2F%2F.%2Fpipe%2Fdocker_engine/v1.24/version\": open //./pipe/docker_engine: The system cannot find the file specified.",
            "WARNING: Error loading config file: open /home/me/.docker/config.json: permission denied\nCannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
        ] {
            assert!(failed(text).starts_with("Docker is not running. Start it "), "{text}");
        }
        for text in [
            "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: Get \"http://%2Fvar%2Frun%2Fdocker.sock/v1.24/version\": dial unix /var/run/docker.sock: connect: permission denied",
            "error during connect: open //./pipe/docker_engine: Access is denied.",
        ] {
            assert!(failed(text).starts_with("Access to Docker was denied."), "{text}");
        }
        // Another machine may be down, or the address may be wrong. Only Docker's words are known.
        let remote = "Cannot connect to the Docker daemon at tcp://10.0.0.1:2375. Is the docker daemon running?";
        assert_eq!(failed(remote), format!("Docker could not be used, so nothing was run. It said: {remote}"));
        assert_eq!(failed(" \n"), "Docker could not be used, so nothing was run. It gave no reason.");
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(DockerUnavailable::from_start(&denied).to_string().starts_with("The `docker` command could not be started: "));
    }

    #[test]
    fn only_ordinary_addresses_can_be_downloaded() {
        let http = |method: &str, url: &str| SinkEvent::Http {
            host: "x.test".into(),
            method: method.into(),
            url: url.into(),
            replayed: false,
            request_b64: STANDARD.encode("hi"),
        };
        let events = vec![http("GET", "https://x.test/a"), http("HEAD", "https://x.test/b"), http("POST", "https://x.test/c"), http("GET", "")];
        let result = collected(&[EXIT, UNCHANGED, ("trace.7", "")], events);
        assert_eq!(result.downloads, BTreeSet::from(["https://x.test/a".to_owned(), "https://x.test/b".to_owned()]));
        assert_eq!(result.payloads["x.test"].len(), 4);
    }

    #[test]
    fn a_run_is_told_what_to_switch_off_and_which_secrets_to_leave() {
        let package = |name: &str| Factor::Package(name.into());
        let spec = RunSpec {
            stage: Stage::Search,
            project: Project::Folder(".".into()),
            all: BTreeSet::from([package("a"), package("b"), Factor::Env("CI".into())]),
            enabled: BTreeSet::from([package("a"), Factor::Env("CI".into())]),
            secrets: Secrets::from_seed(1, 0),
        };
        let config = run_config(&spec);
        assert_eq!(config["packages"], serde_json::json!(["a", "b"]));
        assert_eq!(config["disabled"], serde_json::json!(["b"]));
        assert_eq!(config["env"]["CI"], "true");
        assert!(config["env"]["NPM_TOKEN"].is_string() && config["files"]["/home/node/.npmrc"].is_string());
        assert_eq!((&config["user"], &config["later"]), (&"node".into(), &false.into()));

        let enabled = BTreeSet::from([Factor::Later, Factor::User("alex".into())]);
        let config = run_config(&RunSpec { enabled, ..spec });
        assert_eq!((&config["user"], &config["later"]), (&"alex".into(), &true.into()));
        assert!(config["files"]["/home/alex/.npmrc"].is_string() && config["files"]["/home/node/.npmrc"].is_null());
    }

    #[test]
    fn a_file_in_the_home_folder_has_one_name_whoever_the_user_is() {
        let changes = r#"{"written":["/home/alex/.bashrc","/home/alexa/x"],"deleted":[],"linked":[],"altered":[]}"#;
        let trace = "openat(AT_FDCWD</home/alex>, \".profile\", O_WRONLY) = 3</home/alex/.profile>\nunlink(\"/home/node/a\") = 0";
        let result = collect(evidence(&[EXIT, ("changes.json", changes), ("trace.7", trace)]).path(), Vec::new(), "alex").unwrap();
        let expected = [
            Behaviour::Write("/home/node/.bashrc".into()),
            Behaviour::Write("/home/alexa/x".into()),
            Behaviour::Write("/home/node/.profile".into()),
            // Not this user's home folder, so it must not look like it.
            Behaviour::Delete("/home/alex/a".into()),
        ];
        assert_eq!(result.behaviours, BTreeSet::from(expected));
    }

    #[test]
    fn install_output_handles_empty_and_noise_only() {
        assert_eq!(clean_install_output(b"", b""), None);
        assert_eq!(clean_install_output("  \n\r\t\x1b[31m\x1b[0m\u{202e}  ".as_bytes(), b"\x07\x08"), None);
        let note = b"npm error A complete log of this run can be found in: /home/node/.npm/_logs/x.log";
        assert_eq!(clean_install_output(b"", note).as_deref(), Some("npm error A complete log of this run can be found in: /home/node/.npm/_logs/x.log"));
        let mixed = format!("npm error code 1\n{}\n", String::from_utf8_lossy(note));
        assert_eq!(clean_install_output(b"", mixed.as_bytes()).as_deref(), Some("npm error code 1"));
    }

    #[test]
    fn install_output_combines_stdout_and_stderr_keeping_the_end() {
        let out = clean_install_output(b"missing python3\n", b"npm error code 1\nnpm error command failed\n").unwrap();
        assert_eq!(out, "missing python3\nnpm error code 1\nnpm error command failed");
    }

    #[test]
    fn install_output_strips_escape_control_and_bidi_characters() {
        let hostile = concat!(
            "\x1b[31mError\x1b[0m: ",
            "\x1b]0;fake title\x07",
            "\x1b]8;;https://evil.test\x1b\\click\x1b]8;;\x1b\\",
            "\u{9b}32mgreen\u{9b}0m",
            "\u{9d}osc\u{9c}",
            "\x1b(B",
            " \u{202e}elbat\u{202c}\u{2066}\u{2069}\u{200e}\u{200f}\u{061c}\u{feff}\u{00ad}",
            "\tline\rFAKE OVERWRITE\n",
            "\x1b[999\nreal tail\n",
            "\x1b]0;unterminated\nkept line",
        );
        let cleaned = clean_install_output(b"", hostile.as_bytes()).unwrap();
        assert_eq!(cleaned, "Error: clickgreen elbat line\nFAKE OVERWRITE\nreal tail\nkept line");
        for ch in cleaned.chars() {
            assert!(ch == '\n' || !is_hidden(ch), "leaked hidden char {ch:?} in {cleaned:?}");
        }
    }

    #[test]
    fn install_output_handles_invalid_and_truncated_utf8() {
        let cleaned = clean_install_output(b"", b"err: \xff\xfe bad \xe9").unwrap();
        assert_eq!(cleaned, "err: \u{fffd}\u{fffd} bad \u{fffd}");
        // Leading continuation bytes from a cut buffer are dropped cleanly.
        let cut = clean_install_output_bytes(b"", false, b"\x9f\x82ok", true).unwrap();
        assert_eq!(cut, "ok");
        // Small non-truncated input still shows invalid bytes visibly as replacement chars.
        let uncut = clean_install_output_bytes(b"", false, b"\x80bad", false).unwrap();
        assert_eq!(uncut, "\u{fffd}bad");
    }

    #[test]
    fn install_output_limits_lines_and_total_length_keeping_the_end() {
        let many: String = (0..40).map(|i| format!("line-{i:02}\n")).collect();
        let cleaned = clean_install_output(b"", many.as_bytes()).unwrap();
        assert!(cleaned.starts_with("...line-25\n") && cleaned.ends_with("line-39"), "{cleaned}");
        assert_eq!(cleaned.lines().count(), MAX_OUTPUT_LINES);

        let long_line = format!("{}END_MARKER", "x".repeat(5_000));
        let cleaned = clean_install_output(b"", long_line.as_bytes()).unwrap();
        assert!(cleaned.starts_with("...") && cleaned.ends_with("END_MARKER"), "{cleaned}");
        assert_eq!(cleaned.chars().count(), MAX_LINE_CHARS);

        let wide_many: String = (0..10).map(|i| format!("{}-end-{i}\n", "a".repeat(400))).collect();
        let cleaned = clean_install_output(b"", wide_many.as_bytes()).unwrap();
        assert!(cleaned.chars().count() <= MAX_OUTPUT_CHARS, "{}", cleaned.chars().count());
        assert!(cleaned.starts_with("...") && !cleaned.starts_with("......"), "{cleaned}");
        assert!(cleaned.ends_with("-end-9"), "{cleaned}");

        // Streaming tail reader keeps only the tail bytes of a huge stream.
        let huge = format!("{}{}", "z".repeat(MAX_RAW_OUTPUT * 3), "LAST_BYTES");
        let stop = AtomicBool::new(false);
        let (tail, cut) = read_stream_tail(huge.as_bytes(), &stop, MAX_RAW_OUTPUT, MAX_DRAIN_OUTPUT);
        assert!(cut && tail.len() == MAX_RAW_OUTPUT && tail.ends_with(b"LAST_BYTES"));
        assert!(!stop.load(Ordering::Relaxed));
    }

    #[test]
    fn install_output_drops_nodedir_warning_and_prefers_errors_when_tight() {
        let nodedir = b"npm warn Unknown env config \"nodedir\". This will stop working in the next major version of npm.";
        assert_eq!(clean_install_output(b"", nodedir).as_deref(), Some(String::from_utf8_lossy(nodedir).as_ref()));
        let combined = format!("{}\nnpm error code 1\nnpm error missing fake-cmake\n", String::from_utf8_lossy(nodedir));
        assert_eq!(clean_install_output(b"", combined.as_bytes()).as_deref(), Some("npm error code 1\nnpm error missing fake-cmake"));

        // When space is short, warnings yield to `npm error` lines.
        let mut tight = String::from("npm error code 1\nnpm error real reason\n");
        for i in 0..20 {
            tight.push_str(&format!("npm warn noisy warning {i}\n"));
        }
        let cleaned = clean_install_output(b"", tight.as_bytes()).unwrap();
        assert_eq!(cleaned, "npm error code 1\nnpm error real reason");

        // Warnings alone are never dropped completely.
        let only_warnings: String = (0..20).map(|i| format!("npm warn only-{i}\n")).collect();
        let cleaned = clean_install_output(b"", only_warnings.as_bytes()).unwrap();
        assert!(cleaned.contains("npm warn only-19") && cleaned.lines().count() == MAX_OUTPUT_LINES, "{cleaned}");
    }

    #[test]
    fn read_command_tail_kills_child_before_joining_readers() {
        use std::io::Write;
        const CHILD_ENV: &str = "WHYDUNIT_TEST_FLOOD_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            let mut stdout = std::io::stdout().lock();
            let chunk = vec![b'x'; 8192];
            while stdout.write_all(&chunk).is_ok() {}
            sleep(Duration::from_secs(30));
            return;
        }
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "docker::tests::read_command_tail_kills_child_before_joining_readers"])
            .env(CHILD_ENV, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let (out, out_cut, err, err_cut) = read_command_tail(child, 1024, 32 * 1024).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5), "hung waiting on fake child: {:?}", started.elapsed());
        assert!(out_cut && out.len() == 1024 && out.iter().all(|&b| b == b'x'));
        assert!(!err_cut && err.is_empty());
    }

    #[test]
    fn read_command_tail_reports_failed_child() {
        const CHILD_ENV: &str = "WHYDUNIT_TEST_FAIL_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            std::process::exit(1);
        }
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "docker::tests::read_command_tail_reports_failed_child"])
            .env(CHILD_ENV, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        assert!(read_command_tail(child, 1024, 32 * 1024).is_err());
    }

    #[test]
    fn clean_install_output_is_idempotent() {
        let first = clean_install_output(b"out\n", b"\x1b[31merr\x1b[0m\nsecond").unwrap();
        let second = clean_install_output(b"", first.as_bytes()).unwrap();
        assert_eq!(first, second);
    }
}
