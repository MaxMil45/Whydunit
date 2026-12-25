//! Runs each experiment in a pair of disposable containers.
//!
//! The first container is a fake internet with no network of its own. The second
//! shares that network, so the code under test can reach nothing else.

use crate::{
    image,
    model::{Behaviour, Factor, Project, RunResult, RunSpec, Runner},
    policy::normalise,
    strace::parse_traces,
};
use anyhow::{Context, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    thread::sleep,
    time::{Duration, Instant},
};
use tempfile::TempDir;

const SINK_START_LIMIT: Duration = Duration::from_secs(30);
const DOWNLOADS: &str = "downloads";
const FETCH_LIMIT: Duration = Duration::from_secs(600);
/// Nothing else is copied, so tokens in `.npmrc` or `.env` stay on the host.
const PROJECT_FILES: [&str; 2] = ["package.json", "package-lock.json"];
const MAX_EVIDENCE_FILE: u64 = 64 * 1024 * 1024;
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

#[derive(Debug)]
pub struct DockerUnavailable;

impl std::fmt::Display for DockerUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Docker is not running. Start Docker Desktop and try again.")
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
    Ready,
    /// Traffic arrived that could not be read.
    Unread,
    Dns { host: String },
    Http { host: String, method: String, url: String, replayed: bool, request_b64: String },
}

#[derive(Deserialize)]
struct Exit {
    exit_code: i32,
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
        if !answers(&["version", "--format", "{{.Server.Version}}"]) {
            return Err(DockerUnavailable.into());
        }
        if !answers(&["image", "inspect", image::tag()]) {
            eprintln!("Building the container image. This happens once and takes a few minutes...");
            let folder = tempfile::tempdir()?;
            image::write_to(folder.path())?;
            let built = Command::new(program).args(["build", "--quiet", "--tag", image::tag(), path(folder.path())?]).output()?;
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
        for file in PROJECT_FILES {
            if !folder.join(file).is_file() {
                bail!("{} has no {file}. Run `npm install --package-lock-only` there first.", folder.display());
            }
        }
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
        Ok(Fetched { runner: self, image, packages })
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

    fn run_once(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
        let resolv = format!("{}:/etc/resolv.conf:ro", path(&self.settings.path().join("resolv.conf"))?);
        let downloads = format!("{}:/downloads:ro", path(&self.settings.path().join(DOWNLOADS))?);
        let options = [
            "--network", "none", "-v", &resolv, "-v", &downloads, "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
            // The downloads may belong to another user on the computer they came from.
            "--cap-add", "DAC_OVERRIDE",
        ];
        // Servers must agree with the moved clock, or their certificates would look too old.
        let clock = ["-e", "LD_PRELOAD=/opt/whydunit/clock.so"];
        let options = [&options[..], if spec.enabled.contains(&Factor::Later) { &clock } else { &[] }].concat();
        let sink = self.create(image::tag(), "sink", &options, "/opt/whydunit/sink.js", self.timeout)?;
        sink.start()?;
        let deadline = Instant::now() + SINK_START_LIMIT;
        while !sink.sink_events()?.iter().any(|event| matches!(event, SinkEvent::Ready)) {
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
            Project::Image(name) => name,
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
        collect(&output, events, user_of(spec))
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
    pub chain: Option<crate::lockfile::Chain>,
}

/// A downloaded project, kept as an image until this is dropped.
pub struct Fetched<'a> {
    runner: &'a DockerRunner,
    image: String,
    pub packages: Vec<Package>,
}

impl Fetched<'_> {
    pub fn project(&self) -> Project {
        Project::Image(self.image.clone())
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
        let mut attempt = 1;
        loop {
            check_not_stopped()?;
            match self.run_once(spec) {
                Err(_) if attempt < ATTEMPTS && !STOPPED.load(Ordering::Relaxed) => attempt += 1,
                result => return result,
            }
        }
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

/// Reads the evidence. Only the tracer can write to this folder, so anything missing or
/// unexpected leaves the run marked as not completed.
fn collect(output: &Path, events: Vec<SinkEvent>, user: &str) -> anyhow::Result<RunResult> {
    let mut result = RunResult::default();
    let mut traces = BTreeMap::new();
    let mut changes: Option<Changes> = None;
    let mut intact = true;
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
        } else if let Some(pid) = name.strip_prefix("trace.").and_then(|pid| pid.parse().ok()) {
            let text = String::from_utf8_lossy(&fs::read(entry.path())?).into_owned();
            traces.insert(pid, rename_home(&text, "node", user).into_owned());
        } else {
            intact = false;
        }
    }

    let trace = parse_traces(&traces, "/work");
    result.uncaptured = trace.uncaptured;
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
            SinkEvent::Ready => {}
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
}
