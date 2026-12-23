//! Runs each experiment in a pair of disposable containers.
//!
//! The first container is a fake internet with no network of its own. The second
//! shares that network, so the code under test can reach nothing else.

use crate::{
    model::{Behaviour, Factor, Project, RunResult, RunSpec, Runner},
    policy::normalise,
    strace::parse_traces,
};
use anyhow::{Context, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread::sleep,
    time::{Duration, Instant},
};
use tempfile::TempDir;

pub const IMAGE: &str = "whydunit-runner:2";
const SINK_START_LIMIT: Duration = Duration::from_secs(30);
const DOWNLOADS: &str = "downloads";
const FETCH_LIMIT: Duration = Duration::from_secs(600);
/// Nothing else is copied, so tokens in `.npmrc` or `.env` stay on the host.
const PROJECT_FILES: [&str; 2] = ["package.json", "package-lock.json"];
const MAX_EVIDENCE_FILE: u64 = 64 * 1024 * 1024;
const POLL: Duration = Duration::from_millis(50);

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
    Http { host: String, method: String, url: String, request_b64: String },
}

#[derive(Deserialize)]
struct Exit {
    exit_code: i32,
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
        if !answers(&["image", "inspect", IMAGE]) {
            bail!("The runner image is missing. Build it with: docker build -t {IMAGE} docker");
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
        let options = ["--cap-drop", "ALL", "--user", "node"];
        let container = self.create(IMAGE, "fetch", &options, "/opt/whydunit/fetch.js", FETCH_LIMIT)?;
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
        self.docker(&["commit", "--change", "LABEL whydunit-project=1", &container.name, &image])?;
        Ok(Fetched { runner: self, image, packages })
    }

    /// Fetches public files once, so that every later run is given the same copy.
    /// Returns the addresses that answered. No headers or bodies are passed on.
    pub fn download(&self, wanted: &BTreeSet<String>) -> anyhow::Result<BTreeSet<String>> {
        let store = self.settings.path().join(DOWNLOADS);
        let batch = self.next_id.fetch_add(1, Ordering::Relaxed).to_string();
        let options = ["--cap-drop", "ALL", "--user", "node"];
        let container = self.create(IMAGE, "download", &options, "/opt/whydunit/download.js", FETCH_LIMIT)?;
        let folder = tempfile::tempdir()?;
        let list = folder.path().join("urls.json");
        fs::write(&list, serde_json::to_vec(wanted)?)?;
        self.docker(&["cp", path(&list)?, &format!("{}:/input/urls.json", container.name)])?;
        container.start()?;
        if !container.finishes_within(FETCH_LIMIT)? {
            bail!("a download took too long");
        }
        self.docker(&["cp", &format!("{}:/out", container.name), path(&store.join(&batch))?])?;
        let index = fs::read(store.join(&batch).join("index.json")).context("the download step failed")?;
        let answered: BTreeMap<String, serde_json::Value> = serde_json::from_slice(&index)?;
        Ok(answered.into_keys().collect())
    }
}

/// A package that runs code when it is installed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    /// The install path below `node_modules`.
    pub location: String,
    pub name: String,
    pub version: String,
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
        let resolv = format!("{}:/etc/resolv.conf:ro", path(&self.settings.path().join("resolv.conf"))?);
        let downloads = format!("{}:/downloads:ro", path(&self.settings.path().join(DOWNLOADS))?);
        let options = ["--network", "none", "-v", &resolv, "-v", &downloads];
        let sink = self.create(IMAGE, "sink", &options, "/opt/whydunit/sink.js", self.timeout)?;
        sink.start()?;
        let deadline = Instant::now() + SINK_START_LIMIT;
        while !sink.sink_events()?.iter().any(|event| matches!(event, SinkEvent::Ready)) {
            if Instant::now() >= deadline {
                bail!("the fake internet did not start");
            }
            sleep(POLL);
        }

        let network = format!("container:{}", sink.name);
        let options = ["--network", &network, "-v", &resolv, "--cap-drop", "ALL", "--user", "node"];
        let image = match &spec.project {
            Project::Folder(_) => IMAGE,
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
            return Ok(RunResult::default());
        }

        let output = folder.path().join("out");
        self.docker(&["cp", &format!("{}:/out", target.name), path(&output)?])?;
        let events = sink.sink_events()?;
        if self.docker(&["inspect", "--format", "{{.State.Running}}", &sink.name])?.trim() != "true" {
            bail!("the fake internet stopped during the run");
        }
        collect(&output, events)
    }
}

fn path(path: &Path) -> anyhow::Result<&str> {
    path.to_str().with_context(|| format!("path is not valid text: {}", path.display()))
}

fn run_config(spec: &RunSpec) -> serde_json::Value {
    let disabled: Vec<_> = spec
        .all
        .difference(&spec.enabled)
        .filter_map(|factor| match factor {
            Factor::Package(name) => Some(name),
            Factor::Env(_) | Factor::EnvUnset(_) => None,
        })
        .collect();
    let env: BTreeMap<_, _> = spec
        .enabled
        .iter()
        .filter_map(|factor| match factor {
            Factor::Env(name) => Some((name, "true")),
            Factor::Package(_) | Factor::EnvUnset(_) => None,
        })
        .collect();
    serde_json::json!({ "disabled_packages": disabled, "env": env, "token": spec.token })
}

/// Reads the evidence. The code under test could write to this folder, so any
/// sign of tampering leaves the run marked as not completed.
fn collect(output: &Path, events: Vec<SinkEvent>) -> anyhow::Result<RunResult> {
    let mut result = RunResult::default();
    let mut traces = BTreeMap::new();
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
        } else if let Some(pid) = name.strip_prefix("trace.").and_then(|pid| pid.parse().ok()) {
            traces.insert(pid, String::from_utf8_lossy(&fs::read(entry.path())?).into_owned());
        } else {
            intact = false;
        }
    }

    let trace = parse_traces(&traces, "/work");
    result.uncaptured = trace.uncaptured;
    result.behaviours = trace.behaviours.into_iter().map(normalise).collect();
    let touched_evidence = result.behaviours.iter().any(|behaviour| match behaviour {
        Behaviour::Write(path) | Behaviour::Delete(path) => path == "/out" || path.starts_with("/out/"),
        _ => false,
    });
    result.completed =
        intact && !traces.is_empty() && !trace.missing && !touched_evidence && result.exit_code.is_some();

    for event in events {
        match event {
            SinkEvent::Ready => {}
            SinkEvent::Unread => result.uncaptured = true,
            SinkEvent::Dns { host } => {
                result.behaviours.insert(normalise(Behaviour::Connect(host)));
            }
            SinkEvent::Http { host, method, url, request_b64 } => {
                if method == "GET" {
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

    fn evidence(files: &[(&str, &str)]) -> TempDir {
        let folder = tempfile::tempdir().unwrap();
        for (name, text) in files {
            fs::write(folder.path().join(name), text).unwrap();
        }
        folder
    }

    fn completed(files: &[(&str, &str)]) -> bool {
        collect(evidence(files).path(), Vec::new()).unwrap().completed
    }

    const EXIT: (&str, &str) = ("exit.json", r#"{"exit_code":0}"#);

    #[test]
    fn intact_evidence_completes_the_run() {
        assert!(completed(&[EXIT, ("trace.7", "unlink(\"a\") = 0")]));
    }

    #[test]
    fn missing_or_altered_evidence_does_not() {
        assert!(!completed(&[("trace.7", "")]));
        assert!(!completed(&[EXIT]));
        assert!(!completed(&[EXIT, ("trace.7", "vfork() = 8")]));
        assert!(!completed(&[EXIT, ("trace.7", ""), ("trace.x", "")]));
        assert!(!completed(&[EXIT, ("trace.7", "unlink(\"/out/trace.8\") = 0")]));
    }

    #[test]
    fn only_ordinary_files_are_read() {
        let folder = evidence(&[EXIT, ("trace.7", "")]);
        fs::create_dir(folder.path().join("trace.8")).unwrap();
        assert!(!collect(folder.path(), Vec::new()).unwrap().completed);
    }
}
