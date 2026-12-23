//! Runs each experiment in a pair of disposable containers.
//!
//! The first container is a fake internet with no network of its own. The second
//! shares that network, so the code under test can reach nothing else.

use crate::{
    model::{Behaviour, Factor, RunResult, RunSpec, Runner},
    policy::normalise,
    strace::parse_trace,
};
use anyhow::{Context, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread::sleep,
    time::{Duration, Instant},
};
use tempfile::TempDir;

pub const IMAGE: &str = "whydunit-runner:dev";
const SINK_START_LIMIT: Duration = Duration::from_secs(30);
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
    /// Holds the DNS settings mounted into every container.
    settings: TempDir,
    next_id: AtomicU64,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum SinkEvent {
    Ready,
    Dns { host: String },
    Http { host: String, body_b64: String },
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
        let settings = tempfile::tempdir()?;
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
    fn create(&self, name: String, network: &str, options: &[&str], script: &str) -> anyhow::Result<Container<'_>> {
        let resolv = format!("{}:/etc/resolv.conf:ro", self.settings.path().join("resolv.conf").display());
        let container = Container { runner: self, name };
        let mut args = vec![
            "create", "--label", "whydunit=1", "--name", &container.name, "--network", network,
            "--memory", "1g", "--pids-limit", "512", "--security-opt", "no-new-privileges",
            "-v", &resolv,
        ];
        args.extend(options);
        args.extend([IMAGE, "node", script]);
        self.docker(&args)?;
        Ok(container)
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
        let id = format!("whydunit-{}-{}", std::process::id(), self.next_id.fetch_add(1, Ordering::Relaxed));
        let sink = self.create(format!("{id}-sink"), "none", &[], "/opt/whydunit/sink.js")?;
        sink.start()?;
        let deadline = Instant::now() + SINK_START_LIMIT;
        while !sink.sink_events()?.iter().any(|event| matches!(event, SinkEvent::Ready)) {
            if Instant::now() >= deadline {
                bail!("the fake internet did not start");
            }
            sleep(POLL);
        }

        let network = format!("container:{}", sink.name);
        let target = self.create(
            format!("{id}-target"),
            &network,
            &["--cap-drop", "ALL", "--user", "node"],
            "/opt/whydunit/entry.js",
        )?;
        let folder = tempfile::tempdir()?;
        let config = folder.path().join("run.json");
        fs::write(&config, run_config(spec).to_string())?;
        self.docker(&["cp", path(&config)?, &format!("{}:/input/run.json", target.name)])?;
        self.docker(&["cp", path(&spec.tree)?, &format!("{}:/input/tree", target.name)])?;
        target.start()?;
        if !target.finishes_within(self.timeout)? {
            return Ok(RunResult::default());
        }

        let output = folder.path().join("out");
        self.docker(&["cp", &format!("{}:/out", target.name), path(&output)?])?;
        collect(&output, sink.sink_events()?)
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
            Factor::Env(_) => None,
        })
        .collect();
    let env: BTreeMap<_, _> = spec
        .enabled
        .iter()
        .filter_map(|factor| match factor {
            Factor::Env(name) => Some((name, "true")),
            Factor::Package(_) => None,
        })
        .collect();
    serde_json::json!({ "disabled_packages": disabled, "env": env, "token": spec.token })
}

fn collect(output: &Path, events: Vec<SinkEvent>) -> anyhow::Result<RunResult> {
    let mut result = RunResult::default();
    if let Ok(text) = fs::read_to_string(output.join("exit.json")) {
        let exit: Exit = serde_json::from_str(&text).context("unreadable exit.json")?;
        result.completed = true;
        result.exit_code = Some(exit.exit_code);
    }
    for entry in fs::read_dir(output)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with("trace.") {
            let text = String::from_utf8_lossy(&fs::read(entry.path())?).into_owned();
            result.behaviours.extend(parse_trace(&text).into_iter().map(normalise));
        }
    }
    for event in events {
        match event {
            SinkEvent::Ready => {}
            SinkEvent::Dns { host } => {
                result.behaviours.insert(normalise(Behaviour::Connect(host)));
            }
            SinkEvent::Http { host, body_b64 } => {
                result.payloads.entry(host.clone()).or_default().push(STANDARD.decode(body_b64)?);
                result.behaviours.insert(normalise(Behaviour::Connect(host)));
            }
        }
    }
    Ok(result)
}
