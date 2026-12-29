//! One paired observation for docs/installs. Real downloads are requested only with
//! `--replay`, which measures the replay instead of a single trace.
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};
use whydunit::{
    conclude::{Conclusions, conclude},
    docker::{self, DockerRunner},
    gate::conditions,
    model::{Behaviour, Factor, Factors, RunResult, RunSpec, Runner, Stage},
    policy::is_reportable,
    replay::{conclude_replayed, record},
    secrets::Secrets,
    verdict::Verdict,
};

struct Counted<'a> {
    runner: &'a DockerRunner,
    runs: Mutex<BTreeMap<String, usize>>,
}

impl Runner for Counted<'_> {
    fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
        let key = format!("{:?}", spec.stage);
        *self.runs.lock().unwrap().entry(key).or_default() += 1;
        self.runner.run(spec)
    }
}

// Store event counts and contact verdicts, never request bodies or fake secrets.
fn category(event: &Behaviour) -> &'static str {
    match event {
        Behaviour::Read(_) => "read",
        Behaviour::Probe(_) => "probe",
        Behaviour::Write(_) => "write",
        Behaviour::Delete(_) => "delete",
        Behaviour::Tamper(_) => "tamper",
        Behaviour::Connect(_) => "contact",
        Behaviour::Exec(_) => "exec",
    }
}

fn main() -> anyhow::Result<()> {
    ctrlc::set_handler(docker::stop)?;
    let runner = DockerRunner::new(Duration::from_secs(600))?;
    // Warm the shared image before the first timed project.
    let Some(folder) = std::env::args().nth(1) else {
        return Ok(());
    };
    let start = Instant::now();
    let fetched = runner.fetch(Path::new(&folder))?;
    let mut row = json!({
        "fetch_ms": start.elapsed().as_millis(),
        "scripts": fetched.packages.iter().map(|p| format!("{}@{}",p.location,p.version)).collect::<Vec<_>>(),
    });
    if fetched.packages.is_empty() {
        row["status"] = json!("no scripts");
        println!("{row}");
        return Ok(());
    }

    let enabled: Factors = fetched
        .packages
        .iter()
        .map(|p| Factor::Package(p.location.clone()))
        .collect();
    let all = &enabled | &conditions();
    let project = fetched.project();
    let pair = Secrets::pair();
    let spec = RunSpec {
        stage: Stage::Baseline,
        project: project.clone(),
        all: all.clone(),
        enabled,
        secrets: pair[0].clone(),
    };
    let counted = Counted {
        runner: &runner,
        runs: Mutex::default(),
    };
    let mut result = Conclusions::default();
    if std::env::args().nth(2).as_deref() == Some("--replay") {
        let any = BTreeSet::new();
        let download = |wanted: &BTreeSet<String>| runner.download(wanted, &any, None);
        let start = Instant::now();
        let recording = record(&counted, &project, &all, &pair, &any, &download, &|line| eprintln!("{line}"))?;
        row["record_ms"] = json!(start.elapsed().as_millis());
        row["downloads"] = json!(recording.supplied.len());
        let start = Instant::now();
        let outcome = conclude_replayed(&counted, &recording, &project, &all, &pair, &mut result);
        row["engine_ms"] = json!(start.elapsed().as_millis());
        row["status"] = match &outcome {
            Err(_) => json!(failure(&outcome)),
            Ok(()) if result.untested.is_some() => json!("untested"),
            Ok(()) if !result.unsettled.is_empty() => json!("explained, with doubts"),
            Ok(()) => json!("explained"),
        };
        row["unsettled"] = json!(result.unsettled);
        // Public hosts and the names of fake secrets, so that a result can be checked by hand.
        row["hosts"] = json!(result.influence);
        report(row, counted, result);
        return Ok(());
    }

    let start = Instant::now();
    let trace = runner.run(&spec)?;
    row["trace_ms"] = json!(start.elapsed().as_millis());
    row["exit"] = json!(trace.exit_code);
    row["trace_complete"] = json!(trace.completed);
    let mut events = BTreeMap::new();
    for event in trace.behaviours.iter().filter(|b| is_reportable(b)) {
        *events.entry(category(event)).or_insert(0usize) += 1;
    }
    row["trace"] = json!(events);
    println!("{row}");

    let start = Instant::now();
    let outcome = conclude(&counted, &project, &all, &pair, &mut result);
    row["engine_ms"] = json!(start.elapsed().as_millis());
    row["status"] = if outcome.is_err() {
        json!(failure(&outcome))
    } else if result.untested.is_some() {
        json!("untested")
    } else if !trace.completed || trace.exit_code != Some(0) {
        json!("trace failed")
    } else {
        json!("paired")
    };
    report(row, counted, result);
    Ok(())
}

/// Error messages can include paths and addresses. Retain only the failure class.
fn failure(outcome: &anyhow::Result<()>) -> &'static str {
    let msg = outcome.as_ref().err().map(ToString::to_string).unwrap_or_default();
    if msg.contains("before Whydunit switched any package off") {
        "install failed"
    } else if msg.contains("no stable baseline") {
        "unstable"
    } else {
        "engine error"
    }
}

fn report(mut row: serde_json::Value, counted: Counted, result: Conclusions) {
    row["runs"] = json!(counted.runs.into_inner().unwrap());
    let mut findings = BTreeMap::new();
    let mut contacts = BTreeMap::new();
    for finding in result.findings {
        let verdict = match finding.verdict {
            Verdict::Proven { .. } => "proven",
            Verdict::Intermittent { .. } => "intermittent",
            Verdict::Inconclusive { .. } => "inconclusive",
        };
        let counts = findings
            .entry(category(&finding.behaviour))
            .or_insert_with(BTreeMap::new);
        *counts.entry(verdict).or_insert(0usize) += 1;
        if let Behaviour::Connect(host) = finding.behaviour {
            let influence = result.influence.get(&host).map_or("missing", |i| match i {
                whydunit::influence::Influence::Influences { .. } => "influences",
                whydunit::influence::Influence::NotObserved => "not observed",
                whydunit::influence::Influence::Inconclusive => "inconclusive",
            });
            *contacts
                .entry(format!("{verdict}/{influence}"))
                .or_insert(0usize) += 1;
        }
    }
    row["findings"] = json!(findings);
    row["contacts"] = json!(contacts);
    println!("{row}");
}
