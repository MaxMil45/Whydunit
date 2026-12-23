use anyhow::{Context, bail};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use whydunit::{
    docker::DockerRunner,
    gate::{ENVIRONMENT, Outcome, conclude, passes, run_scenario},
    model::{Factor, Factors, RunResult, RunSpec, Runner},
    receipt::render,
};

const USAGE: &str = "Usage: whydunit npm [folder] [--json <file>]\n       whydunit gate [--only <id>]";
const RUN_LIMIT: Duration = Duration::from_secs(120);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["npm"] => npm(".", None),
        ["npm", "--json", file] => npm(".", Some(file)),
        ["npm", folder] if !folder.starts_with('-') => npm(folder, None),
        ["npm", folder, "--json", file] => npm(folder, Some(file)),
        ["gate"] => gate(None),
        ["gate", "--only", id] => gate(Some(id)),
        _ => Err(anyhow::anyhow!(USAGE)),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::from(2)
        }
    }
}

/// Succeeds whenever the investigation finished, whatever it found.
fn npm(folder: &str, json: Option<&str>) -> anyhow::Result<bool> {
    let runner = DockerRunner::new(RUN_LIMIT)?;
    eprintln!("Downloading packages without running them...");
    let fetched = runner.fetch(Path::new(folder))?;
    let packages = &fetched.packages;
    let mut findings = Vec::new();
    let mut influence = BTreeMap::new();
    if !packages.is_empty() {
        eprintln!("{} packages run code during install. Experimenting...", packages.len());
        let mut factors: Factors = packages.iter().map(|p| Factor::Package(p.location.clone())).collect();
        factors.extend(ENVIRONMENT.iter().map(|name| Factor::Env((*name).into())));
        let counted = Counted { runner: &runner, count: AtomicUsize::new(0) };
        let result = conclude(&counted, &fetched.project(), &factors, &mut findings, &mut influence);
        eprintln!();
        result?;
    }
    print!("{}", render(packages, &findings, &influence));
    if let Some(file) = json {
        let report = serde_json::json!({ "packages": packages, "findings": findings, "influence": influence });
        fs::write(file, serde_json::to_vec_pretty(&report)?).with_context(|| format!("could not write {file}"))?;
    }
    Ok(true)
}

/// Shows progress as experiments finish.
struct Counted<'a> {
    runner: &'a DockerRunner,
    count: AtomicUsize,
}

impl Runner for Counted<'_> {
    fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
        let result = self.runner.run(spec);
        eprint!("\r{} experiments", self.count.fetch_add(1, Ordering::Relaxed) + 1);
        result
    }
}

fn gate(only: Option<&str>) -> anyhow::Result<bool> {
    let runner = DockerRunner::new(RUN_LIMIT)?;
    let fixtures = Path::new("fixtures");
    let folders: Vec<PathBuf> = match only {
        Some(id) => vec![fixtures.join(id)],
        None => {
            let entries = fs::read_dir(fixtures).context("run this from the Whydunit folder")?;
            let mut folders = entries.map(|entry| Ok(entry?.path())).collect::<anyhow::Result<Vec<_>>>()?;
            folders.sort();
            folders
        }
    };
    if folders.is_empty() {
        bail!("no scenarios found in {}", fixtures.display());
    }
    let logs = Path::new("runs").join(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs().to_string());
    fs::create_dir_all(&logs)?;

    let mut outcomes = Vec::new();
    for folder in &folders {
        let name = folder.file_name().unwrap_or_default().to_string_lossy();
        let outcome = run_scenario(&runner, folder, &logs.join(format!("{name}.json")))?;
        print_outcome(&outcome);
        outcomes.push(outcome);
    }

    let passed = if only.is_some() { outcomes[0].score.correct } else { passes(&outcomes) };
    let report = serde_json::to_vec_pretty(&serde_json::json!({ "passed": passed, "scenarios": outcomes }))?;
    fs::write(logs.join("gate-report.json"), &report)?;
    if only.is_none() {
        fs::write("gate-report.json", report)?;
    }
    println!("\n{}", summary(&outcomes, passed));
    Ok(passed)
}

fn print_outcome(outcome: &Outcome) {
    let mark = if outcome.score.correct { "ok   " } else { "WRONG" };
    println!("{mark} {:<20} {:>3} experiments {:>5.0}s", outcome.id, outcome.experiments, outcome.seconds);
    if !outcome.score.correct {
        for finding in &outcome.findings {
            println!("        {finding:?}");
        }
        println!("        influence: {:?}", outcome.influence);
        if let Some(error) = &outcome.error {
            println!("        error: {error}");
        }
    }
}

fn summary(outcomes: &[Outcome], passed: bool) -> String {
    let tally = |planted| {
        let group: Vec<_> = outcomes.iter().filter(|o| o.planted == planted).collect();
        format!("{}/{}", group.iter().filter(|o| o.score.correct).count(), group.len())
    };
    let accusations: usize = outcomes.iter().map(|o| o.score.false_accusations).sum();
    let experiments: usize = outcomes.iter().map(|o| o.experiments).sum();
    let seconds: f64 = outcomes.iter().map(|o| o.seconds).sum();
    format!(
        "{}: planted {}, clean {}, false accusations {accusations} ({experiments} experiments, {seconds:.0}s)",
        if passed { "PASS" } else { "FAIL" },
        tally(true),
        tally(false),
    )
}
