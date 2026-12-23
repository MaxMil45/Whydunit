use anyhow::{Context, bail};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use whydunit::{
    docker::DockerRunner,
    gate::{ENVIRONMENT, Outcome, conclude, passes, run_scenario},
    influence::TOKEN_A,
    model::{Factor, Factors, Project, RunResult, RunSpec, Runner},
    receipt::render,
};

const USAGE: &str = "Usage: whydunit npm [folder] [--allow-downloads] [--json <file>]\n       whydunit gate [--only <id>]";
/// Real installs can compile code or unpack a whole browser.
const REAL_RUN_LIMIT: Duration = Duration::from_secs(600);
const DOWNLOAD_ROUNDS: usize = 8;
const RUN_LIMIT: Duration = Duration::from_secs(120);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["npm", ref rest @ ..] => NpmOptions::parse(rest).context(USAGE).and_then(npm),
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

struct NpmOptions<'a> {
    folder: &'a str,
    json: Option<&'a str>,
    allow_downloads: bool,
}

impl<'a> NpmOptions<'a> {
    fn parse(args: &[&'a str]) -> Option<Self> {
        let mut options = Self { folder: ".", json: None, allow_downloads: false };
        let mut args = args.iter().copied();
        let mut folder = None;
        while let Some(arg) = args.next() {
            match arg {
                "--allow-downloads" => options.allow_downloads = true,
                "--json" => options.json = Some(args.next()?),
                _ if arg.starts_with('-') || folder.is_some() => return None,
                _ => folder = Some(arg),
            }
        }
        options.folder = folder.unwrap_or(".");
        Some(options)
    }
}

/// Succeeds whenever the investigation finished, whatever it found.
fn npm(NpmOptions { folder, json, allow_downloads }: NpmOptions) -> anyhow::Result<bool> {
    let runner = DockerRunner::new(REAL_RUN_LIMIT)?;
    eprintln!("Downloading packages without running them...");
    let fetched = runner.fetch(Path::new(folder))?;
    let packages = &fetched.packages;
    let mut findings = Vec::new();
    let mut influence = BTreeMap::new();
    let mut downloaded = BTreeSet::new();
    if !packages.is_empty() {
        eprintln!("{} packages run code during install. Experimenting...", packages.len());
        let mut factors: Factors = packages.iter().map(|p| Factor::Package(p.location.clone())).collect();
        factors.extend(ENVIRONMENT.iter().map(|name| Factor::Env((*name).into())));
        if allow_downloads {
            downloaded = supply_downloads(&runner, &fetched.project(), &factors)?;
        }
        let counted = Counted { runner: &runner, count: AtomicUsize::new(0) };
        let result = conclude(&counted, &fetched.project(), &factors, &mut findings, &mut influence);
        eprintln!();
        result?;
    }
    print!("{}", render(packages, &findings, &influence));
    if !downloaded.is_empty() {
        println!("The fake internet replayed {} real downloads.", downloaded.len());
    }
    if let Some(file) = json {
        let report = serde_json::json!({ "packages": packages, "findings": findings, "influence": influence, "downloads": downloaded });
        fs::write(file, serde_json::to_vec_pretty(&report)?).with_context(|| format!("could not write {file}"))?;
    }
    Ok(true)
}

/// Finds what the install downloads, a layer at a time, since one file or
/// redirect can lead to another. Checks both with and without environment
/// variables set, so non-CI downloads are supplied too.
fn supply_downloads(runner: &DockerRunner, project: &Project, all: &Factors) -> anyhow::Result<BTreeSet<String>> {
    let plain: Factors = all.iter().filter(|f| matches!(f, Factor::Package(_))).cloned().collect();
    let probes: Vec<&Factors> = if plain == *all { vec![all] } else { vec![all, &plain] };
    let mut tried = BTreeSet::new();
    let mut supplied = BTreeSet::new();
    for _ in 0..DOWNLOAD_ROUNDS {
        let mut wanted = BTreeSet::new();
        for enabled in &probes {
            let spec = RunSpec { project: project.clone(), all: all.clone(), enabled: (*enabled).clone(), token: TOKEN_A.into() };
            for url in runner.run(&spec)?.downloads {
                if !url.contains(TOKEN_A) && tried.insert(url.clone()) {
                    wanted.insert(url);
                }
            }
        }
        if wanted.is_empty() {
            break;
        }
        for url in &wanted {
            eprintln!("Downloading {}", url.escape_debug());
        }
        supplied.extend(runner.download(&wanted)?);
    }
    Ok(supplied)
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
