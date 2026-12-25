use anyhow::{Context, bail};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufWriter, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Mutex, atomic::{AtomicUsize, Ordering}},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use whydunit::{
    baseline::Baseline,
    compare::compare,
    conclude::{Conclusions, Recorder, conclude, write_runs},
    docker::{self, DockerRunner, Package},
    gate::{Outcome, conditions, passes, run_scenario},
    lockfile::{Locked, explain, locked},
    model::{Factor, Factors, RunResult, RunSpec, Runner},
    receipt::{RETRY_WARNING, printable, render_changes, render_comparison, report, sarif},
    replay::{conclude_replayed, record, refusal},
    runs,
    secrets::Secrets,
    verdict::Verdict,
};

const USAGE: &str = "\
Usage: whydunit npm [folder] [options]
       whydunit compare <old.json> <new.json> [--json <file>]
       whydunit gate [--only <id>]
       whydunit runs [delete <name>...]

Options:
  --allow-downloads               record the public files an install asks for, then replay them
  --allow-downloads-from <hosts>  the same, but only from these hosts (a.com,b.com)
  --baseline <file>               compare with an accepted --json result
  --fail-on-findings              exit with 1 for findings, untested cases or doubts (only new ones with a baseline)
  --report <file.html>            save a self-contained HTML report
  --sarif <file>                  save SARIF 2.1.0 for code scanning
  --json <file>                   save the full result
  --log <file>                    save the raw evidence of every experiment
  --help, --version";
/// Real installs can compile code or unpack a whole browser.
const REAL_RUN_LIMIT: Duration = Duration::from_secs(600);
const RUN_LIMIT: Duration = Duration::from_secs(120);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // Without this, stopping early would leave containers running.
    let _ = ctrlc::set_handler(|| {
        eprintln!("\nStopping and cleaning up...");
        docker::stop();
    });
    let result = match args[..] {
        ["--help" | "-h", ..] | [_, "--help" | "-h"] => {
            println!("{USAGE}");
            Ok(true)
        }
        ["--version" | "-V"] => {
            println!("whydunit {}", env!("CARGO_PKG_VERSION"));
            Ok(true)
        }
        ["npm", ref rest @ ..] => NpmOptions::parse(rest).context(USAGE).and_then(|options| npm(&options)),
        ["compare", old, new] if ![old, new].iter().any(|file| file.starts_with('-')) => compare_results(old, new, None),
        ["compare", old, new, "--json", json] if ![old, new, json].iter().any(|file| file.starts_with('-')) => {
            compare_results(old, new, Some(json))
        }
        ["gate"] => gate(None),
        ["gate", "--only", id] => gate(Some(id)),
        ["runs"] => list_runs(),
        ["runs", "delete", ref names @ ..] if !names.is_empty() => delete_runs(names),
        _ => Err(anyhow::anyhow!(USAGE)),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            if error.to_string() == USAGE {
                eprintln!("{USAGE}");
            } else {
                eprintln!("{}", printable(&format!("{error:#}")));
            }
            ExitCode::from(2)
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct NpmOptions<'a> {
    folder: Option<&'a str>,
    json: Option<&'a str>,
    report: Option<&'a str>,
    sarif: Option<&'a str>,
    baseline: Option<&'a str>,
    log: Option<&'a str>,
    fail_on_findings: bool,
    allow_downloads: bool,
    /// Empty when any host will do.
    hosts: BTreeSet<String>,
}

impl<'a> NpmOptions<'a> {
    fn parse(args: &[&'a str]) -> Option<Self> {
        let mut options = Self::default();
        let mut args = args.iter().copied();
        while let Some(arg) = args.next() {
            let mut value = || args.next().filter(|value| !value.starts_with("--"));
            match arg {
                "--allow-downloads" => options.allow_downloads = true,
                "--allow-downloads-from" => {
                    options.allow_downloads = true;
                    options.hosts.extend(value()?.split(',').map(|host| host.trim().to_lowercase()).filter(|host| !host.is_empty()));
                    if options.hosts.is_empty() {
                        return None;
                    }
                }
                "--fail-on-findings" => options.fail_on_findings = true,
                "--baseline" => options.baseline = Some(value()?),
                "--report" => options.report = Some(value()?),
                "--sarif" => options.sarif = Some(value()?),
                "--json" => options.json = Some(value()?),
                "--log" => options.log = Some(value()?),
                _ if arg.starts_with('-') || options.folder.is_some() => return None,
                _ => options.folder = Some(arg),
            }
        }
        Some(options)
    }
}

/// Checks that a result can be saved, since finding out an hour later would waste that
/// hour. An older result in the file is kept until there is a new one.
fn check_writable(file: &str) -> anyhow::Result<()> {
    File::options().create(true).append(true).open(file).map(drop).with_context(|| format!("could not write {file}"))
}

fn save(file: &str, contents: &impl Serialize) -> anyhow::Result<()> {
    let mut out = BufWriter::new(File::create(file).with_context(|| format!("could not write {file}"))?);
    serde_json::to_writer_pretty(&mut out, contents)?;
    Ok(out.flush()?)
}

#[derive(Default)]
struct Run {
    packages: Vec<Package>,
    locked: Option<BTreeMap<String, Locked>>,
    conclusions: Conclusions,
    downloaded: BTreeSet<String>,
    retry: Option<String>,
}

/// Keep partial results even if an experiment or the secret test failed.
fn npm(options: &NpmOptions) -> anyhow::Result<bool> {
    let baseline = options.baseline.map(Baseline::read).transpose()?;
    let mut paths = BTreeSet::new();
    if let Some(path) = options.baseline {
        paths.insert(fs::canonicalize(path)?);
    }
    for file in [options.json, options.report, options.log, options.sarif].into_iter().flatten() {
        check_writable(file)?;
        if !paths.insert(fs::canonicalize(file)?) {
            bail!("choose separate paths for the baseline and each output file");
        }
    }
    let mut run = Run::default();
    let outcome = investigate(options, &mut run);
    let failed = outcome.as_ref().err().map(|error| format!("{error:#}"));
    let Run { packages, locked, conclusions, downloaded, retry } = &run;
    // A stopped investigation cannot establish that a previous finding is gone.
    let comparison = baseline.filter(|_| outcome.is_ok()).map(|b| b.compare(packages, conclusions));
    if let Some(json) = options.json {
        let result = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "error": failed,
            "packages": packages,
            "locked": locked,
            "findings": conclusions.findings,
            "influence": conclusions.influence,
            "by_cause": conclusions.by_cause,
            "untested": conclusions.untested,
            "depends_on": conclusions.depends_on,
            "unsettled": conclusions.unsettled,
            "processes": conclusions.processes,
            "downloads": downloaded,
            "comparison": comparison,
        });
        save(json, &result)?;
    }
    if let Some(file) = options.sarif {
        let lock = Path::new(options.folder.unwrap_or(".")).join("package-lock.json");
        save(file, &sarif(&lock, packages, conclusions, failed.as_deref()))?;
    }
    if let Some(file) = options.report {
        fs::write(file, report(packages, conclusions, failed.as_deref(), downloaded, retry.as_deref(), comparison.as_ref()))
            .with_context(|| format!("could not write {file}"))?;
    }
    if failed.is_some() || conclusions.is_incomplete() {
        println!("INCOMPLETE INVESTIGATION");
    }
    if failed.is_some() && !conclusions.findings.is_empty() {
        println!("Secret results may be missing. No conclusion can be drawn from their absence.");
    }
    if failed.is_none() || !conclusions.findings.is_empty() {
        print!("{}", render_comparison(packages, conclusions, comparison.as_ref()));
    }
    if !downloaded.is_empty() {
        println!("The fake internet replayed {} real downloads.", downloaded.len());
    }
    if let Some(command) = retry {
        println!("{RETRY_WARNING}\n{}", printable(command));
    }
    outcome?;
    let findings = comparison.map_or(!conclusions.findings.is_empty() || conclusions.is_incomplete(), |c| c.fails());
    Ok(!options.fail_on_findings || !findings)
}

/// Compares two saved results. Needs no container, and runs nothing.
fn compare_results(old: &str, new: &str, json: Option<&str>) -> anyhow::Result<bool> {
    let load = |file: &str| Baseline::load(file).with_context(|| format!("could not use {file}"));
    let (before, after) = (load(old)?, load(new)?);
    let changes = compare(&before, &after);
    if let Some(json) = json {
        check_writable(json)?;
        let output = fs::canonicalize(json)?;
        if output == fs::canonicalize(old)? || output == fs::canonicalize(new)? {
            bail!("choose a separate path for the output file");
        }
        save(json, &changes)?;
    }
    print!("{}", render_changes(&changes));
    if changes.stopped() {
        bail!("an investigation did not finish, so this comparison is incomplete");
    }
    Ok(true)
}

fn investigate(options: &NpmOptions, run: &mut Run) -> anyhow::Result<()> {
    let folder = Path::new(options.folder.unwrap_or("."));
    let lock = fs::read_to_string(folder.join("package-lock.json")).unwrap_or_default();
    run.locked = locked(&lock);
    let runner = DockerRunner::new(REAL_RUN_LIMIT)?;
    eprintln!("Downloading packages without running them...");
    let fetched = runner.fetch(folder)?;
    run.packages.clone_from(&fetched.packages);
    explain(&lock, &mut run.packages);
    let packages = &run.packages;
    if packages.is_empty() {
        if let Some(log) = options.log {
            write_runs(Path::new(log), &[])?;
        }
        return Ok(());
    }
    let noun = if packages.len() == 1 { "package runs" } else { "packages run" };
    eprintln!("{} {noun} code during install. Experimenting...", packages.len());
    let mut factors: Factors = packages.iter().map(|p| Factor::Package(p.location.clone())).collect();
    factors.extend(conditions());
    let pair = Secrets::pair();
    let project = fetched.project();
    let recording = if options.allow_downloads {
        eprintln!("Each address below was chosen by a package, and will be sent to a real server.");
        let download = |wanted: &BTreeSet<String>| runner.download(wanted, &options.hosts, None);
        Some(record(&runner, &project, &factors, &pair, &options.hosts, &download, &|line| eprintln!("{}", printable(line)))?)
    } else {
        None
    };
    if let Some(recording) = &recording {
        run.downloaded.clone_from(&recording.supplied);
    }
    let counted = Counted { runner: &runner, count: AtomicUsize::new(0), wanted: Mutex::default(), supplied: &run.downloaded };
    let recorder = Recorder::new(&counted);
    let chosen: &dyn Runner = if options.log.is_some() { &recorder } else { &counted };
    let outcome = match &recording {
        Some(recording) => conclude_replayed(chosen, recording, &project, &factors, &pair, &mut run.conclusions),
        None => conclude(chosen, &project, &factors, &pair, &mut run.conclusions),
    };
    counted.finish();
    let wanted = counted.wanted.lock().unwrap();
    let unfinished = outcome.is_err() || run.conclusions.untested.is_some()
        || run.conclusions.findings.iter().any(|f| matches!(f.verdict, Verdict::Inconclusive { .. }));
    if unfinished && let Some(hosts) = wanted.as_ref() {
        run.retry = Some(retry_command(options, hosts));
    }
    if let Some(log) = options.log {
        write_runs(Path::new(log), &recorder.into_runs())?;
    }
    outcome
}

fn retry_command(options: &NpmOptions, wanted: &BTreeSet<String>) -> String {
    let folder = options.folder.unwrap_or(".");
    let folder = if cfg!(windows) { folder.replace('\'', "''") } else { folder.replace('\'', "'\\''") };
    let hosts = if wanted.is_empty() {
        "<hosts>".into()
    } else {
        wanted.union(&options.hosts).filter(|host| plain_host(host)).cloned().collect::<Vec<_>>().join(",")
    };
    format!("whydunit npm '{folder}' --allow-downloads-from '{hosts}'")
}

/// Only put ordinary DNS names in a command someone might paste into a shell.
fn plain_host(host: &str) -> bool {
    host.len() <= 253 && host.contains('.') && host.split('.').all(|part| {
        !part.is_empty() && part.len() <= 63 && !part.starts_with('-') && !part.ends_with('-')
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Shows progress as experiments finish.
struct Counted<'a> {
    runner: &'a DockerRunner,
    count: AtomicUsize,
    supplied: &'a BTreeSet<String>,
    /// None until an install breaks. An empty set means we have no usable hosts.
    wanted: Mutex<Option<BTreeSet<String>>>,
}

impl Counted<'_> {
    fn finish(&self) {
        if std::io::stderr().is_terminal() {
            eprintln!();
        } else {
            eprintln!("{} experiments", self.count.load(Ordering::Relaxed));
        }
    }
}

impl Runner for Counted<'_> {
    fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
        let result = self.runner.run(spec);
        if let Ok(run) = &result && (!run.completed || run.exit_code != Some(0)) {
            let mut wanted = self.wanted.lock().unwrap();
            let hosts = wanted.get_or_insert_default();
            for url in run.downloads.difference(self.supplied) {
                if let Some(rest) = url.strip_prefix("https://")
                    && let Some((host, _)) = rest.split_once('/')
                    && plain_host(host) && refusal(url, &spec.secrets, &BTreeSet::new()).is_none()
                {
                    hosts.insert(host.to_lowercase());
                }
            }
        }
        let count = self.count.fetch_add(1, Ordering::Relaxed) + 1;
        if std::io::stderr().is_terminal() {
            eprint!("\r{count} experiments");
        }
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
            folders.retain(|folder| folder.is_dir());
            folders.sort();
            folders
        }
    };
    if folders.is_empty() {
        bail!("no scenarios found in {}", fixtures.display());
    }
    let logs = Path::new("runs").join(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs().to_string());
    fs::create_dir_all(&logs)?;

    let download = |wanted: &BTreeSet<String>, servers: &serde_json::Value| runner.download(wanted, &BTreeSet::new(), Some(servers));
    let mut outcomes = Vec::new();
    for folder in &folders {
        runner.forget_downloads()?;
        let name = folder.file_name().unwrap_or_default().to_string_lossy();
        let outcome = run_scenario(&runner, &download, folder, &logs.join(format!("{name}.json")))?;
        print_outcome(&outcome);
        outcomes.push(outcome);
        docker::check_not_stopped()?;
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

fn format_size(bytes: u64) -> String {
    const MB: f64 = 1024.0 * 1024.0;
    const KB: f64 = 1024.0;
    if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", bytes as f64 / MB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / KB)
    } else {
        format!("{bytes} B")
    }
}

fn list_runs() -> anyhow::Result<bool> {
    let folders = runs::list(Path::new("runs"))?;
    if folders.is_empty() {
        println!("No saved run folders.");
        return Ok(true);
    }
    let mut total = 0u64;
    for folder in &folders {
        total += folder.bytes;
        let note = if folder.has_link { " (contains link)" } else { "" };
        println!("{:<16} {:>10}  {:>4} files{note}", folder.name, format_size(folder.bytes), folder.files);
    }
    println!("\n{} folders, {} total", folders.len(), format_size(total));
    Ok(true)
}

fn delete_runs(names: &[&str]) -> anyhow::Result<bool> {
    let (count, bytes) = runs::delete(Path::new("runs"), names)?;
    let noun = if count == 1 { "folder" } else { "folders" };
    println!("Deleted {count} {noun}, {}.", format_size(bytes));
    Ok(true)
}

fn print_outcome(outcome: &Outcome) {
    let mark = if outcome.score.correct { "ok   " } else { "WRONG" };
    println!("{mark} {:<26} {:>3} experiments {:>5.0}s", outcome.id, outcome.experiments, outcome.seconds);
    if !outcome.score.correct {
        for finding in &outcome.conclusions.findings {
            println!("        {finding:?}");
        }
        println!("        influence: {:?}", outcome.conclusions.influence);
        println!("        by cause: {:?}", outcome.conclusions.by_cause);
        println!("        unsettled: {:?}", outcome.conclusions.unsettled);
        if let Some(error) = &outcome.error {
            println!("        error: {error}");
        }
    }
}

fn summary(outcomes: &[Outcome], passed: bool) -> String {
    let tally: BTreeMap<bool, String> = [true, false]
        .map(|planted| {
            let group: Vec<_> = outcomes.iter().filter(|o| o.planted == planted).collect();
            (planted, format!("{}/{}", group.iter().filter(|o| o.score.correct).count(), group.len()))
        })
        .into();
    let accusations: usize = outcomes.iter().map(|o| o.score.false_accusations).sum();
    let experiments: usize = outcomes.iter().map(|o| o.experiments).sum();
    let seconds: f64 = outcomes.iter().map(|o| o.seconds).sum();
    format!(
        "{}: planted {}, clean {}, false accusations {accusations} ({experiments} experiments, {seconds:.0}s)",
        if passed { "PASS" } else { "FAIL" },
        tally[&true],
        tally[&false],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_commands_use_reviewable_hosts_or_a_placeholder() {
        let options = NpmOptions::parse(&["my app", "--allow-downloads-from", "a.test", "--report", "app.html"]).unwrap();
        assert_eq!(options.report, Some("app.html"));
        let wanted = BTreeSet::from(["b.test".into(), "x.test'; echo bad".into()]);
        assert_eq!(retry_command(&options, &wanted), "whydunit npm 'my app' --allow-downloads-from 'a.test,b.test'");
        assert!(retry_command(&options, &BTreeSet::new()).ends_with("--allow-downloads-from '<hosts>'"));
    }

    #[test]
    fn options_can_come_in_any_order() {
        let options = NpmOptions::parse(&["--json", "out.json", "app", "--fail-on-findings", "--allow-downloads-from", "A.com, b.com"]);
        let expected = NpmOptions {
            folder: Some("app"),
            json: Some("out.json"),
            fail_on_findings: true,
            allow_downloads: true,
            hosts: BTreeSet::from(["a.com".into(), "b.com".into()]),
            ..Default::default()
        };
        assert_eq!(options, Some(expected));
        assert_eq!(NpmOptions::parse(&[]), Some(NpmOptions::default()));
    }

    #[test]
    fn mistakes_in_options_are_refused() {
        for args in [&["a", "b"][..], &["--json"], &["--json", "--log", "x"], &["--allow-downloads-from", ","], &["--nope"]] {
            assert_eq!(NpmOptions::parse(args), None, "{args:?}");
        }
    }
}
