use anyhow::{Context, bail};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use whydunit::{
    baseline::{Baseline, Comparison},
    compare::compare,
    conclude::{Conclusions, Record, Recorder, conclude, write_runs},
    docker::{self, DockerRunner, PROJECT_FILES, Package, check_project},
    gate::{Outcome, conditions, passes, run_scenario},
    imports::{self, Imports},
    lockfile::{Locked, explain_in, locked_in},
    model::{Factor, Factors, Project, RunResult, RunSpec, Runner, Stage},
    progress::Progress,
    receipt::{
        NOT_IMPORTED, RETRY_WARNING, printable, render_attention, render_changes, render_comparison, render_imports,
        render_message, report, sarif,
    },
    replay::{conclude_replayed, record, refusal},
    runs,
    secrets::Secrets,
    verdict::{INSTALL_OUTPUT_LABEL, Verdict},
};

const USAGE: &str = "\
Usage: whydunit npm [folder] [options]
       whydunit compare <old.json> <new.json> [--json <file>] [--fail-on-findings]
       whydunit gate [--only <id>]
       whydunit runs [delete <name>...]

Options:
  --allow-downloads               record the public files an install asks for, then replay them
  --allow-downloads-from <hosts>  the same, but only from these hosts (a.com,b.com)
  --check-imports                 also load the main file of each direct dependency after the install, and watch what
                                  its code does
  --baseline <file>               compare with an accepted --json result
  --fail-on-findings              exit with 1 for findings, untested cases or doubts (only new ones with a baseline or compare)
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
        ["npm", ref rest @ ..] => NpmOptions::parse(rest)
            .map_err(|reason| anyhow::anyhow!(UsageError(Some(reason))))
            .and_then(|options| npm(&options)),
        ["compare", ref rest @ ..] => CompareOptions::parse(rest)
            .map_err(|reason| anyhow::anyhow!(UsageError(Some(reason))))
            .and_then(|options| compare_results(&options)),
        ["gate"] => gate(None),
        ["gate", "--only", id] => gate(Some(id)),
        ["gate", "--only"] => Err(anyhow::anyhow!(UsageError(Some("Option --only needs a scenario name.".into())))),
        ["gate", arg, ..] => Err(anyhow::anyhow!(UsageError(Some(format!("Unknown option for gate: {arg}"))))),
        ["runs"] => list_runs(),
        ["runs", "delete", ref names @ ..] if !names.is_empty() => delete_runs(names),
        ["runs", "delete"] => Err(anyhow::anyhow!(UsageError(Some("runs delete needs at least one folder name.".into())))),
        ["runs", arg, ..] => Err(anyhow::anyhow!(UsageError(Some(format!("Unknown runs subcommand: {arg}"))))),
        [] => Err(anyhow::anyhow!(UsageError(None))),
        [arg, ..] if arg.starts_with('-') => Err(anyhow::anyhow!(UsageError(Some(format!("Unknown option: {arg}"))))),
        [cmd, ..] => Err(anyhow::anyhow!(UsageError(Some(format!("Unknown command: {cmd}"))))),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            if let Some(usage) = error.downcast_ref::<UsageError>() {
                match &usage.0 {
                    Some(reason) => eprintln!("{}\n\n{USAGE}", printable(reason)),
                    None => eprintln!("{USAGE}"),
                }
            } else {
                eprintln!("{}", render_message(&format!("{error:#}")));
            }
            ExitCode::from(2)
        }
    }
}

#[derive(Debug)]
struct UsageError(Option<String>);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(reason) => f.write_str(reason),
            None => f.write_str(USAGE),
        }
    }
}

impl std::error::Error for UsageError {}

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
    check_imports: bool,
    /// Empty when any host will do.
    hosts: BTreeSet<String>,
}

impl<'a> NpmOptions<'a> {
    fn parse(args: &[&'a str]) -> Result<Self, String> {
        let mut options = Self::default();
        let mut args = args.iter().copied();
        while let Some(arg) = args.next() {
            let mut value = |flag: &str| {
                args.next()
                    .filter(|value| !value.starts_with("--"))
                    .ok_or_else(|| format!("Option {flag} needs a value."))
            };
            match arg {
                "--allow-downloads" => options.allow_downloads = true,
                "--allow-downloads-from" => {
                    options.allow_downloads = true;
                    options.hosts.extend(value(arg)?.split(',').map(|host| host.trim().to_lowercase()).filter(|host| !host.is_empty()));
                    if options.hosts.is_empty() {
                        return Err("Option --allow-downloads-from needs at least one host.".into());
                    }
                }
                "--fail-on-findings" => options.fail_on_findings = true,
                "--check-imports" => options.check_imports = true,
                "--baseline" => options.baseline = Some(value(arg)?),
                "--report" => options.report = Some(value(arg)?),
                "--sarif" => options.sarif = Some(value(arg)?),
                "--json" => options.json = Some(value(arg)?),
                "--log" => options.log = Some(value(arg)?),
                _ if arg.starts_with('-') => return Err(format!("Unknown option: {arg}")),
                _ if options.folder.is_some() => return Err(format!("Unexpected argument: {arg} (only one folder can be given)")),
                _ => options.folder = Some(arg),
            }
        }
        Ok(options)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct CompareOptions<'a> {
    old: &'a str,
    new: &'a str,
    json: Option<&'a str>,
    fail_on_findings: bool,
}

impl<'a> CompareOptions<'a> {
    fn parse(args: &[&'a str]) -> Result<Self, String> {
        let mut options = Self::default();
        let mut files = Vec::new();
        let mut args = args.iter().copied();
        while let Some(arg) = args.next() {
            match arg {
                "--fail-on-findings" => options.fail_on_findings = true,
                "--json" => {
                    options.json = Some(
                        args.next()
                            .filter(|file| !file.starts_with('-'))
                            .ok_or_else(|| "Option --json needs a file path.".to_owned())?,
                    );
                }
                _ if arg.starts_with('-') => return Err(format!("Unknown option: {arg}")),
                _ => files.push(arg),
            }
        }
        if files.len() < 2 {
            return Err("compare needs two saved JSON files: <old.json> <new.json>".into());
        }
        if files.len() > 2 {
            return Err(format!("Unexpected argument: {} (compare takes only two files)", files[2]));
        }
        [options.old, options.new] = files.try_into().expect("checked length is 2");
        Ok(options)
    }
}

/// Removes a newly created output file if the run stops before writing anything to it.
/// A file that already existed before `check_writable` is never removed.
struct OutputGuard(Option<PathBuf>);

impl OutputGuard {
    fn keep(&mut self) {
        self.0 = None;
    }
}

impl Drop for OutputGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Checks that a result can be saved, since finding out an hour later would waste that
/// hour. An older result in the file is kept until there is a new one.
fn check_writable(file: &str) -> anyhow::Result<OutputGuard> {
    match File::options().write(true).create_new(true).open(file) {
        Ok(_) => Ok(OutputGuard(Some(PathBuf::from(file)))),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            File::options().append(true).open(file).map(|_| OutputGuard(None)).with_context(|| format!("could not write {file}"))
        }
        Err(error) => Err(error).with_context(|| format!("could not write {file}")),
    }
}

/// Whether both paths lead to the same file, which need not exist yet.
fn same_file(a: &Path, b: &Path) -> bool {
    let resolve = |path: &Path| {
        fs::canonicalize(path).ok().or_else(|| {
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
            Some(fs::canonicalize(parent).ok()?.join(path.file_name()?))
        })
    };
    matches!((resolve(a), resolve(b)), (Some(a), Some(b)) if a.as_os_str().eq_ignore_ascii_case(b.as_os_str()))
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
    /// Set once the install part is done, if packages are to be loaded too.
    imports: Option<Imports>,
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
    let outputs = || [options.json, options.report, options.log, options.sarif].into_iter().flatten();
    let folder = Path::new(options.folder.unwrap_or("."));
    for file in outputs() {
        if PROJECT_FILES.iter().any(|input| same_file(Path::new(file), &folder.join(input))) {
            bail!("{file} belongs to the project being checked. Choose another file for the result.");
        }
    }
    let all_files: Vec<_> = options.baseline.into_iter().chain(outputs()).collect();
    for (i, a) in all_files.iter().enumerate() {
        for b in &all_files[i + 1..] {
            if same_file(Path::new(a), Path::new(b)) {
                bail!("choose separate paths for the baseline and each output file");
            }
        }
    }
    // Check the folder and lockfile before creating output files or printing anything about a run.
    let lock = check_project(folder)?;
    let mut json_guard = options.json.map(check_writable).transpose()?;
    let mut report_guard = options.report.map(check_writable).transpose()?;
    let mut log_guard = options.log.map(check_writable).transpose()?;
    let mut sarif_guard = options.sarif.map(check_writable).transpose()?;
    for file in outputs() {
        if !paths.insert(fs::canonicalize(file)?) {
            bail!("choose separate paths for the baseline and each output file");
        }
    }
    let mut run = Run::default();
    let outcome = investigate(options, &lock, &mut run, log_guard.as_mut());
    let failed = outcome.as_ref().err().map(|error| format!("{error:#}"));
    // A stopped investigation cannot establish that a previous finding is gone.
    let baseline = baseline.filter(|_| outcome.is_ok());
    let unmatched = baseline.as_ref().is_some_and(|b| b.imports.is_some()) && run.imports.is_none();
    if let (Some(baseline), Some(imports)) = (&baseline, &mut run.imports) {
        imports.comparison = Some(baseline.compare_imports(imports));
    }
    let Run { packages, locked, conclusions, imports, downloaded, retry } = &run;
    let imports = imports.as_ref();
    let comparison = baseline.map(|b| b.compare(packages, conclusions));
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
            "only_contacted": conclusions.only_contacted,
            "unsettled": conclusions.unsettled,
            "processes": conclusions.processes,
            "downloads": downloaded,
            "comparison": comparison,
            "imports": imports,
        });
        save(json, &result)?;
        if let Some(guard) = json_guard.as_mut() {
            guard.keep();
        }
    }
    if let Some(file) = options.sarif {
        let lock = Path::new(options.folder.unwrap_or(".")).join("package-lock.json");
        save(file, &sarif(&lock, packages, conclusions, failed.as_deref(), imports))?;
        if let Some(guard) = sarif_guard.as_mut() {
            guard.keep();
        }
    }
    if let Some(file) = options.report {
        let page = report(packages, conclusions, failed.as_deref(), downloaded, retry.as_deref(), comparison.as_ref(), imports);
        fs::write(file, page).with_context(|| format!("could not write {file}"))?;
        if let Some(guard) = report_guard.as_mut() {
            guard.keep();
        }
    }
    let import_doubts = imports.is_some_and(|i| i.conclusions.is_incomplete());
    if failed.is_some() || conclusions.is_incomplete() || import_doubts {
        println!("INCOMPLETE INVESTIGATION");
    }
    let stopped = if let Some(imports) = imports { &imports.conclusions } else { conclusions };
    if failed.is_some() && !stopped.findings.is_empty() {
        println!("Secret results may be missing. No conclusion can be drawn from their absence.");
    }
    if imports.is_some() {
        println!("WHEN INSTALLED\n");
    }
    if failed.is_none() || imports.is_some() || !conclusions.findings.is_empty() {
        print!("{}", render_comparison(packages, conclusions, comparison.as_ref()));
    }
    if !downloaded.is_empty() {
        println!("The fake internet replayed {} real downloads.", downloaded.len());
    }
    if let Some(command) = retry {
        println!("{RETRY_WARNING}\n{}", printable(command));
    }
    if let Some(imports) = imports {
        print!("\nWHEN IMPORTED\n\n{}", render_imports(imports, failed.is_some()));
    } else if failed.is_none() {
        println!("{NOT_IMPORTED} On the command line, --check-imports loads the main file of each direct dependency.");
    }
    if unmatched {
        println!("The baseline has results for imported packages, which this run did not check.");
    }
    outcome?;
    let fails = |found: &Conclusions, comparison: Option<&Comparison>| {
        comparison.map_or(!found.findings.is_empty() || found.is_incomplete(), Comparison::fails)
    };
    let findings = fails(conclusions, comparison.as_ref())
        || imports.is_some_and(|i| fails(&i.conclusions, i.comparison.as_ref()));
    Ok(!options.fail_on_findings || !findings)
}

/// Compares two saved results. Needs no container, and runs nothing.
fn compare_results(options: &CompareOptions) -> anyhow::Result<bool> {
    let &CompareOptions { old, new, json, fail_on_findings } = options;
    let load = |file: &str| Baseline::load(file).with_context(|| format!("could not use {file}"));
    let (before, after) = (load(old)?, load(new)?);
    let changes = compare(&before, &after);
    if let Some(json) = json {
        if same_file(Path::new(json), Path::new(old)) || same_file(Path::new(json), Path::new(new)) {
            bail!("choose a separate path for the output file");
        }
        let mut guard = check_writable(json)?;
        let output = fs::canonicalize(json)?;
        if output == fs::canonicalize(old)? || output == fs::canonicalize(new)? {
            bail!("choose a separate path for the output file");
        }
        save(json, &changes)?;
        guard.keep();
    }
    print!("{}", render_changes(&changes));
    if changes.stopped() {
        bail!("an investigation did not finish, so this comparison is incomplete");
    }
    let needs_attention = changes.attention().fails()
        || changes.import_attention().is_some_and(|diff| diff.fails());
    if fail_on_findings && needs_attention {
        print!("{}", render_attention(&changes));
        return Ok(false);
    }
    Ok(true)
}

fn investigate(options: &NpmOptions, lock: &serde_json::Value, run: &mut Run, log_guard: Option<&mut OutputGuard>) -> anyhow::Result<()> {
    let folder = Path::new(options.folder.unwrap_or("."));
    run.locked = locked_in(lock);
    let runner = DockerRunner::new(REAL_RUN_LIMIT)?;
    let fetched = Progress::new("Downloading packages without running them").during(|| runner.fetch(folder))?;
    run.packages.clone_from(&fetched.packages);
    explain_in(lock, &mut run.packages);
    for package in run.packages.iter().filter(|p| !p.missing_dev_dependencies.is_empty()) {
        eprintln!(
            "Warning: {} {} is a git dependency with a prepare script, and its devDependencies ({}) are not installed offline.",
            printable(&package.name),
            printable(&package.version),
            printable(&package.missing_dev_dependencies.join(", ")),
        );
    }
    let mut records = Vec::new();
    let outcome = check_both(options, folder, &runner, &fetched.project(), run, &mut records);
    if let Some(log) = options.log {
        write_runs(Path::new(log), &records)?;
        if let Some(guard) = log_guard {
            guard.keep();
        }
    }
    outcome
}

fn check_both(options: &NpmOptions, folder: &Path, runner: &DockerRunner, project: &Project, run: &mut Run, records: &mut Vec<Record>) -> anyhow::Result<()> {
    let pair = Secrets::pair();
    if !run.packages.is_empty() {
        check_install(options, runner, project, &pair, run, records)?;
    }
    if options.check_imports {
        let package_json = fs::read_to_string(folder.join("package.json")).context("could not read package.json")?;
        let packages = imports::direct(&package_json, run.locked.as_ref());
        let imports = run.imports.insert(Imports { packages, ..Default::default() });
        check_imports(options, runner, project, &pair, &run.packages, imports, records).context("while checking what happens on import")?;
    }
    Ok(())
}

fn check_imports(
    options: &NpmOptions,
    runner: &DockerRunner,
    project: &Project,
    pair: &[Secrets; 2],
    scripted: &[Package],
    imports: &mut Imports,
    records: &mut Vec<Record>,
) -> anyhow::Result<()> {
    if imports.packages.is_empty() {
        return Ok(());
    }
    let noun = if imports.packages.len() == 1 { "dependency" } else { "dependencies" };
    eprintln!("Loading {} direct {noun} to see what their code does when imported.", imports.packages.len());
    let progress = Progress::new("Installing once, to load packages from");
    let all: Factors = scripted.iter().map(|p| Factor::Package(p.location.clone())).collect();
    let spec = RunSpec { stage: Stage::Baseline, project: project.clone(), enabled: all.clone(), all, secrets: pair[0].clone() };
    let nothing = BTreeSet::new();
    let counted = Counted { runner, progress: &progress, wanted: Mutex::default(), supplied: &nothing };
    let recorder = Recorder::new(&counted);
    let chosen: &dyn Runner = if options.log.is_some() { &recorder } else { &counted };
    let outcome = progress.during(|| {
        let installed = runner.install(&spec)?;
        // Replays are for the install. Loading gets only the fake internet.
        runner.forget_downloads()?;
        imports::check(chosen, &installed.project(), pair, imports)
    });
    records.extend(recorder.into_runs());
    outcome
}

fn check_install(
    options: &NpmOptions,
    runner: &DockerRunner,
    project: &Project,
    pair: &[Secrets; 2],
    run: &mut Run,
    records: &mut Vec<Record>,
) -> anyhow::Result<()> {
    let packages = &run.packages;
    let noun = if packages.len() == 1 { "package runs" } else { "packages run" };
    eprintln!("{} {noun} code during install.", packages.len());
    let mut factors: Factors = packages.iter().map(|p| Factor::Package(p.location.clone())).collect();
    factors.extend(conditions());
    let recording = if options.allow_downloads {
        eprintln!("Each address below was chosen by a package, and will be sent to a real server.");
        let download = |wanted: &BTreeSet<String>| runner.download(wanted, &options.hosts, None);
        let progress = Progress::new(stage_words(Stage::Download, false));
        let say = |line: &str| progress.say(&printable(line));
        Some(progress.during(|| record(runner, project, &factors, pair, &options.hosts, &download, &say))?)
    } else {
        None
    };
    if let Some(recording) = &recording {
        run.downloaded.clone_from(&recording.supplied);
    }
    let progress = Progress::new(stage_words(Stage::Baseline, false));
    let counted = Counted { runner, progress: &progress, wanted: Mutex::default(), supplied: &run.downloaded };
    let recorder = Recorder::new(&counted);
    let chosen: &dyn Runner = if options.log.is_some() { &recorder } else { &counted };
    let outcome = progress.during(|| match &recording {
        Some(recording) => conclude_replayed(chosen, recording, project, &factors, pair, &mut run.conclusions),
        None => conclude(chosen, project, &factors, pair, &mut run.conclusions),
    });
    let wanted = counted.wanted.lock().unwrap();
    let unfinished = outcome.is_err() || run.conclusions.untested.is_some()
        || run.conclusions.findings.iter().any(|f| matches!(f.verdict, Verdict::Inconclusive { .. }));
    if unfinished && let Some(hosts) = wanted.as_ref() {
        run.retry = Some(retry_command(options, hosts));
    }
    if let Some(note) = missing_dev_deps_note(&run.packages) {
        append_untested(&mut run.conclusions.untested, &note);
    }
    records.extend(recorder.into_runs());
    outcome
}

fn missing_dev_deps_note(packages: &[Package]) -> Option<String> {
    let names: BTreeSet<String> = packages
        .iter()
        .filter(|p| !p.missing_dev_dependencies.is_empty())
        .map(|p| printable(&p.location))
        .collect();
    let list: Vec<_> = names.into_iter().collect();
    match list.as_slice() {
        [] => None,
        [one] => Some(format!(
            "{one}: its prepare script needs development tools that Whydunit does not install, so it was not fully checked."
        )),
        many => Some(format!(
            "{}: their prepare scripts need development tools that Whydunit does not install, so they were not fully checked.",
            many.join(", ")
        )),
    }
}

fn join_sentences(first: &str, second: &str) -> String {
    let first = first.trim_end();
    if first.is_empty() {
        return second.to_owned();
    }
    let sep = if first.ends_with('.') { "" } else { "." };
    format!("{first}{sep} {second}")
}

fn append_untested(untested: &mut Option<String>, note: &str) {
    match untested {
        None => *untested = Some(note.to_owned()),
        Some(existing) => {
            *existing = match existing.split_once(INSTALL_OUTPUT_LABEL) {
                Some((head, tail)) => format!("{} {INSTALL_OUTPUT_LABEL}{tail}", join_sentences(head, note)),
                None => join_sentences(existing, note),
            };
        }
    }
}

/// The same command again, with the hosts it needs. What the user typed is kept as it was.
fn retry_command(options: &NpmOptions, wanted: &BTreeSet<String>) -> String {
    let mut command = format!("whydunit npm {}", quoted(options.folder.unwrap_or(".")));
    let files = [
        ("--baseline", options.baseline), ("--report", options.report), ("--sarif", options.sarif),
        ("--json", options.json), ("--log", options.log),
    ];
    for (name, file) in files {
        if let Some(file) = file {
            command.push_str(&format!(" {name} {}", quoted(file)));
        }
    }
    if options.fail_on_findings {
        command.push_str(" --fail-on-findings");
    }
    if options.check_imports {
        command.push_str(" --check-imports");
    }
    if options.allow_downloads && options.hosts.is_empty() {
        return command + " --allow-downloads";
    }
    let mut hosts: BTreeSet<_> = wanted.iter().filter(|host| plain_host(host)).map(String::as_str).collect();
    let unknown = hosts.is_empty();
    hosts.extend(options.hosts.iter().map(String::as_str));
    let mut hosts: Vec<_> = hosts.into_iter().collect();
    if unknown {
        hosts.push("<hosts>");
    }
    command + " --allow-downloads-from " + &quoted(&hosts.join(","))
}

/// One value for PowerShell on Windows, and for a POSIX shell elsewhere.
fn quoted(value: &str) -> String {
    let mut text = String::from("'");
    for c in value.chars() {
        match c {
            // PowerShell reads each of these as a single quote, and a doubled one as itself.
            '\'' | '\u{2018}'..='\u{201b}' if cfg!(windows) => text.extend([c, c]),
            '\'' => text.push_str(r"'\''"),
            _ => text.push(c),
        }
    }
    text + "'"
}

/// Only put ordinary DNS names in a command someone might paste into a shell.
fn plain_host(host: &str) -> bool {
    host.len() <= 253 && host.contains('.') && host.split('.').all(|part| {
        !part.is_empty() && part.len() <= 63 && !part.starts_with('-') && !part.ends_with('-')
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn stage_words(stage: Stage, loading: bool) -> &'static str {
    match stage {
        Stage::Download => "Recording what the install downloads",
        Stage::Baseline if loading => "Loading the packages",
        Stage::Baseline => "Watching the install",
        Stage::Search => "Looking for causes",
        Stage::Confirm => "Confirming causes",
        Stage::Secret => "Swapping the fake secrets",
    }
}

/// Shows progress as experiments finish.
struct Counted<'a> {
    runner: &'a DockerRunner,
    progress: &'a Progress,
    supplied: &'a BTreeSet<String>,
    /// None until an install breaks. An empty set means we have no usable hosts.
    wanted: Mutex<Option<BTreeSet<String>>>,
}

impl Runner for Counted<'_> {
    fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
        self.progress.stage(stage_words(spec.stage, matches!(spec.project, Project::Installed(_))));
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
        self.progress.count();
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
        assert_eq!(retry_command(&options, &wanted), "whydunit npm 'my app' --report 'app.html' --allow-downloads-from 'a.test,b.test'");
        assert!(retry_command(&options, &BTreeSet::new()).ends_with("--allow-downloads-from 'a.test,<hosts>'"));
        let options = NpmOptions::parse(&[]).unwrap();
        let hostile = BTreeSet::from(["x.test'; echo bad".into()]);
        assert_eq!(retry_command(&options, &hostile), "whydunit npm '.' --allow-downloads-from '<hosts>'");
    }

    #[test]
    fn retry_commands_keep_every_option_and_quote_it() {
        let options = NpmOptions::parse(&[
            "it's", "--fail-on-findings", "--json", "$(a) b.json", "--sarif", "s.sarif", "--log", "`l`; x", "--baseline", "old.json", "--check-imports",
            "--report", "a&b.html", "--allow-downloads-from", "localhost,a.test'; echo bad",
        ]).unwrap();
        let quote = if cfg!(windows) { "''" } else { r"'\''" };
        assert_eq!(
            retry_command(&options, &BTreeSet::from(["b.test".into()])),
            format!("whydunit npm 'it{quote}s' --baseline 'old.json' --report 'a&b.html' --sarif 's.sarif' \
                     --json '$(a) b.json' --log '`l`; x' --fail-on-findings --check-imports --allow-downloads-from 'a.test{quote}; echo bad,b.test,localhost'")
        );
        // PowerShell also ends a quoted value at a curly quote.
        assert_eq!(quoted("a\u{2019}b"), if cfg!(windows) { "'a\u{2019}\u{2019}b'" } else { "'a\u{2019}b'" });
        // Any host was approved before, so the retry must not narrow it.
        let options = NpmOptions::parse(&["--allow-downloads"]).unwrap();
        assert_eq!(retry_command(&options, &BTreeSet::from(["b.test".into()])), "whydunit npm '.' --allow-downloads");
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
        assert_eq!(options, Ok(expected));
        assert_eq!(NpmOptions::parse(&[]), Ok(NpmOptions::default()));
    }

    #[test]
    fn mistakes_in_options_are_refused() {
        for (args, expected) in [
            (&["a", "b"][..], "Unexpected argument: b"),
            (&["--json"], "Option --json needs a value"),
            (&["--json", "--log", "x"], "Option --json needs a value"),
            (&["--allow-downloads-from", ","], "Option --allow-downloads-from needs at least one host"),
            (&["--nope"], "Unknown option: --nope"),
        ] {
            let error = NpmOptions::parse(args).unwrap_err();
            assert!(error.contains(expected), "{args:?}: {error}");
        }
        for (args, expected) in [
            (&["a"][..], "compare needs two saved JSON files"),
            (&["a", "b", "c"], "Unexpected argument: c"),
            (&["a", "b", "--bad"], "Unknown option: --bad"),
            (&["a", "--json"], "Option --json needs a file path"),
        ] {
            let error = CompareOptions::parse(args).unwrap_err();
            assert!(error.contains(expected), "{args:?}: {error}");
        }
    }

    fn pkg_with_missing(location: &str, missing: &[&str]) -> Package {
        Package {
            location: location.into(),
            name: location.into(),
            version: "1.0.0".into(),
            scripts: None,
            files: None,
            missing_dev_dependencies: missing.iter().map(|s| (*s).to_owned()).collect(),
            chain: None,
        }
    }

    #[test]
    fn missing_dev_deps_untested_note_covers_counts_order_and_escaping() {
        assert_eq!(missing_dev_deps_note(&[]), None);
        assert_eq!(missing_dev_deps_note(&[pkg_with_missing("plain", &[])]), None);

        let one = missing_dev_deps_note(&[pkg_with_missing("git-tool", &["tsc"])]).unwrap();
        assert_eq!(
            one,
            "git-tool: its prepare script needs development tools that Whydunit does not install, so it was not fully checked."
        );

        let several = missing_dev_deps_note(&[
            pkg_with_missing("z-pkg", &["husky"]),
            pkg_with_missing("plain", &[]),
            pkg_with_missing("a-pkg", &["tsc"]),
        ])
        .unwrap();
        assert_eq!(
            several,
            "a-pkg, z-pkg: their prepare scripts need development tools that Whydunit does not install, so they were not fully checked."
        );

        let hostile = missing_dev_deps_note(&[pkg_with_missing("bad\x1b[31m\n\u{202e}", &["tsc"])]).unwrap();
        assert!(!hostile.contains(['\x1b', '\n', '\u{202e}']), "{hostile}");
        assert!(hostile.contains(r"bad\u{1b}[31m\n\u{202e}"), "{hostile}");
    }

    #[test]
    fn missing_dev_deps_note_keeps_existing_reason_before_install_output() {
        let note = missing_dev_deps_note(&[pkg_with_missing("git-tool", &["tsc"])]).unwrap();

        let mut none = None;
        append_untested(&mut none, &note);
        assert_eq!(none.as_deref(), Some(note.as_str()));

        let mut plain = Some("with a clock five years ahead, this project fails".to_owned());
        append_untested(&mut plain, &note);
        assert_eq!(
            plain.as_deref(),
            Some(format!("with a clock five years ahead, this project fails. {note}").as_str())
        );

        let mut with_output = Some(format!(
            "with a clock five years ahead, this project fails. {INSTALL_OUTPUT_LABEL}error 1"
        ));
        append_untested(&mut with_output, &note);
        assert_eq!(
            with_output.as_deref(),
            Some(format!("with a clock five years ahead, this project fails. {note} {INSTALL_OUTPUT_LABEL}error 1").as_str())
        );

        let mut changed_output = Some(format!(
            "with a clock five years ahead, this project fails. {INSTALL_OUTPUT_LABEL}error 2"
        ));
        append_untested(&mut changed_output, &note);

        let baseline_from = |untested: Option<String>| -> Baseline {
            serde_json::from_value(serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "error": null,
                "downloads": [],
                "packages": [{"location": "git-tool", "name": "git-tool", "version": "1.0.0"}],
                "findings": [],
                "influence": {},
                "by_cause": {},
                "untested": untested,
                "depends_on": {}
            }))
            .unwrap()
        };
        let clean_base = baseline_from(None);
        let with_note = Conclusions { untested: with_output.clone(), ..Default::default() };
        assert!(clean_base.compare(&[], &with_note).new_untested);
        assert!(clean_base.compare(&[], &with_note).fails());

        let same_base = baseline_from(with_output);
        let with_other_output = Conclusions { untested: changed_output, ..Default::default() };
        assert!(!same_base.compare(&[], &with_other_output).new_untested);
        assert!(!same_base.compare(&[], &with_other_output).fails());

        let other_note = missing_dev_deps_note(&[pkg_with_missing("other-tool", &["tsc"])]).unwrap();
        let mut with_other_pkg = Some(format!(
            "with a clock five years ahead, this project fails. {INSTALL_OUTPUT_LABEL}error 1"
        ));
        append_untested(&mut with_other_pkg, &other_note);
        let with_other_pkg = Conclusions { untested: with_other_pkg, ..Default::default() };
        assert!(same_base.compare(&[], &with_other_pkg).new_untested);
        assert!(same_base.compare(&[], &with_other_pkg).fails());
    }
}
