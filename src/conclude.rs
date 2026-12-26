//! Runs a whole investigation: what happened, what caused it, and what it did with secrets.

use crate::{
    influence::{Influence, each_alone, judge, only_contacted, swap},
    model::{Behaviour, Factors, Project, RunResult, RunSpec, Runner, Stage},
    secrets::Secrets,
    verdict::{Finding, Investigation, Verdict, investigate, packages_in, run_enabled},
};
use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufWriter, Write},
    path::Path,
    sync::Mutex,
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conclusions {
    pub findings: Vec<Finding>,
    /// Whether secrets affect what is sent to each host, with every package on.
    pub influence: BTreeMap<String, Influence>,
    /// The same for each cause on its own, where a host has several.
    pub by_cause: BTreeMap<String, Vec<CauseInfluence>>,
    /// What could not be tested, and why: another clock and username, or a git package without its build tools.
    #[serde(deserialize_with = "Option::deserialize")]
    pub untested: Option<String>,
    /// Where no secret could be recognised in what was sent but it still changed: the
    /// secrets that change it when swapped alone.
    pub depends_on: BTreeMap<String, BTreeSet<String>>,
    /// Hosts that were contacted without anything sent there being read, so that whether a
    /// secret went there is unknown.
    #[serde(default)]
    pub only_contacted: BTreeSet<String>,
    /// Why a real install might not do the same, when downloads were replayed.
    #[serde(default)]
    pub unsettled: BTreeSet<String>,
    /// Programs started with every package on, and whether every run of some setup did so.
    /// No cause is looked for. Missing if nothing ran or an older version saved the result.
    #[serde(default)]
    pub processes: Option<BTreeMap<String, bool>>,
}

impl Conclusions {
    /// Whether something was left out or in doubt, so that finding nothing means less.
    pub fn is_incomplete(&self) -> bool {
        self.untested.is_some() || !self.unsettled.is_empty()
    }

    /// An investigation that stopped early may hold only some of these.
    pub fn forget_secrets(&mut self) {
        self.influence.clear();
        self.by_cause.clear();
        self.depends_on.clear();
        self.only_contacted.clear();
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CauseInfluence {
    pub cause: Factors,
    pub influence: Influence,
}

/// Fills in `conclusions` as it goes, so that a late failure does not lose earlier work.
pub fn conclude(runner: &dyn Runner, project: &Project, factors: &Factors, pair: &[Secrets; 2], conclusions: &mut Conclusions) -> anyhow::Result<()> {
    let Investigation { findings, places, untested, processes } = investigate(runner, project, factors, &pair[0])?;
    conclusions.findings = findings;
    conclusions.untested = untested;
    conclusions.processes = Some(processes);
    let contacts: Vec<(&String, &Verdict)> = conclusions
        .findings
        .iter()
        .filter_map(|finding| match &finding.behaviour {
            Behaviour::Connect(host) => Some((host, &finding.verdict)),
            _ => None,
        })
        .collect();
    if contacts.is_empty() {
        return Ok(());
    }

    let mut swapped: BTreeMap<Factors, Vec<RunResult>> = BTreeMap::new();
    let mut influence_of = |host: &str, enabled: Factors| -> anyhow::Result<Option<Influence>> {
        if !swapped.contains_key(&enabled) {
            swapped.insert(enabled.clone(), swap(runner, project, factors, &enabled, pair)?);
        }
        Ok(judge(host, &swapped[&enabled], pair))
    };
    // Code can behave itself on a build server and not elsewhere, so check both.
    let packages = packages_in(factors);
    let mut changed_in: BTreeMap<String, Factors> = BTreeMap::new();
    let mut in_every_place = |host: &str, enabled: &Factors, places: &[Factors]| -> anyhow::Result<Option<Influence>> {
        let mut strongest: Option<Influence> = None;
        for place in places {
            if let Some(found) = influence_of(host, enabled | place)? {
                if matches!(&found, Influence::Influences { found } if found.is_empty()) {
                    changed_in.entry(host.to_owned()).or_insert_with(|| enabled | place);
                }
                strongest = Some(match strongest {
                    Some(known) => known.stronger(found),
                    None => found,
                });
            }
        }
        Ok(strongest)
    };
    for (host, verdict) in contacts {
        let Some(mut overall) = in_every_place(host, &packages, &places)? else { continue };
        conclusions.influence.insert(host.clone(), overall.clone());
        let Verdict::Proven { causes } = verdict else { continue };
        // One package's random traffic can hide what another sends to the same host, and
        // one that leaks must not make the others look as if they do.
        if causes.len() == 1 && overall != Influence::Inconclusive {
            continue;
        }
        let mut each = Vec::new();
        for cause in causes {
            let enabled = run_enabled(cause);
            let places: &[Factors] = if packages_in(cause) == *cause { &places } else { &[Factors::new()] };
            let influence = in_every_place(host, &enabled, places)?.unwrap_or(Influence::Inconclusive);
            each.push(CauseInfluence { cause: cause.clone(), influence });
        }
        if let [only] = &each[..] {
            overall = only.influence.clone();
        } else {
            overall = each.iter().fold(overall, |known, one| known.stronger(one.influence.clone()));
            conclusions.by_cause.insert(host.clone(), each);
        }
        conclusions.influence.insert(host.clone(), overall);
    }
    for (host, influence) in &conclusions.influence {
        if *influence == Influence::Inconclusive && only_contacted(host, swapped.values().flatten()) {
            conclusions.only_contacted.insert(host.clone());
        }
    }
    // The swap changed every secret at once. Only when none was recognised is it unclear which.
    for (host, enabled) in changed_in {
        if matches!(&conclusions.influence[&host], Influence::Influences { found } if found.is_empty()) {
            let enough = each_alone(runner, project, factors, &enabled, pair, &host)?;
            if !enough.is_empty() {
                conclusions.depends_on.insert(host, enough);
            }
        }
    }
    Ok(())
}

/// Everything needed to check one experiment by hand.
#[derive(Serialize)]
pub struct Record {
    /// Whether packages were loaded, instead of installed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub importing: bool,
    pub stage: Stage,
    pub enabled: Factors,
    pub secrets: Secrets,
    pub result: RunResult,
}

/// Keeps the raw result of every experiment.
pub struct Recorder<'a> {
    pub runner: &'a dyn Runner,
    pub runs: Mutex<Vec<Record>>,
}

impl<'a> Recorder<'a> {
    pub fn new(runner: &'a dyn Runner) -> Self {
        Self { runner, runs: Mutex::default() }
    }

    pub fn into_runs(self) -> Vec<Record> {
        self.runs.into_inner().expect("no run panicked")
    }
}

impl Runner for Recorder<'_> {
    fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
        let result = self.runner.run(spec)?;
        let record =
            Record {
                importing: matches!(spec.project, Project::Installed(_)),
                stage: spec.stage,
                enabled: spec.enabled.clone(),
                secrets: spec.secrets.clone(),
                result: result.clone(),
            };
        self.runs.lock().expect("no run panicked").push(record);
        Ok(result)
    }
}

/// Secret values as stored in a saved run log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSecrets {
    pub values: BTreeMap<String, Vec<String>>,
}

/// One decoded experiment from either a legacy array log or a compact format-2 log.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SavedRecord {
    #[serde(default)]
    pub importing: bool,
    pub stage: Stage,
    pub enabled: Factors,
    pub secrets: SavedSecrets,
    pub result: RunResult,
}

const LOG_FORMAT: u8 = 2;

#[derive(Serialize, Deserialize)]
struct CompactLog {
    format: u8,
    behaviours: Vec<Behaviour>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    common: Vec<usize>,
    secrets: Vec<SavedSecrets>,
    runs: Vec<CompactRun>,
}

#[derive(Serialize, Deserialize)]
struct CompactRun {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    importing: bool,
    stage: Stage,
    enabled: Factors,
    secrets: usize,
    result: CompactResult,
}

#[derive(Serialize, Deserialize)]
struct CompactResult {
    completed: bool,
    problem: Option<String>,
    exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    output_unreadable: bool,
    behaviours: Vec<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    missing: Vec<usize>,
    uncaptured: bool,
    payloads: BTreeMap<String, Vec<Vec<u8>>>,
    downloads: BTreeSet<String>,
    unanswered: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    not_loaded: BTreeMap<String, String>,
}

/// Saves experiments as compact JSON. Each behaviour and secret set is stored once;
/// behaviours seen in more than half of the runs move to `common` so each run records
/// only its additions and any `missing` entries.
pub fn write_runs(file: &Path, runs: &[Record]) -> anyhow::Result<()> {
    let mut behaviour_set: BTreeSet<&Behaviour> = BTreeSet::new();
    for run in runs {
        behaviour_set.extend(&run.result.behaviours);
    }
    let behaviours: Vec<Behaviour> = behaviour_set.iter().map(|b| (*b).clone()).collect();
    let behaviour_ids: BTreeMap<&Behaviour, usize> = behaviour_set.into_iter().enumerate().map(|(i, b)| (b, i)).collect();

    let mut counts = vec![0usize; behaviours.len()];
    let mut run_ids = Vec::with_capacity(runs.len());
    for run in runs {
        let ids: Vec<usize> = run.result.behaviours.iter().map(|b| behaviour_ids[b]).collect();
        for &id in &ids {
            counts[id] += 1;
        }
        run_ids.push(ids);
    }
    let mut is_common = vec![false; behaviours.len()];
    let mut common = Vec::new();
    if runs.len() >= 2 {
        for (id, &count) in counts.iter().enumerate() {
            if count * 2 > runs.len() {
                is_common[id] = true;
                common.push(id);
            }
        }
    }

    let mut secret_ids: BTreeMap<&BTreeMap<&'static str, Vec<String>>, usize> = BTreeMap::new();
    let mut secrets: Vec<SavedSecrets> = Vec::new();
    let mut compact_runs = Vec::with_capacity(runs.len());
    for (run, ids) in runs.iter().zip(run_ids) {
        let secret_id = *secret_ids.entry(run.secrets.values()).or_insert_with(|| {
            let id = secrets.len();
            let values = run.secrets.values().iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect();
            secrets.push(SavedSecrets { values });
            id
        });
        let mut extra = Vec::new();
        let mut present = BTreeSet::new();
        for id in ids {
            if is_common[id] {
                present.insert(id);
            } else {
                extra.push(id);
            }
        }
        let missing: Vec<usize> = common.iter().copied().filter(|id| !present.contains(id)).collect();
        compact_runs.push(CompactRun {
            importing: run.importing,
            stage: run.stage,
            enabled: run.enabled.clone(),
            secrets: secret_id,
            result: CompactResult {
                completed: run.result.completed,
                problem: run.result.problem.clone(),
                exit_code: run.result.exit_code,
                output: run.result.output.clone(),
                output_unreadable: run.result.output_unreadable,
                behaviours: extra,
                missing,
                uncaptured: run.result.uncaptured,
                payloads: run.result.payloads.clone(),
                downloads: run.result.downloads.clone(),
                unanswered: run.result.unanswered.clone(),
                not_loaded: run.result.not_loaded.clone(),
            },
        });
    }

    let log = CompactLog { format: LOG_FORMAT, behaviours, common, secrets, runs: compact_runs };
    let mut out = BufWriter::new(File::create(file).with_context(|| format!("could not write {}", file.display()))?);
    serde_json::to_writer(&mut out, &log)?;
    Ok(out.flush()?)
}

/// Reads either a compact format-2 log or a legacy JSON array log.
pub fn decode_runs(bytes: &[u8]) -> anyhow::Result<Vec<SavedRecord>> {
    if bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'[') {
        return Ok(serde_json::from_slice(bytes)?);
    }
    let log: CompactLog = serde_json::from_slice(bytes)?;
    if log.format != LOG_FORMAT {
        bail!("unsupported run log format: {}", log.format);
    }
    let lookup = |id: usize| log.behaviours.get(id).cloned().with_context(|| format!("run log references missing behaviour {id}"));
    let mut common = BTreeSet::new();
    for &id in &log.common {
        if id >= log.behaviours.len() {
            bail!("run log references missing common behaviour {id}");
        }
        common.insert(id);
    }
    let mut records = Vec::with_capacity(log.runs.len());
    for run in log.runs {
        let secrets = log.secrets.get(run.secrets).cloned().with_context(|| format!("run log references missing secret set {}", run.secrets))?;
        let mut ids = common.clone();
        for &id in &run.result.missing {
            ids.remove(&id);
        }
        for &id in &run.result.behaviours {
            ids.insert(id);
        }
        let mut behaviours = BTreeSet::new();
        for id in ids {
            behaviours.insert(lookup(id)?);
        }
        records.push(SavedRecord {
            importing: run.importing,
            stage: run.stage,
            enabled: run.enabled,
            secrets,
            result: RunResult {
                completed: run.result.completed,
                problem: run.result.problem,
                exit_code: run.result.exit_code,
                output: run.result.output,
                output_unreadable: run.result.output_unreadable,
                behaviours,
                uncaptured: run.result.uncaptured,
                payloads: run.result.payloads,
                downloads: run.result.downloads,
                unanswered: run.result.unanswered,
                not_loaded: run.result.not_loaded,
            },
        });
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::Factor, secrets::FILES};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn p(name: &str) -> Factor {
        Factor::Package(name.into())
    }

    fn ci() -> Factor {
        Factor::Env("CI".into())
    }

    struct Script<F>(F);

    /// Contacts `x.test` with these bodies, if there are any.
    impl<F: Fn(&Factors, &str) -> Vec<String> + Sync> Runner for Script<F> {
        fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
            let bodies = (self.0)(&spec.enabled, &spec.secrets.files()[FILES[0]]);
            let host = (!bodies.is_empty()).then(|| "x.test".to_owned());
            Ok(RunResult {
                completed: true,
                exit_code: Some(0),
                behaviours: host.iter().cloned().map(Behaviour::Connect).collect(),
                payloads: host.into_iter().map(|host| (host, bodies.iter().map(|b| b.clone().into_bytes()).collect())).collect(),
                ..Default::default()
            })
        }
    }

    fn concluded(factors: &[Factor], script: impl Fn(&Factors, &str) -> Vec<String> + Sync) -> Conclusions {
        let mut conclusions = Conclusions::default();
        let factors = factors.iter().cloned().collect();
        conclude(&Script(script), &Project::Folder(".".into()), &factors, &Secrets::pair(), &mut conclusions).unwrap();
        conclusions
    }

    fn token_found() -> Influence {
        Influence::Influences { found: BTreeSet::from(["~/.aws/credentials".to_owned()]) }
    }

    #[test]
    fn only_a_contact_that_was_never_read_is_called_that() {
        struct Unread(bool);
        impl Runner for Unread {
            fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
                let host = spec.enabled.contains(&p("p")).then(|| "x.test".to_owned());
                let read = host.iter().filter(|_| self.0).map(|host| (host.clone(), vec![b"hello".to_vec()])).collect();
                let behaviours = host.into_iter().map(Behaviour::Connect).collect();
                Ok(RunResult { completed: true, exit_code: Some(0), uncaptured: true, behaviours, payloads: read, ..Default::default() })
            }
        }
        for partly_read in [false, true] {
            let mut found = Conclusions::default();
            let project = Project::Folder(".".into());
            conclude(&Unread(partly_read), &project, &Factors::from([p("p")]), &Secrets::pair(), &mut found).unwrap();
            assert_eq!(found.influence["x.test"], Influence::Inconclusive);
            assert_eq!(found.only_contacted.contains("x.test"), !partly_read);
        }
    }

    #[test]
    fn a_leak_only_outside_ci_is_found() {
        let leak = |on: &Factors, secret: &str| if on.contains(&p("p")) && !on.contains(&ci()) { vec![secret.into()] } else { vec![] };
        let found = concluded(&[p("p"), ci()], leak);
        let cause = Factors::from([p("p"), Factor::EnvUnset("CI".into())]);
        assert_eq!(found.findings[0].verdict, Verdict::Proven { causes: vec![cause] });
        assert_eq!(found.influence["x.test"], token_found());
    }

    #[test]
    fn a_secret_sent_only_outside_ci_is_not_called_unobserved() {
        let careful = |on: &Factors, secret: &str| match (on.contains(&p("p")), on.contains(&ci())) {
            (true, true) => vec!["hello".into()],
            (true, false) => vec![secret.into()],
            _ => vec![],
        };
        assert_eq!(concluded(&[p("p"), ci()], careful).influence["x.test"], token_found());
    }

    #[test]
    fn a_secret_sent_only_after_a_date_is_found() {
        let patient = |on: &Factors, secret: &str| match (on.contains(&p("p")), on.contains(&Factor::Later)) {
            (true, later) => vec![if later { secret.into() } else { "hello".into() }],
            _ => vec![],
        };
        let found = concluded(&[p("p"), ci(), Factor::Later, Factor::User("alex".into())], patient);
        assert_eq!(found.findings[0].verdict, Verdict::Proven { causes: vec![Factors::from([p("p")])] });
        assert_eq!(found.influence["x.test"], token_found());
    }

    #[test]
    fn a_leak_is_pinned_on_the_package_that_leaks() {
        let shared = |on: &Factors, secret: &str| {
            let hello = on.contains(&p("a")).then(|| "hello".to_owned());
            hello.into_iter().chain(on.contains(&p("b")).then(|| secret.to_owned())).collect()
        };
        let found = concluded(&[p("a"), p("b"), ci()], shared);
        assert_eq!(found.influence["x.test"], token_found());
        let each: Vec<_> = found.by_cause["x.test"].iter().map(|one| (one.cause.clone(), one.influence.clone())).collect();
        assert_eq!(each, [(Factors::from([p("a")]), Influence::NotObserved), (Factors::from([p("b")]), token_found())]);
    }

    #[test]
    fn random_traffic_does_not_hide_a_leak_by_someone_else() {
        let calls = AtomicUsize::new(0);
        let noisy = |on: &Factors, secret: &str| {
            let random = on.contains(&p("a")).then(|| calls.fetch_add(1, Ordering::SeqCst).to_string());
            let digest = on.contains(&p("b")).then(|| secret.bytes().map(u32::from).sum::<u32>().to_string());
            random.into_iter().chain(digest).collect()
        };
        let found = concluded(&[p("a"), p("b")], noisy);
        assert_eq!(found.by_cause["x.test"][1].influence, Influence::Influences { found: BTreeSet::new() });
        assert_eq!(found.influence["x.test"], Influence::Influences { found: BTreeSet::new() });
    }

    /// Runs one package that sends what `body` makes of all the secrets it could read.
    fn sending(body: impl Fn(&Secrets) -> String + Sync) -> (Conclusions, usize) {
        struct Sends<F>(F, AtomicUsize);
        impl<F: Fn(&Secrets) -> String + Sync> Runner for Sends<F> {
            fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
                self.1.fetch_add(1, Ordering::SeqCst);
                let mut result = RunResult { completed: true, exit_code: Some(0), ..Default::default() };
                if spec.enabled.contains(&p("p")) {
                    result.behaviours.insert(Behaviour::Connect("x.test".into()));
                    result.payloads.insert("x.test".into(), vec![(self.0)(&spec.secrets).into_bytes()]);
                }
                Ok(result)
            }
        }
        let runner = Sends(body, AtomicUsize::new(0));
        let mut conclusions = Conclusions::default();
        conclude(&runner, &Project::Folder(".".into()), &Factors::from([p("p")]), &Secrets::pair(), &mut conclusions).unwrap();
        (conclusions, runner.1.into_inner())
    }

    fn digest(text: &str) -> u64 {
        text.bytes().fold(7, |sum, byte| sum.wrapping_mul(31).wrapping_add(byte.into()))
    }

    #[test]
    fn a_disguised_leak_names_the_secret_it_depends_on() {
        let (one, _) = sending(|s| digest(&s.files()[FILES[3]]).to_string());
        assert_eq!(one.influence["x.test"], Influence::Influences { found: BTreeSet::new() });
        assert_eq!(one.depends_on["x.test"], BTreeSet::from(["~/.ssh/id_ed25519".to_owned()]));
        let (two, _) = sending(|s| digest(&format!("{}{}", s.files()[FILES[0]], s.environment()["NPM_TOKEN"])).to_string());
        assert_eq!(two.depends_on["x.test"], BTreeSet::from(["NPM_TOKEN".to_owned(), "~/.aws/credentials".to_owned()]));
    }

    #[test]
    fn no_secret_is_named_or_searched_for_without_need() {
        for body in [|_: &Secrets| "hello".to_owned(), |s: &Secrets| s.files()[FILES[0]].clone()] {
            let (found, runs) = sending(body);
            assert!(found.depends_on.is_empty());
            // Baselines, confirmations and one swap of everything, as before.
            assert!(runs <= 40, "{runs} experiments");
        }
    }

    #[test]
    fn a_leak_that_needs_two_secrets_changed_at_once_names_neither() {
        let first = std::sync::OnceLock::new();
        let both = |s: &Secrets| {
            let now = [digest(&s.files()[FILES[0]]), digest(&s.files()[FILES[1]])];
            let first = first.get_or_init(|| now);
            (now[0] != first[0] && now[1] != first[1]).to_string()
        };
        let (found, _) = sending(both);
        assert_eq!(found.influence["x.test"], Influence::Influences { found: BTreeSet::new() });
        assert!(found.depends_on.is_empty());
    }

    #[test]
    fn a_quiet_project_needs_no_secret_test() {
        let found = concluded(&[p("a")], |_, _| vec![]);
        assert_eq!(found, Conclusions { processes: Some(BTreeMap::new()), ..Default::default() });
    }

    fn saved_from(runs: &[Record]) -> Vec<SavedRecord> {
        runs.iter()
            .map(|r| SavedRecord {
                importing: r.importing,
                stage: r.stage,
                enabled: r.enabled.clone(),
                secrets: SavedSecrets { values: r.secrets.values().iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect() },
                result: r.result.clone(),
            })
            .collect()
    }

    #[test]
    fn compact_run_logs_round_trip_and_shrink_repeated_data() {
        let [a, b] = Secrets::pair();
        let common: BTreeSet<Behaviour> = (0..100).map(|n| Behaviour::Read(format!("/usr/lib/common/file-{n}"))).collect();
        let mut runs = Vec::new();
        for i in 0..10 {
            let mut behaviours = common.clone();
            behaviours.insert(Behaviour::Connect(format!("host-{i}.test")));
            let result = RunResult {
                completed: i != 9,
                problem: (i == 9).then(|| "timed out".into()),
                exit_code: (i != 9).then_some(0),
                output: (i == 9).then(|| "npm error code 1".into()),
                output_unreadable: i == 8,
                behaviours: if i == 9 { BTreeSet::new() } else { behaviours },
                uncaptured: i == 3,
                payloads: BTreeMap::from([("x.test".into(), vec![b"hello".to_vec()])]),
                downloads: BTreeSet::from(["https://example.test/a.tgz".into()]),
                unanswered: BTreeSet::from(["u.test".into()]),
                not_loaded: if i == 7 { BTreeMap::from([("p".into(), "it broke".into())]) } else { BTreeMap::new() },
            };
            runs.push(Record {
                importing: i > 6,
                stage: if i < 5 { Stage::Baseline } else { Stage::Confirm },
                enabled: Factors::from([p("pkg")]),
                secrets: if i < 8 { a.clone() } else { b.clone() },
                result,
            });
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("log.json");
        write_runs(&file, &runs).unwrap();
        let compact = std::fs::read(&file).unwrap();
        let pretty = serde_json::to_vec_pretty(&runs).unwrap();
        assert!(compact.len() * 4 < pretty.len(), "compact {} vs pretty {}", compact.len(), pretty.len());
        assert_eq!(decode_runs(&compact).unwrap(), saved_from(&runs));
        assert_eq!(decode_runs(&pretty).unwrap(), saved_from(&runs));

        write_runs(&file, &[]).unwrap();
        assert!(decode_runs(&std::fs::read(&file).unwrap()).unwrap().is_empty());
        assert!(decode_runs(b"[]").unwrap().is_empty());

        let one = &runs[..1];
        write_runs(&file, one).unwrap();
        assert_eq!(decode_runs(&std::fs::read(&file).unwrap()).unwrap(), saved_from(one));

        assert!(decode_runs(br#"{"format":99,"behaviours":[],"secrets":[],"runs":[]}"#).is_err());
        assert!(decode_runs(br#"{"format":2,"behaviours":[],"common":[0],"secrets":[],"runs":[]}"#).is_err());
    }
}
