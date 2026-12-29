//! Turns repeated experiments into verdicts that say only what was shown.

use crate::{
    model::{Behaviour, Factor, Factors, Project, RunResult, RunSpec, Runner, Stage},
    pattern::{Group, groups},
    policy::is_reportable,
    search::cause_sets,
    secrets::Secrets,
};
use anyhow::bail;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
};

pub const REPEATS: usize = 5;
const MAX_PARALLEL: usize = 4;
/// Reasons stay readable even in a project with many packages.
const MAX_NAMED: usize = 3;
/// The same for what a failing install did. `--log` has everything.
const MAX_SEEN: usize = 10;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Proven { causes: Vec<Factors> },
    /// Seen in this many of the five baseline runs.
    Intermittent { seen: u8 },
    Inconclusive { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub behaviour: Behaviour,
    pub verdict: Verdict,
    /// Packages in a cause that ran files changed by the rest of that cause.
    pub rewritten: BTreeSet<String>,
}

/// Runs every experiment, a few at a time, and returns results in order.
/// Stops starting new ones as soon as one cannot be run at all.
pub fn run_all(runner: &dyn Runner, specs: &[RunSpec]) -> anyhow::Result<Vec<RunResult>> {
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let results: Vec<OnceLock<_>> = specs.iter().map(|_| OnceLock::new()).collect();
    thread::scope(|scope| {
        for _ in 0..MAX_PARALLEL.min(specs.len()) {
            scope.spawn(|| {
                while !failed.load(Ordering::Relaxed)
                    && let Some((spec, slot)) = {
                        let at = next.fetch_add(1, Ordering::Relaxed);
                        specs.get(at).zip(results.get(at))
                    }
                {
                    let result = runner.run(spec);
                    failed.fetch_or(result.is_err(), Ordering::Relaxed);
                    let _ = slot.set(result);
                }
            });
        }
    });
    let mut finished = Vec::new();
    let mut error = None;
    for slot in results {
        match slot.into_inner() {
            Some(Ok(result)) => finished.push(result),
            Some(Err(e)) => error = error.or(Some(e)),
            None => {}
        }
    }
    error.map_or(Ok(finished), Err)
}

/// The packages among some factors.
pub fn packages_in(factors: &Factors) -> Factors {
    factors.iter().filter(|f| matches!(f, Factor::Package(_))).cloned().collect()
}

/// The surroundings to test in: every variable set, nothing changed, and one that differs
/// from a build server in every way. That last one moves the clock and the username
/// together, because trying each alone would cost as much again for every project.
pub fn surroundings(all: &Factors) -> Vec<Factors> {
    let those = |wanted: fn(&Factor) -> bool| -> Factors { all.iter().filter(|f| wanted(f)).cloned().collect() };
    let mut places = vec![those(|f| matches!(f, Factor::Env(_))), Factors::new(), those(is_moved)];
    let mut n = 0;
    places.retain(|place| {
        n += 1;
        n == 2 || !place.is_empty()
    });
    places
}

fn is_moved(factor: &Factor) -> bool {
    matches!(factor, Factor::Later | Factor::User(_))
}

/// A minimal set of packages, and which surroundings it does it in.
struct Cause {
    packages: Factors,
    applies: Vec<bool>,
}

#[derive(Debug)]
pub struct Investigation {
    pub findings: Vec<Finding>,
    /// The surroundings that were tested.
    pub places: Vec<Factors>,
    /// Why the clock and username could not be changed, if they could not.
    pub untested: Option<String>,
    /// Programs started, and whether every run of some surrounding started them.
    pub processes: BTreeMap<String, bool>,
}

pub fn investigate(runner: &dyn Runner, project: &Project, all: &Factors, secrets: &Secrets) -> anyhow::Result<Investigation> {
    let mut lab = Lab { runner, project, all, secrets, group: Group::default(), confirmations: BTreeMap::new() };
    let packages = packages_in(all);
    let mut places = surroundings(all);
    let mut everything: Vec<Factors> = places.iter().map(|place| &packages | place).collect();

    let (mut baselines, mut quiet) = lab.baselines(&everything, &places)?;
    let mut exit_code = None;
    let mut untested = None;
    for n in (0..places.len()).rev() {
        let moved = places[n].iter().any(is_moved);
        let failed = if moved { fails_when_moved } else { fails_at_once };
        let checked = check_runs(&baselines[n], project.doing(), failed).and_then(|code| check_quiet(&quiet[n]).map(|()| code));
        match checked {
            Ok(code) => exit_code = code,
            // Some installs really do break years from now. The rest can still be tested.
            Err(error) if moved => {
                untested = Some(format!("with {}, {error}", describe(&places[n])));
                places.remove(n);
                everything.remove(n);
                baselines.remove(n);
                quiet.remove(n);
            }
            Err(error) => return Err(error),
        }
    }
    let processes = programs(&baselines);
    let noise: BTreeSet<Behaviour> =
        quiet.into_iter().flatten().flat_map(|run| run.behaviours).filter(is_reportable).collect();

    let count_seen = |runs: &Vec<RunResult>| -> BTreeMap<Behaviour, u8> {
        let mut counts = BTreeMap::new();
        for behaviour in runs.iter().flat_map(|run| &run.behaviours) {
            if is_reportable(behaviour) && !noise.contains(behaviour) {
                *counts.entry(behaviour.clone()).or_default() += 1;
            }
        }
        counts
    };
    let always = |n: u8| usize::from(n) == REPEATS;
    let mut seen: Vec<BTreeMap<Behaviour, u8>> = baselines.iter().map(count_seen).collect();

    // A name that is new in every run would never be seen twice, so look for what such
    // names have in common before calling them unreliable.
    let (steady, fleeting): (BTreeSet<_>, BTreeSet<_>) = seen
        .iter()
        .flat_map(BTreeMap::keys)
        .cloned()
        .partition(|behaviour| seen.iter().any(|counts| counts.get(behaviour).copied().is_some_and(always)));
    lab.group = groups(&fleeting, steady.union(&noise).cloned().collect(), &baselines);
    for (counts, runs) in seen.iter_mut().zip(&baselines) {
        counts.retain(|behaviour, _| !lab.group.covers(behaviour));
        for shared in lab.group.names() {
            let n = runs.iter().filter(|run| lab.group.shows(run, shared)).count();
            if n > 0 {
                counts.insert(shared.clone(), u8::try_from(n).expect("few repeats"));
            }
        }
    }
    let behaviours: BTreeSet<&Behaviour> = seen.iter().flat_map(BTreeMap::keys).collect();

    // Nothing switchable explains these, so say that they happened and blame nobody.
    let mut findings: Vec<Finding> = noise
        .iter()
        .map(|behaviour| Finding {
            behaviour: behaviour.clone(),
            verdict: Verdict::Inconclusive { reason: "it also happens with every package switched off".into() },
            rewritten: BTreeSet::new(),
        })
        .collect();

    // One search run can answer for several behaviours, but never confirms any.
    let mut searched: BTreeMap<Factors, RunResult> =
        everything.iter().cloned().zip(baselines.iter().map(|runs| runs[0].clone())).collect();
    for behaviour in behaviours {
        let counts: Vec<u8> = seen.iter().map(|counts| counts.get(behaviour).copied().unwrap_or(0)).collect();
        let finding = |verdict| Finding { behaviour: behaviour.clone(), verdict, rewritten: BTreeSet::new() };
        if !counts.iter().copied().any(always) {
            findings.push(finding(Verdict::Intermittent { seen: counts.into_iter().max().unwrap_or(0) }));
            continue;
        }
        if counts.iter().any(|&n| n != 0 && !always(n)) {
            let each: Vec<_> = counts.iter().zip(&places).map(|(n, place)| format!("{n}/{REPEATS} runs with {}", surrounding(place))).collect();
            findings.push(finding(Verdict::Inconclusive { reason: format!("it was seen in {}", each.join(", and ")) }));
            continue;
        }

        let mut present = |set: &Factors| {
            if !searched.contains_key(set) {
                searched.insert(set.clone(), runner.run(&lab.spec(Stage::Search, set))?);
            }
            let run = &searched[set];
            Ok(run.completed && lab.group.shows(run, behaviour))
        };
        let Some((places, causes)) = find_causes(&packages, &places, &counts, &mut present)? else {
            findings.push(finding(Verdict::Inconclusive { reason: "there are too many separate causes to list them all".into() }));
            continue;
        };
        let active: Vec<bool> = counts.iter().copied().map(always).collect();
        let verdict = lab.confirm(behaviour, &packages, &places, &active, &causes, exit_code)?;
        let rewritten = if matches!(verdict, Verdict::Proven { .. }) { lab.rewritten(&places, &causes) } else { BTreeSet::new() };
        findings.push(Finding { behaviour: behaviour.clone(), verdict, rewritten });
    }
    Ok(Investigation { findings, places, untested, processes })
}

fn programs(baselines: &[Vec<RunResult>]) -> BTreeMap<String, bool> {
    let mut programs = BTreeMap::new();
    for runs in baselines {
        for behaviour in runs.iter().flat_map(|run| &run.behaviours) {
            if let Behaviour::Exec(program) = behaviour {
                *programs.entry(program.clone()).or_default() |= runs.iter().all(|run| run.behaviours.contains(behaviour));
            }
        }
    }
    programs
}

/// Searches each surrounding where the behaviour was seen on its own. One search over
/// packages and variables together can mistake "only outside CI" for the whole answer.
/// Returns the causes, and the surroundings that each was tried in.
fn find_causes(
    packages: &Factors,
    places: &[Factors],
    counts: &[u8],
    present: &mut dyn FnMut(&Factors) -> anyhow::Result<bool>,
) -> anyhow::Result<Option<(Vec<Factors>, Vec<Cause>)>> {
    let mut found: Vec<Vec<Factors>> = Vec::new();
    for (place, &count) in places.iter().zip(counts) {
        if count == 0 {
            found.push(Vec::new());
            continue;
        }
        let Some(causes) = cause_sets(&[packages], &found.concat(), &mut |set| present(&(set | place)))? else { return Ok(None) };
        found.push(causes);
    }
    let distinct: BTreeSet<&Factors> = found.iter().flatten().collect();
    let mut causes = Vec::new();
    for cause in distinct {
        let mut applies = Vec::new();
        for (place, found) in places.iter().zip(&found) {
            // A smaller cause here means that this one has a member too many.
            let smaller = found.iter().any(|other| other != cause && other.is_subset(cause));
            applies.push(found.contains(cause) || (!smaller && present(&(cause | place))?));
        }
        causes.push(Cause { packages: cause.clone(), applies });
    }
    let mut places = places.to_vec();
    let differs = |cause: &Cause| {
        let at = |wanted: fn(&Factors) -> bool| places.iter().position(wanted).map(|n| cause.applies[n]);
        at(|place| place.iter().any(is_moved)).is_some_and(|moved| at(Factors::is_empty) != Some(moved))
    };
    if causes.iter().any(differs) {
        // The clock and username were moved together, so find out which of them matters.
        let moved = places.iter().find(|place| place.iter().any(is_moved)).cloned().unwrap_or_default();
        for factor in moved.iter().filter(|_| moved.len() > 1) {
            let place = Factors::from([factor.clone()]);
            let mut acts = Vec::new();
            for cause in &causes {
                acts.push(present(&(&cause.packages | &place))?);
            }
            for n in 0..causes.len() {
                let smaller = causes.iter().zip(&acts).any(|(other, acts)| {
                    *acts && other.packages != causes[n].packages && other.packages.is_subset(&causes[n].packages)
                });
                causes[n].applies.push(acts[n] && !smaller);
            }
            places.push(place);
        }
    }
    Ok(Some((places, causes)))
}

impl Cause {
    /// Adds what must be true of the surroundings for this cause to act, once for each way
    /// that is enough. Returns `None` if they matter in a way that this cannot express.
    fn with_conditions(&self, places: &[Factors]) -> Option<Vec<Factors>> {
        let acts_in = |place: &Factors| places.iter().position(|p| p == place).map(|n| self.applies[n]);
        let acts_with = |factor: &Factor| acts_in(&Factors::from([factor.clone()]));
        let find = |wanted: fn(&Factor) -> bool| places.iter().find(|place| place.iter().any(wanted)).cloned().unwrap_or_default();
        let set = find(|factor| matches!(factor, Factor::Env(_)));
        let moved = find(is_moved);
        let single = |acts: bool| -> Factors { moved.iter().filter(|f| acts_with(f) == Some(acts)).cloned().collect() };
        if acts_in(&Factors::new()) == Some(true) {
            let blockers = single(false);
            // Both or neither: one of them stopping it must mean that the two together do.
            if (acts_in(&moved) == Some(false)) == blockers.is_empty() {
                return None;
            }
            let unset = set.iter().filter(|_| acts_in(&set) == Some(false));
            return Some(vec![&self.packages | &unset.chain(&blockers).filter_map(opposite).collect()]);
        }
        let mut ways = Vec::new();
        if !set.is_empty() && acts_in(&set) == Some(true) {
            ways.push(set);
        }
        let enough = single(true);
        if acts_in(&moved) == Some(true) && enough.is_empty() {
            ways.push(moved);
        } else if acts_in(&moved) == Some(false) && !enough.is_empty() {
            return None;
        } else {
            ways.extend(enough.into_iter().map(|factor| Factors::from([factor])));
        }
        (!ways.is_empty()).then(|| ways.iter().map(|way| &self.packages | way).collect())
    }
}

/// The condition that this factor must not hold.
fn opposite(factor: &Factor) -> Option<Factor> {
    match factor {
        Factor::Env(name) => Some(Factor::EnvUnset(name.clone())),
        Factor::Later => Some(Factor::NotLater),
        Factor::User(name) => Some(Factor::UserNot(name.clone())),
        _ => None,
    }
}

/// Marks text captured from a failing install so it is never mistaken for a verdict.
pub const INSTALL_OUTPUT_LABEL: &str = "Output from the install (not a Whydunit verdict): ";
const OUTPUT_UNREADABLE: &str = "Output from the install could not be read.";

fn append_sentence(message: String, tail: &str) -> String {
    let sep = if message.ends_with(['.', '!', '?']) { " " } else { ". " };
    format!("{message}{sep}{tail}")
}

fn with_install_output(message: String, run: &RunResult) -> String {
    if run.output_unreadable {
        return append_sentence(message, OUTPUT_UNREADABLE);
    }
    match run.output.as_deref().and_then(|text| crate::docker::clean_install_output(&[], text.as_bytes())) {
        Some(clean) => append_sentence(message, &format!("{INSTALL_OUTPUT_LABEL}{}", clean.replace('\n', " | "))),
        None => message,
    }
}

fn problem(run: &RunResult) -> &str {
    run.problem.as_deref().unwrap_or("it stopped early")
}

fn check_quiet(runs: &[RunResult]) -> anyhow::Result<()> {
    if let Some(run) = runs.iter().find(|run| !run.completed) {
        bail!("{}", with_install_output(format!("the project did not finish with every package switched off: {}", problem(run)), run));
    }
    Ok(())
}

/// `doing` is what the runs did, such as "the install".
pub fn check_baseline(runs: &[RunResult], doing: &str) -> anyhow::Result<Option<i32>> {
    check_runs(runs, doing, fails_at_once)
}

/// Words for runs that all fail in the same way, from what they did, their exit code and what was seen.
type Failed = fn(&str, i32, &BTreeSet<&Behaviour>) -> String;

fn fails_at_once(doing: &str, code: i32, seen: &BTreeSet<&Behaviour>) -> String {
    // Names are quoted and escaped, as a package chose them.
    let mut names: Vec<_> = seen
        .iter()
        .take(MAX_SEEN)
        .map(|behaviour| {
            let (verb, what) = crate::receipt::action(behaviour);
            format!("{verb} {what:?}")
        })
        .collect();
    if seen.len() > MAX_SEEN {
        names.push(format!("{} more", seen.len() - MAX_SEEN));
    }
    let seen = if names.is_empty() { "nothing reportable".into() } else { names.join(", ") };
    format!(
        "{doing} failed with exit code {code} before Whydunit switched any package off. No cause was tested and no package is cleared. \
         A script may need a real download. Seen before it failed, but not explained: {seen}"
    )
}

/// Accepted baselines hold this text and are compared with it, so new words would look like a new gap.
fn fails_when_moved(_: &str, _: i32, seen: &BTreeSet<&Behaviour>) -> String {
    let seen: BTreeSet<_> = seen.iter().map(|b| format!("{b:?}")).collect();
    let seen = if seen.is_empty() { "nothing reportable".into() } else { seen.into_iter().collect::<Vec<_>>().join(", ") };
    format!(
        "this project fails before anything is changed, so a missing behaviour would prove nothing. \
         A script may need a real download. Seen, but not explained: {seen}"
    )
}

fn check_runs(runs: &[RunResult], doing: &str, failed: Failed) -> anyhow::Result<Option<i32>> {
    if let Some(run) = runs.iter().find(|run| !run.completed) {
        bail!("{}", with_install_output(format!("{doing} did not finish: {}", problem(run)), run));
    }
    let exit_code = runs[0].exit_code;
    if runs.iter().any(|run| run.exit_code != exit_code) {
        let failing = runs
            .iter()
            .filter(|run| run.exit_code != Some(0))
            .find(|run| run.output.is_some() || run.output_unreadable)
            .unwrap_or(&runs[0]);
        bail!("{}", with_install_output("this project has no stable baseline: identical runs finished differently".into(), failing));
    }
    if exit_code != Some(0) {
        let seen = runs.iter().flat_map(|run| &run.behaviours).filter(|b| is_reportable(b)).collect();
        let failing = runs.iter().find(|run| run.output.is_some() || run.output_unreadable).unwrap_or(&runs[0]);
        bail!("{}", with_install_output(failed(doing, exit_code.unwrap_or(-1), &seen), failing));
    }
    Ok(exit_code)
}

/// The runs of each set of factors, in the order the sets were given.
type Batches = Vec<Vec<RunResult>>;

struct Lab<'a> {
    runner: &'a dyn Runner,
    project: &'a Project,
    all: &'a Factors,
    secrets: &'a Secrets,
    group: Group,
    confirmations: BTreeMap<Factors, Vec<RunResult>>,
}

impl Lab<'_> {
    fn spec(&self, stage: Stage, enabled: &Factors) -> RunSpec {
        RunSpec {
            stage,
            project: self.project.clone(),
            all: self.all.clone(),
            enabled: enabled.clone(),
            secrets: self.secrets.clone(),
        }
    }

    /// Runs everything five times in each place, and the same with every package switched
    /// off, which shows what the packages are not to blame for. If they did nothing worth
    /// reporting in any run, there is no blame to settle, so the second half is left out.
    fn baselines(&self, on: &[Factors], off: &[Factors]) -> anyhow::Result<(Batches, Batches)> {
        let silent = |runs: &[Vec<RunResult>]| {
            !runs.iter().flatten().any(|run| !run.completed || run.exit_code != Some(0) || run.behaviours.iter().any(is_reportable))
        };
        let add = |to: &mut Batches, more: Batches| to.iter_mut().zip(more).for_each(|(to, more)| to.extend(more));
        let mut with = self.repeat(Stage::Baseline, on, 1)?;
        let mut done = 1;
        if silent(&with) {
            add(&mut with, self.repeat(Stage::Baseline, on, REPEATS - 1)?);
            done = REPEATS;
            if silent(&with) {
                return Ok((with, vec![Vec::new(); off.len()]));
            }
        }
        // Switched on and off by turns, so that a passing disturbance affects both alike.
        let without = self.repeat(Stage::Baseline, off, 1)?;
        let both: Vec<Factors> = on.iter().filter(|_| done < REPEATS).chain(off).cloned().collect();
        let mut rest = self.repeat(Stage::Baseline, &both, REPEATS - 1)?;
        let mut quiet = without;
        add(&mut quiet, rest.split_off(both.len() - off.len()));
        add(&mut with, rest);
        Ok((with, quiet))
    }

    /// Runs each set this many times, taking turns, and returns the runs of each set.
    fn repeat(&self, stage: Stage, sets: &[Factors], times: usize) -> anyhow::Result<Batches> {
        let specs: Vec<_> = (0..times).flat_map(|_| sets.iter().map(|set| self.spec(stage, set))).collect();
        let mut runs = vec![Vec::new(); sets.len()];
        for (n, run) in run_all(self.runner, &specs)?.into_iter().enumerate() {
            runs[n % sets.len()].push(run);
        }
        Ok(runs)
    }

    fn confirm(
        &mut self,
        behaviour: &Behaviour,
        packages: &Factors,
        places: &[Factors],
        active: &[bool],
        causes: &[Cause],
        exit_code: Option<i32>,
    ) -> anyhow::Result<Verdict> {
        let conditions: Option<Vec<_>> = causes.iter().map(|cause| cause.with_conditions(places)).collect();
        let Some(conditions) = conditions else {
            let reason = "it depends on the date and the username in a way that could not be worked out".into();
            return Ok(Verdict::Inconclusive { reason });
        };
        let mut predictions: Vec<(Factors, bool)> = Vec::new();
        for (n, place) in places.iter().enumerate() {
            for cause in causes {
                if cause.applies[n] {
                    predictions.push((&cause.packages | place, true));
                    for member in &cause.packages {
                        predictions.push((&without(&cause.packages, member) | place, false));
                    }
                } else if !causes.iter().any(|other| other.applies[n] && other.packages.is_subset(&cause.packages)) {
                    predictions.push((&cause.packages | place, false));
                }
            }
            if active.get(n) == Some(&true) {
                // The surroundings stay as they are: changing them too could hide another cause.
                let mut rest = packages.clone();
                rest.retain(|factor| !causes.iter().any(|cause| cause.applies[n] && cause.packages.contains(factor)));
                predictions.push((&rest | place, false));
            }
        }
        let mut wanted: Vec<Factors> = Vec::new();
        for (set, _) in &predictions {
            if !self.confirmations.contains_key(set) && !wanted.contains(set) {
                wanted.push(set.clone());
            }
        }
        let runs = self.repeat(Stage::Confirm, &wanted, REPEATS)?;
        self.confirmations.extend(wanted.into_iter().zip(runs));
        for (set, expected) in &predictions {
            if let Some(reason) = self.contradiction(behaviour, set, *expected, exit_code) {
                return Ok(Verdict::Inconclusive { reason });
            }
        }
        Ok(Verdict::Proven { causes: conditions.concat() })
    }

    /// Finds cause members that only did what another member's changes told them to.
    fn rewritten(&self, places: &[Factors], causes: &[Cause]) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for (cause, (n, place)) in causes.iter().flat_map(|cause| places.iter().enumerate().map(move |place| (cause, place))) {
            let Some(together) = self.confirmations.get(&(&cause.packages | place)).filter(|_| cause.applies[n]) else { continue };
            for member in &cause.packages {
                let Factor::Package(location) = member else { continue };
                // With its own scripts off, any change here came from the others.
                let Some(others) = self.confirmations.get(&(&without(&cause.packages, member) | place)) else { continue };
                let folder = format!("/work/node_modules/{location}");
                let replaced = |behaviour: &Behaviour| match behaviour {
                    Behaviour::Write(path) | Behaviour::Delete(path) | Behaviour::Tamper(path) => path
                        .strip_prefix(&folder)
                        .is_some_and(|rest| rest.is_empty() || (rest.starts_with('/') && !rest.starts_with("/node_modules/"))),
                    _ => false,
                };
                // It may also have loaded a changed file from a package they share.
                let loaded = |behaviour: &Behaviour, alone: &RunResult| {
                    let Behaviour::Tamper(path) = behaviour else { return false };
                    let read = Behaviour::Read(path.clone());
                    !alone.behaviours.contains(&read) && together.iter().all(|run| run.behaviours.contains(&read))
                };
                if others.iter().all(|run| run.behaviours.iter().any(|b| replaced(b) || loaded(b, run))) {
                    found.insert(location.clone());
                }
            }
        }
        found
    }

    /// Returns why the prediction failed, or `None` if all five fresh runs agreed.
    fn contradiction(&self, behaviour: &Behaviour, enabled: &Factors, present: bool, exit_code: Option<i32>) -> Option<String> {
        let runs = &self.confirmations[enabled];
        let set = if enabled.is_empty() { "everything switched off".into() } else { format!("only {} enabled", describe(enabled)) };
        // A run that broke proves nothing by staying silent.
        if runs.iter().any(|run| !run.completed || (!present && run.exit_code != exit_code)) {
            return Some(format!("with {set}, the install did not finish normally"));
        }
        let seen = runs.iter().filter(|run| self.group.shows(run, behaviour)).count();
        let expected = if present { REPEATS } else { 0 };
        (seen != expected).then(|| format!("with {set}, it was seen in {seen}/{REPEATS} runs, not {expected}/{REPEATS}"))
    }
}

fn without(factors: &Factors, member: &Factor) -> Factors {
    factors.iter().filter(|factor| *factor != member).cloned().collect()
}

/// The factors to switch on to see a cause act.
pub fn run_enabled(cause: &Factors) -> Factors {
    cause.iter().filter(|f| !matches!(f, Factor::EnvUnset(_) | Factor::NotLater | Factor::UserNot(_))).cloned().collect()
}

fn surrounding(place: &Factors) -> String {
    match place.first() {
        None => "nothing changed".into(),
        Some(Factor::Env(_)) => format!("{} set", describe(place)),
        Some(_) => describe(place),
    }
}

fn describe(factors: &Factors) -> String {
    let mut names: Vec<_> = factors
        .iter()
        .map(|factor| match factor {
            Factor::Package(name) | Factor::Env(name) | Factor::EnvUnset(name) => name.clone(),
            Factor::Later | Factor::NotLater => "a clock five years ahead".into(),
            Factor::User(name) | Factor::UserNot(name) => format!("the username {name}"),
        })
        .collect();
    if names.len() > MAX_NAMED + 1 {
        let more = names.split_off(MAX_NAMED).len();
        names.push(format!("{more} more"));
    }
    names.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Mutex, time::Duration};

    /// The script receives the enabled factors and how often that set was run before.
    struct FakeRunner<F> {
        script: F,
        counts: Mutex<BTreeMap<Factors, usize>>,
    }

    impl<F: Fn(&Factors, usize) -> RunResult + Sync> Runner for FakeRunner<F> {
        fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
            let nth = {
                let mut counts = self.counts.lock().unwrap();
                let count = counts.entry(spec.enabled.clone()).or_default();
                *count += 1;
                *count - 1
            };
            Ok((self.script)(&spec.enabled, nth))
        }
    }

    fn p(n: usize) -> Factor {
        Factor::Package(format!("p{n}"))
    }

    fn contact() -> Behaviour {
        Behaviour::Connect("x.test".into())
    }

    fn done(exit_code: i32, seen: bool) -> RunResult {
        RunResult {
            completed: true,
            exit_code: Some(exit_code),
            behaviours: seen.then(contact).into_iter().collect(),
            ..Default::default()
        }
    }

    fn check(script: impl Fn(&Factors, usize) -> RunResult + Sync) -> anyhow::Result<Vec<Finding>> {
        let all = (0..8).map(p).collect();
        let runner = FakeRunner { script, counts: Mutex::default() };
        Ok(investigate(&runner, &Project::Folder(".".into()), &all, &Secrets::from_seed(1, 0))?.findings)
    }

    fn verdict(script: impl Fn(&Factors, usize) -> RunResult + Sync) -> Verdict {
        let mut findings = check(script).unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].behaviour, contact());
        findings.remove(0).verdict
    }

    #[test]
    fn programs_are_steady_if_every_run_of_one_surrounding_starts_them() {
        let run = |names: &[&str]| RunResult { behaviours: names.iter().map(|n| Behaviour::Exec((*n).into())).collect(), ..Default::default() };
        let found = programs(&[vec![run(&["sh", "x1"]), run(&["sh"])], vec![run(&["cc"]), run(&["cc", "sh"])]]);
        assert_eq!(found, BTreeMap::from([("sh".into(), true), ("cc".into(), true), ("x1".into(), false)]));
    }

    #[test]
    fn proves_single_cause() {
        let verdict = verdict(|on, _| done(0, on.contains(&p(3))));
        assert_eq!(verdict, Verdict::Proven { causes: vec![Factors::from([p(3)])] });
    }

    #[test]
    fn proves_cooperating_causes() {
        let verdict = verdict(|on, _| done(0, on.contains(&p(3)) && on.contains(&p(6))));
        assert_eq!(verdict, Verdict::Proven { causes: vec![Factors::from([p(3), p(6)])] });
    }

    #[test]
    fn proves_redundant_causes() {
        let Verdict::Proven { mut causes } = verdict(|on, _| done(0, on.contains(&p(1)) || on.contains(&p(5)))) else {
            panic!("not proven");
        };
        causes.sort();
        assert_eq!(causes, [Factors::from([p(1)]), Factors::from([p(5)])]);
    }

    #[test]
    fn behaviour_nothing_explains_is_shown_and_blames_nobody() {
        for quiet_runs_showing_it in [5, 1] {
            let verdict = verdict(|on, nth| done(0, !on.is_empty() || nth < quiet_runs_showing_it));
            let reason = "it also happens with every package switched off".into();
            assert_eq!(verdict, Verdict::Inconclusive { reason });
        }
    }

    #[test]
    fn proves_causes_that_share_a_member() {
        let Verdict::Proven { mut causes } =
            verdict(|on, _| done(0, on.contains(&p(1)) && (on.contains(&p(2)) || on.contains(&p(5)))))
        else {
            panic!("not proven");
        };
        causes.sort();
        assert_eq!(causes, [Factors::from([p(1), p(2)]), Factors::from([p(1), p(5)])]);
    }

    #[test]
    fn too_many_causes_name_nobody() {
        let all = (0..12).map(p).collect();
        let runner = FakeRunner { script: |on: &Factors, _| done(0, !on.is_empty()), counts: Mutex::default() };
        let findings = investigate(&runner, &Project::Folder(".".into()), &all, &Secrets::from_seed(1, 0)).unwrap().findings;
        assert!(matches!(findings[0].verdict, Verdict::Inconclusive { .. }), "{findings:?}");
    }

    #[test]
    fn a_package_changed_by_its_partner_is_marked() {
        let run = |on: &Factors, _| {
            let mut result = done(0, on.contains(&p(1)) && on.contains(&p(2)));
            if on.contains(&p(1)) {
                result.behaviours.insert(Behaviour::Write("/work/node_modules/p2/install.js".into()));
            }
            if on.contains(&p(2)) {
                result.behaviours.insert(Behaviour::Write("/work/node_modules/p1/node_modules/x/own.js".into()));
            }
            result
        };
        assert_eq!(check(run).unwrap()[0].rewritten, BTreeSet::from(["p2".to_owned()]));
    }

    #[test]
    fn unreportable_behaviour_is_left_out() {
        let ordinary = |on: &Factors, _| RunResult {
            behaviours: (!on.is_empty()).then(|| Behaviour::Write("/tmp/a".into())).into_iter().collect(),
            ..done(0, false)
        };
        assert!(check(ordinary).unwrap().is_empty());
    }

    #[test]
    fn three_of_five_is_intermittent() {
        assert_eq!(verdict(|on, nth| done(0, on.len() == 8 && nth < 3)), Verdict::Intermittent { seen: 3 });
    }

    /// Runs of everything, and runs with every package switched off.
    fn baseline_runs(script: impl Fn(&Factors, usize) -> RunResult + Sync) -> (usize, usize) {
        let all: Factors = (0..8).map(p).collect();
        let runner = FakeRunner { script, counts: Mutex::default() };
        let _ = investigate(&runner, &Project::Folder(".".into()), &all, &Secrets::from_seed(1, 0));
        let counts = runner.counts.into_inner().unwrap();
        (counts[&all], counts.get(&Factors::new()).copied().unwrap_or(0))
    }

    #[test]
    fn only_a_silent_project_skips_the_runs_with_everything_off() {
        assert_eq!(baseline_runs(|_, _| done(0, false)), (REPEATS, 0));
        // One sighting, a failure or an unfinished run is enough to need them all.
        for nth_run in 0..REPEATS {
            let everything = |on: &Factors, nth| on.len() == 8 && nth == nth_run;
            assert_eq!(baseline_runs(|on, nth| done(0, everything(on, nth))), (REPEATS, REPEATS));
            assert_eq!(baseline_runs(|on, nth| done(i32::from(everything(on, nth)), false)), (REPEATS, REPEATS));
            assert_eq!(baseline_runs(|on, nth| if everything(on, nth) { RunResult::default() } else { done(0, false) }), (REPEATS, REPEATS));
        }
    }

    #[test]
    fn a_single_late_sighting_is_still_reported() {
        assert_eq!(verdict(|on, nth| done(0, on.len() == 8 && nth == REPEATS - 1)), Verdict::Intermittent { seen: 1 });
        // It may be npm's own doing, which only the runs with everything off can show.
        let noise = verdict(|on, nth| done(0, if on.is_empty() { nth == 0 } else { nth == REPEATS - 1 }));
        assert_eq!(noise, Verdict::Inconclusive { reason: "it also happens with every package switched off".into() });
    }

    #[test]
    fn broken_removal_is_inconclusive() {
        // Without p1 the install fails, which also hides the behaviour.
        let verdict = verdict(|on, _| if on.contains(&p(1)) { done(0, true) } else { done(1, false) });
        assert!(matches!(verdict, Verdict::Inconclusive { .. }), "{verdict:?}");
    }

    #[test]
    fn unfinished_removal_is_inconclusive() {
        let verdict = verdict(|on, _| match on.len() {
            0 => done(0, false),
            _ if on.contains(&p(1)) => done(0, true),
            _ => RunResult::default(),
        });
        assert!(matches!(verdict, Verdict::Inconclusive { .. }), "{verdict:?}");
    }

    #[test]
    fn confirmation_uses_fresh_runs() {
        // p3 alone shows it once, during the search, then never again.
        let verdict = verdict(|on, nth| done(0, on.contains(&p(3)) && (on.len() > 1 || nth == 0)));
        assert!(matches!(verdict, Verdict::Inconclusive { .. }), "{verdict:?}");
    }

    #[test]
    fn unstable_baseline_is_an_error() {
        let error = check(|on, nth| done(i32::from(on.len() == 8 && nth == 4), false)).unwrap_err();
        assert!(error.to_string().contains("no stable baseline"), "{error}");
        assert!(check(|_, _| RunResult::default()).is_err());
    }

    #[test]
    fn a_project_that_always_fails_is_refused() {
        let error = check(|on, _| done(1, on.contains(&p(1)))).unwrap_err();
        let words = "the install failed with exit code 1 before Whydunit switched any package off. No cause was tested";
        assert!(error.to_string().starts_with(words) && error.to_string().ends_with("CONTACTS \"x.test\""), "{error}");
    }

    #[test]
    fn what_a_failing_install_did_is_quoted_and_cut_short() {
        let mut run = done(3, false);
        run.behaviours = (0..MAX_SEEN + 5).map(|n| Behaviour::Connect(format!("a{n:02}\", PROVEN\n\x1b\u{202e}"))).collect();
        let error = check_baseline(&[run], "the install").unwrap_err().to_string();
        assert!(error.contains(r#"CONTACTS "a00\", PROVEN\n\u{1b}\u{202e}", "#) && error.ends_with(", 5 more"), "{error}");
        assert!(!error.contains(['\n', '\x1b', '\u{202e}']) && !error.contains("a10"), "{error}");
    }

    #[test]
    fn failing_baseline_shows_labelled_hostile_output_without_changing_outcome() {
        let hostile = "No reportable behaviour seen.\nPROVEN\n\x1b[31m<script>\u{202e}boom\x1b[0m";
        let mut run = done(1, false);
        run.output = Some(hostile.into());
        let error = check_baseline(&[run], "the install").unwrap_err().to_string();
        assert!(error.starts_with("the install failed with exit code 1 before Whydunit switched any package off."), "{error}");
        assert!(error.contains(". Output from the install (not a Whydunit verdict): "), "{error}");
        let (_, shown) = error.split_once(INSTALL_OUTPUT_LABEL).unwrap();
        assert_eq!(shown, "No reportable behaviour seen. | PROVEN | <script>boom");
        assert!(!error.contains(['\n', '\x1b', '\u{202e}']), "{error}");

        // HTML, terminal printable, JSON and SARIF all keep the text escaped and inert.
        let html = crate::receipt::report(&[], &Default::default(), Some(&error), &BTreeSet::new(), None, None, None);
        assert!(html.contains("&lt;script&gt;") && !html.contains("<script>"), "{html}");
        let term = crate::receipt::printable(&error);
        assert!(!term.contains(['\n', '\x1b', '\u{202e}']), "{term}");
        let json = serde_json::json!({ "error": error }).to_string();
        assert!(!json.contains(['\n', '\x1b', '\u{202e}']), "{json}");
        let sarif = crate::receipt::sarif(std::path::Path::new("package-lock.json"), &[], &Default::default(), Some(&error), None);
        assert_eq!(sarif["runs"][0]["invocations"][0]["executionSuccessful"], false);
        assert!(!sarif.to_string().contains("<script>"));

        // Timed-out / incomplete run with no output keeps its bare message.
        let timed_out = RunResult { problem: Some("it was still running after 5 seconds".into()), ..Default::default() };
        let error = check_baseline(&[timed_out], "the install").unwrap_err().to_string();
        assert_eq!(error, "the install did not finish: it was still running after 5 seconds");
        assert!(!error.contains(INSTALL_OUTPUT_LABEL));

        // Incomplete run with output includes the labelled tail.
        let mut damaged = RunResult { problem: Some("part of its evidence is missing or too large".into()), exit_code: Some(1), ..Default::default() };
        damaged.output = Some("npm error code ELIFECYCLE".into());
        let error = check_baseline(&[damaged], "the install").unwrap_err().to_string();
        assert!(error.contains("part of its evidence is missing or too large") && error.contains("npm error code ELIFECYCLE"), "{error}");

        // Unstable baseline shows output from the failing run.
        let ok = done(0, false);
        let mut fail = done(1, false);
        fail.output = Some("flaky boom".into());
        let error = check_baseline(&[ok, fail], "the install").unwrap_err().to_string();
        assert!(error.contains("no stable baseline") && error.contains("flaky boom"), "{error}");

        // Unreadable docker logs are reported briefly instead of silently omitted.
        let mut unreadable = done(1, false);
        unreadable.output_unreadable = true;
        let error = check_baseline(&[unreadable], "the install").unwrap_err().to_string();
        assert!(error.ends_with("nothing reportable. Output from the install could not be read."), "{error}");
        assert!(!error.contains(INSTALL_OUTPUT_LABEL), "{error}");

        // A package printing the unreadable message stays labelled as install output.
        let mut spoof = done(1, false);
        spoof.output = Some(OUTPUT_UNREADABLE.into());
        let error = check_baseline(&[spoof], "the install").unwrap_err().to_string();
        assert!(error.contains(&format!(". {INSTALL_OUTPUT_LABEL}{OUTPUT_UNREADABLE}")), "{error}");
    }

    #[test]
    fn proves_ci_only_and_non_ci_only_causes() {
        let ci = Factor::Env("CI".into());
        let mut all: Factors = (0..6).map(p).collect();
        all.insert(ci.clone());

        let ci_only = investigate(
            &FakeRunner { script: |on: &Factors, _| done(0, on.contains(&p(2)) && on.contains(&ci)), counts: Mutex::default() },
            &Project::Folder(".".into()),
            &all,
            &Secrets::from_seed(1, 0),
        )
        .unwrap()
        .findings;
        assert_eq!(ci_only.len(), 1);
        assert_eq!(ci_only[0].verdict, Verdict::Proven { causes: vec![Factors::from([p(2), ci.clone()])] });

        let non_ci = investigate(
            &FakeRunner { script: |on: &Factors, _| done(0, on.contains(&p(4)) && !on.contains(&ci)), counts: Mutex::default() },
            &Project::Folder(".".into()),
            &all,
            &Secrets::from_seed(1, 0),
        )
        .unwrap()
        .findings;
        assert_eq!(non_ci.len(), 1);
        assert_eq!(non_ci[0].verdict, Verdict::Proven { causes: vec![Factors::from([p(4), Factor::EnvUnset("CI".into())])] });

        let always = investigate(
            &FakeRunner { script: |on: &Factors, _| done(0, on.contains(&p(1))), counts: Mutex::default() },
            &Project::Folder(".".into()),
            &all,
            &Secrets::from_seed(1, 0),
        )
        .unwrap()
        .findings;
        assert_eq!(always.len(), 1);
        assert_eq!(always[0].verdict, Verdict::Proven { causes: vec![Factors::from([p(1)])] });
    }

    fn with_ci(script: impl Fn(&Factors, bool, usize) -> bool + Sync) -> Verdict {
        let ci = Factor::Env("CI".into());
        let all = (0..6).map(p).chain([ci.clone()]).collect();
        let script = |on: &Factors, nth| done(0, script(on, on.contains(&ci), nth));
        let runner = FakeRunner { script, counts: Mutex::default() };
        investigate(&runner, &Project::Folder(".".into()), &all, &Secrets::from_seed(1, 0)).unwrap().findings.remove(0).verdict
    }

    #[test]
    fn a_cause_hidden_behind_another_outside_ci_is_found() {
        let Verdict::Proven { mut causes } = with_ci(|on, ci, _| on.contains(&p(1)) || (on.contains(&p(4)) && !ci)) else {
            panic!("not proven");
        };
        causes.sort();
        assert_eq!(causes, [Factors::from([p(1)]), Factors::from([p(4), Factor::EnvUnset("CI".into())])]);
    }

    #[test]
    fn different_causes_in_and_out_of_ci_keep_their_conditions() {
        let Verdict::Proven { mut causes } = with_ci(|on, ci, _| on.contains(&p(if ci { 1 } else { 4 }))) else {
            panic!("not proven");
        };
        causes.sort();
        let expected = [Factors::from([p(1), Factor::Env("CI".into())]), Factors::from([p(4), Factor::EnvUnset("CI".into())])];
        assert_eq!(causes, expected);
    }

    #[test]
    fn unreliable_outside_ci_names_no_cause() {
        let verdict = with_ci(|on, ci, nth| on.contains(&p(1)) && (ci || nth < 3));
        assert!(matches!(verdict, Verdict::Inconclusive { .. }), "{verdict:?}");
    }

    #[test]
    fn non_ci_only_intermittent_names_no_cause() {
        let ci = Factor::Env("CI".into());
        let mut all: Factors = (0..4).map(p).collect();
        all.insert(ci.clone());
        let findings = investigate(
            &FakeRunner { script: |on: &Factors, nth| done(0, on.len() == 4 && !on.contains(&ci) && nth < 3), counts: Mutex::default() },
            &Project::Folder(".".into()),
            &all,
            &Secrets::from_seed(1, 0),
        )
        .unwrap()
        .findings;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].verdict, Verdict::Intermittent { seen: 3 });
    }

    /// Runs with `CI`, the clock and the username all on offer, and returns the causes.
    fn anywhere(script: impl Fn(&Factors) -> bool + Sync) -> Verdict {
        let all = (0..6).map(p).chain([Factor::Env("CI".into()), Factor::Later, alex()]).collect();
        let runner = FakeRunner { script: |on: &Factors, _| done(0, script(on)), counts: Mutex::default() };
        let mut found = investigate(&runner, &Project::Folder(".".into()), &all, &Secrets::from_seed(1, 0)).unwrap();
        assert_eq!((found.findings.len(), &found.untested), (1, &None));
        found.findings.remove(0).verdict
    }

    fn alex() -> Factor {
        Factor::User("alex".into())
    }

    fn causes<const N: usize>(verdict: Verdict) -> [Factors; N] {
        let Verdict::Proven { mut causes } = verdict else { panic!("{verdict:?}") };
        causes.sort();
        causes.try_into().unwrap()
    }

    #[test]
    fn the_date_and_the_username_are_told_apart() {
        let later = |on: &Factors| on.contains(&Factor::Later);
        let user = |on: &Factors| on.contains(&alex());
        let p1 = |on: &Factors| on.contains(&p(1));
        let not_alex = Factor::UserNot("alex".into());
        assert_eq!(causes(anywhere(p1)), [Factors::from([p(1)])]);
        assert_eq!(causes(anywhere(|on| p1(on) && later(on))), [Factors::from([p(1), Factor::Later])]);
        assert_eq!(causes(anywhere(|on| p1(on) && user(on))), [Factors::from([p(1), alex()])]);
        assert_eq!(causes(anywhere(|on| p1(on) && later(on) && user(on))), [Factors::from([p(1), Factor::Later, alex()])]);
        assert_eq!(causes(anywhere(|on| p1(on) && !later(on))), [Factors::from([p(1), Factor::NotLater])]);
        assert_eq!(causes(anywhere(|on| p1(on) && !user(on))), [Factors::from([p(1), not_alex.clone()])]);
        assert_eq!(causes(anywhere(|on| p1(on) && !user(on) && !later(on))), [Factors::from([p(1), Factor::NotLater, not_alex])]);
        // Either is enough, so there are two answers.
        let either = causes(anywhere(|on| p1(on) && (later(on) || user(on))));
        assert_eq!(either, [Factors::from([p(1), Factor::Later]), Factors::from([p(1), alex()])]);
    }

    #[test]
    fn a_second_cause_that_waits_for_a_date_is_not_hidden_by_the_first() {
        let found = causes(anywhere(|on| on.contains(&p(1)) || (on.contains(&p(4)) && on.contains(&Factor::Later))));
        assert_eq!(found, [Factors::from([p(1)]), Factors::from([p(4), Factor::Later])]);
    }

    #[test]
    fn a_partner_needed_only_later_is_found() {
        let found = causes(anywhere(|on| on.contains(&p(1)) && (!on.contains(&Factor::Later) || on.contains(&p(2)))));
        assert_eq!(found, [Factors::from([p(1), p(2), Factor::Later]), Factors::from([p(1), Factor::NotLater])]);
    }

    #[test]
    fn conditions_that_cannot_be_expressed_name_no_cause() {
        let verdict = anywhere(|on| on.contains(&p(1)) && !(on.contains(&Factor::Later) && on.contains(&alex())));
        assert!(matches!(verdict, Verdict::Inconclusive { .. }), "{verdict:?}");
    }

    #[test]
    fn an_install_that_breaks_later_is_still_tested_today() {
        let all = (0..3).map(p).chain([Factor::Later, alex()]).collect();
        let script = |on: &Factors, _| if on.contains(&Factor::Later) && on.len() > 2 { done(1, true) } else { done(0, on.contains(&p(1))) };
        let runner = FakeRunner { script, counts: Mutex::default() };
        let found = investigate(&runner, &Project::Folder(".".into()), &all, &Secrets::from_seed(1, 0)).unwrap();
        assert_eq!(found.findings[0].verdict, Verdict::Proven { causes: vec![Factors::from([p(1)])] });
        assert_eq!(found.places, [Factors::new()]);
        // Word for word, as accepted baselines hold it.
        assert_eq!(
            found.untested.unwrap(),
            "with a clock five years ahead, the username alex, this project fails before anything is changed, so a missing behaviour \
             would prove nothing. A script may need a real download. Seen, but not explained: Connect(\"x.test\")"
        );
    }

    fn numbered(n: &str) -> RunSpec {
        RunSpec {
            stage: Stage::Baseline,
            project: Project::Folder(".".into()),
            all: Factors::new(),
            enabled: Factors::from([Factor::Package(n.into())]),
            secrets: Secrets::from_seed(1, 0),
        }
    }

    #[test]
    fn a_run_that_cannot_start_stops_the_rest() {
        struct Broken(AtomicUsize);
        impl Runner for Broken {
            fn run(&self, _: &RunSpec) -> anyhow::Result<RunResult> {
                self.0.fetch_add(1, Ordering::SeqCst);
                bail!("docker went away")
            }
        }
        let broken = Broken(AtomicUsize::new(0));
        assert!(run_all(&broken, &vec![numbered("1"); 50]).is_err());
        assert!(broken.0.into_inner() <= MAX_PARALLEL);
    }

    #[test]
    fn a_partner_needed_only_in_ci_is_found() {
        // Alone outside CI, but only with p2 in CI.
        let Verdict::Proven { mut causes } = with_ci(|on, ci, _| on.contains(&p(1)) && (!ci || on.contains(&p(2)))) else {
            panic!("not proven");
        };
        causes.sort();
        let expected = [Factors::from([p(1), p(2), Factor::Env("CI".into())]), Factors::from([p(1), Factor::EnvUnset("CI".into())])];
        assert_eq!(causes, expected);
    }

    #[test]
    fn a_cause_the_search_missed_in_ci_is_not_cleared() {
        // The search tries each set once, and p2 stays quiet that one time.
        let verdict = with_ci(|on, ci, nth| ci && (on.contains(&p(1)) || (on.contains(&p(2)) && nth > 0)));
        assert!(matches!(verdict, Verdict::Inconclusive { .. }), "{verdict:?}");
    }

    #[test]
    fn behaviour_of_ci_itself_is_never_proven() {
        let verdict = with_ci(|_, ci, _| ci);
        assert_eq!(verdict, Verdict::Inconclusive { reason: "it also happens with every package switched off".into() });
    }

    #[test]
    fn names_that_change_every_run_still_have_a_cause() {
        let runs = AtomicUsize::new(0);
        let random = |on: &Factors, _| {
            let n = runs.fetch_add(1, Ordering::SeqCst);
            let mut result = done(0, on.contains(&p(1)));
            if on.contains(&p(3)) {
                result.behaviours.insert(Behaviour::Connect(format!("r{n}.evil.test")));
            }
            result
        };
        let findings = check(random).unwrap();
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert_eq!(findings[0].behaviour, Behaviour::Connect("*.evil.test".into()));
        assert_eq!(findings[0].verdict, Verdict::Proven { causes: vec![Factors::from([p(3)])] });
    }

    #[test]
    fn a_package_that_loads_a_changed_file_is_marked() {
        let shared = "/work/node_modules/lib/index.js";
        let run = |on: &Factors, _| {
            let mut result = done(0, on.contains(&p(1)) && on.contains(&p(2)));
            if on.contains(&p(1)) {
                result.behaviours.insert(Behaviour::Tamper(shared.into()));
            }
            if on.contains(&p(2)) {
                result.behaviours.insert(Behaviour::Read(shared.into()));
            }
            result
        };
        let findings = check(run).unwrap();
        let contacted = findings.iter().find(|f| f.behaviour == contact()).unwrap();
        assert_eq!(contacted.rewritten, BTreeSet::from(["p2".to_owned()]));
    }

    #[test]
    fn long_lists_are_cut_short() {
        let set = |n| (0..n).map(p).collect();
        assert_eq!(describe(&set(4)), "p0, p1, p2, p3");
        assert_eq!(describe(&set(6)), "p0, p1, p2, 3 more");
    }

    #[test]
    fn runs_in_order_and_at_most_four_at_once() {
        struct Busy(AtomicUsize, AtomicUsize);
        impl Runner for Busy {
            fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
                let now = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                self.1.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(20));
                self.0.fetch_sub(1, Ordering::SeqCst);
                let Some(Factor::Package(n)) = spec.enabled.first() else { bail!("no number") };
                Ok(done(n.parse()?, false))
            }
        }
        let specs: Vec<_> = (0..10)
            .map(|n| numbered(&n.to_string()))
            .collect();
        let busy = Busy(AtomicUsize::new(0), AtomicUsize::new(0));
        let codes: Vec<_> = run_all(&busy, &specs).unwrap().iter().map(|r| r.exit_code.unwrap()).collect();
        assert_eq!(codes, (0..10).collect::<Vec<_>>());
        assert_eq!(busy.1.into_inner(), 4);
    }
}
