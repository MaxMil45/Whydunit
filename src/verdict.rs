//! Turns repeated experiments into verdicts that say only what was shown.

use crate::{
    model::{Behaviour, Factor, Factors, Project, RunResult, RunSpec, Runner},
    policy::is_reportable,
    search::cause_sets,
};
use anyhow::bail;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

pub const REPEATS: usize = 5;
const MAX_PARALLEL: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Verdict {
    Proven { causes: Vec<Factors> },
    /// Seen in this many of the five baseline runs.
    Intermittent { seen: u8 },
    Inconclusive { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub behaviour: Behaviour,
    pub verdict: Verdict,
    /// Packages in a cause whose own files were changed by the rest of that cause.
    pub rewritten: BTreeSet<String>,
}

/// Runs every experiment, a few at a time, and returns results in order.
pub fn run_all(runner: &dyn Runner, specs: &[RunSpec]) -> anyhow::Result<Vec<RunResult>> {
    let next = AtomicUsize::new(0);
    let results: Vec<OnceLock<_>> = specs.iter().map(|_| OnceLock::new()).collect();
    thread::scope(|scope| {
        for _ in 0..MAX_PARALLEL.min(specs.len()) {
            scope.spawn(|| {
                while let Some((spec, slot)) = {
                    let at = next.fetch_add(1, Ordering::Relaxed);
                    specs.get(at).zip(results.get(at))
                } {
                    let _ = slot.set(runner.run(spec));
                }
            });
        }
    });
    results.into_iter().map(|slot| slot.into_inner().expect("every experiment ran")).collect()
}

pub fn investigate(runner: &dyn Runner, project: &Project, all: &Factors, token: &str) -> anyhow::Result<Vec<Finding>> {
    let mut lab = Lab { runner, project, all, token, confirmations: BTreeMap::new() };
    let packages: Factors = all.iter().filter(|f| matches!(f, Factor::Package(_))).cloned().collect();
    let envs: Vec<String> = all
        .iter()
        .filter_map(|f| match f {
            Factor::Env(name) => Some(name.clone()),
            Factor::Package(_) | Factor::EnvUnset(_) => None,
        })
        .collect();

    let baseline = lab.repeat(all)?;
    let exit_code = check_baseline(&baseline)?;
    let plain = if envs.is_empty() {
        None
    } else {
        let runs = lab.repeat(&packages)?;
        check_baseline(&runs)?;
        Some(runs)
    };
    let quiet = lab.repeat(&Factors::new())?;
    if quiet.iter().any(|run| !run.completed) {
        bail!("the project did not finish with every factor switched off");
    }
    let noise: BTreeSet<_> = quiet.into_iter().flat_map(|run| run.behaviours).collect();

    let count_seen = |runs: &[RunResult]| -> BTreeMap<Behaviour, u8> {
        let mut counts = BTreeMap::new();
        for behaviour in runs.iter().flat_map(|run| &run.behaviours) {
            if is_reportable(behaviour) && !noise.contains(behaviour) {
                *counts.entry(behaviour.clone()).or_default() += 1;
            }
        }
        counts
    };
    let seen_all = count_seen(&baseline);
    let seen_plain = plain.as_deref().map(count_seen);
    let behaviours: BTreeSet<&Behaviour> = seen_all.keys().chain(seen_plain.iter().flat_map(BTreeMap::keys)).collect();

    // Nothing switchable explains these, so say that they happened and blame nobody.
    let mut findings: Vec<Finding> = noise
        .iter()
        .filter(|behaviour| is_reportable(behaviour))
        .map(|behaviour| Finding {
            behaviour: behaviour.clone(),
            verdict: Verdict::Inconclusive { reason: "it also happens with every package switched off".into() },
            rewritten: BTreeSet::new(),
        })
        .collect();

    // One search run can answer for several behaviours, but never confirms any.
    let mut searched = BTreeMap::from([(all.clone(), baseline[0].clone())]);
    if let Some(runs) = &plain {
        searched.insert(packages.clone(), runs[0].clone());
    }
    for behaviour in behaviours {
        let count = |seen: &BTreeMap<Behaviour, u8>| seen.get(behaviour).copied().unwrap_or(0);
        let (n_all, n_plain) = (count(&seen_all), seen_plain.as_ref().map(count));
        let counts = [Some(n_all), n_plain];
        let always = |n: u8| usize::from(n) == REPEATS;
        let finding = |verdict| Finding { behaviour: behaviour.clone(), verdict, rewritten: BTreeSet::new() };
        if !counts.into_iter().flatten().any(always) {
            findings.push(finding(Verdict::Intermittent { seen: n_all.max(n_plain.unwrap_or(0)) }));
            continue;
        }
        if counts.into_iter().flatten().any(|n| n != 0 && !always(n)) {
            let (n_plain, envs) = (n_plain.unwrap_or(0), envs.join(", "));
            findings.push(finding(Verdict::Inconclusive {
                reason: format!("it was seen in {n_all}/{REPEATS} runs with {envs} set, and {n_plain}/{REPEATS} without"),
            }));
            continue;
        }

        let mut present = |set: &Factors| {
            if !searched.contains_key(set) {
                searched.insert(set.clone(), runner.run(&lab.spec(set))?);
            }
            let run = &searched[set];
            Ok(run.completed && run.behaviours.contains(behaviour))
        };
        // One package can hide behind another that does the same thing, so search
        // every environment in which the behaviour was seen.
        let mut starts = Vec::new();
        if always(n_all) {
            starts.push(all);
        }
        if n_plain.is_some_and(always) {
            starts.push(&packages);
        }
        let Some(mut causes) = cause_sets(&starts, &mut present)? else {
            findings.push(finding(Verdict::Inconclusive { reason: "there are too many separate causes to list them all".into() }));
            continue;
        };
        for cause in &mut causes {
            for env in &envs {
                let mut with_env = cause.clone();
                if with_env.insert(Factor::Env(env.clone())) && !present(&with_env)? {
                    cause.insert(Factor::EnvUnset(env.clone()));
                }
            }
        }
        let verdict = lab.confirm(behaviour, &starts, causes, exit_code)?;
        let rewritten = lab.rewritten(&verdict);
        findings.push(Finding { behaviour: behaviour.clone(), verdict, rewritten });
    }
    Ok(findings)
}

fn check_baseline(runs: &[RunResult]) -> anyhow::Result<Option<i32>> {
    let exit_code = runs[0].exit_code;
    if runs.iter().any(|run| !run.completed || run.exit_code != exit_code) {
        bail!("this project has no stable baseline: identical runs finished differently");
    }
    if exit_code != Some(0) {
        let seen: BTreeSet<_> =
            runs.iter().flat_map(|run| &run.behaviours).filter(|b| is_reportable(b)).map(|b| format!("{b:?}")).collect();
        let seen = if seen.is_empty() { "nothing reportable".into() } else { seen.into_iter().collect::<Vec<_>>().join(", ") };
        bail!(
            "this project fails before anything is changed, so a missing behaviour would prove nothing. \
             A script may need a real download, which the fake internet cannot supply; try --allow-downloads. Seen, but not explained: {seen}"
        );
    }
    Ok(exit_code)
}

struct Lab<'a> {
    runner: &'a dyn Runner,
    project: &'a Project,
    all: &'a Factors,
    token: &'a str,
    confirmations: BTreeMap<Factors, Vec<RunResult>>,
}

impl Lab<'_> {
    fn spec(&self, enabled: &Factors) -> RunSpec {
        RunSpec {
            project: self.project.clone(),
            all: self.all.clone(),
            enabled: enabled.clone(),
            token: self.token.to_owned(),
        }
    }

    fn repeat(&self, enabled: &Factors) -> anyhow::Result<Vec<RunResult>> {
        run_all(self.runner, &vec![self.spec(enabled); REPEATS])
    }

    fn confirm(
        &mut self,
        behaviour: &Behaviour,
        starts: &[&Factors],
        causes: Vec<Factors>,
        exit_code: Option<i32>,
    ) -> anyhow::Result<Verdict> {
        for cause in &causes {
            let active = run_enabled(cause);
            if let Some(reason) = self.expect(behaviour, &active, true, exit_code)? {
                return Ok(Verdict::Inconclusive { reason });
            }
            for member in cause {
                if let Some(reason) = self.expect(behaviour, &without(cause, member), false, exit_code)? {
                    return Ok(Verdict::Inconclusive { reason });
                }
            }
        }
        for start in starts {
            let mut without_any = (*start).clone();
            without_any.retain(|factor| !causes.iter().any(|cause| cause.contains(factor)));
            if let Some(reason) = self.expect(behaviour, &without_any, false, exit_code)? {
                return Ok(Verdict::Inconclusive { reason });
            }
        }
        Ok(Verdict::Proven { causes })
    }

    /// Finds cause members that only did what another member's changes told them to.
    fn rewritten(&self, verdict: &Verdict) -> BTreeSet<String> {
        let Verdict::Proven { causes } = verdict else { return BTreeSet::new() };
        let mut found = BTreeSet::new();
        for cause in causes {
            for member in cause {
                let Factor::Package(location) = member else { continue };
                let folder = format!("/work/node_modules/{location}/");
                // With its own scripts off, any change to its files came from elsewhere.
                let changed = self.confirmations.get(&without(cause, member)).is_some_and(|runs| {
                    runs.iter().all(|run| {
                        run.behaviours.iter().any(|behaviour| match behaviour {
                            Behaviour::Write(path) | Behaviour::Delete(path) => {
                                path.strip_prefix(&folder).is_some_and(|rest| !rest.starts_with("node_modules/"))
                            }
                            _ => false,
                        })
                    })
                });
                if changed {
                    found.insert(location.clone());
                }
            }
        }
        found
    }

    /// Returns why the prediction failed, or `None` if all five fresh runs agreed.
    fn expect(
        &mut self,
        behaviour: &Behaviour,
        enabled: &Factors,
        present: bool,
        exit_code: Option<i32>,
    ) -> anyhow::Result<Option<String>> {
        if !self.confirmations.contains_key(enabled) {
            let runs = self.repeat(enabled)?;
            self.confirmations.insert(enabled.clone(), runs);
        }
        let runs = &self.confirmations[enabled];
        let set = if enabled.is_empty() { "everything switched off".into() } else { format!("only {} enabled", describe(enabled)) };
        // A run that broke proves nothing by staying silent.
        if runs.iter().any(|run| !run.completed || (!present && run.exit_code != exit_code)) {
            return Ok(Some(format!("with {set}, the install did not finish normally")));
        }
        let seen = runs.iter().filter(|run| run.behaviours.contains(behaviour)).count();
        let expected = if present { REPEATS } else { 0 };
        Ok((seen != expected)
            .then(|| format!("with {set}, it was seen in {seen}/{REPEATS} runs, not {expected}/{REPEATS}")))
    }
}

/// What to switch on to test a cause with one member missing.
fn without(cause: &Factors, member: &Factor) -> Factors {
    let mut rest = run_enabled(cause);
    match member {
        Factor::Package(_) | Factor::Env(_) => {
            rest.remove(member);
        }
        // Removing an "unset" condition means setting that variable.
        Factor::EnvUnset(name) => {
            rest.insert(Factor::Env(name.clone()));
        }
    }
    rest
}

fn run_enabled(cause: &Factors) -> Factors {
    cause.iter().filter(|f| !matches!(f, Factor::EnvUnset(_))).cloned().collect()
}

fn describe(factors: &Factors) -> String {
    let names: Vec<_> = factors
        .iter()
        .map(|factor| match factor {
            Factor::Package(name) | Factor::Env(name) | Factor::EnvUnset(name) => name.as_str(),
        })
        .collect();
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
        investigate(&FakeRunner { script, counts: Mutex::default() }, &Project::Folder(".".into()), &all, "T")
    }

    fn verdict(script: impl Fn(&Factors, usize) -> RunResult + Sync) -> Verdict {
        let mut findings = check(script).unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].behaviour, contact());
        findings.remove(0).verdict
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
        let findings = investigate(&runner, &Project::Folder(".".into()), &all, "T").unwrap();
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
        assert!(error.to_string().contains("fails before anything is changed"), "{error}");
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
            "T",
        )
        .unwrap();
        assert_eq!(ci_only.len(), 1);
        assert_eq!(ci_only[0].verdict, Verdict::Proven { causes: vec![Factors::from([p(2), ci.clone()])] });

        let non_ci = investigate(
            &FakeRunner { script: |on: &Factors, _| done(0, on.contains(&p(4)) && !on.contains(&ci)), counts: Mutex::default() },
            &Project::Folder(".".into()),
            &all,
            "T",
        )
        .unwrap();
        assert_eq!(non_ci.len(), 1);
        assert_eq!(non_ci[0].verdict, Verdict::Proven { causes: vec![Factors::from([p(4), Factor::EnvUnset("CI".into())])] });

        let always = investigate(
            &FakeRunner { script: |on: &Factors, _| done(0, on.contains(&p(1))), counts: Mutex::default() },
            &Project::Folder(".".into()),
            &all,
            "T",
        )
        .unwrap();
        assert_eq!(always.len(), 1);
        assert_eq!(always[0].verdict, Verdict::Proven { causes: vec![Factors::from([p(1)])] });
    }

    fn with_ci(script: impl Fn(&Factors, bool, usize) -> bool + Sync) -> Verdict {
        let ci = Factor::Env("CI".into());
        let all = (0..6).map(p).chain([ci.clone()]).collect();
        let script = |on: &Factors, nth| done(0, script(on, on.contains(&ci), nth));
        let runner = FakeRunner { script, counts: Mutex::default() };
        investigate(&runner, &Project::Folder(".".into()), &all, "T").unwrap().remove(0).verdict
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
            "T",
        )
        .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].verdict, Verdict::Intermittent { seen: 3 });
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
                Ok(done(spec.token.parse()?, false))
            }
        }
        let specs: Vec<_> = (0..10)
            .map(|n| RunSpec { project: Project::Folder(".".into()), all: Factors::new(), enabled: Factors::new(), token: n.to_string() })
            .collect();
        let busy = Busy(AtomicUsize::new(0), AtomicUsize::new(0));
        let codes: Vec<_> = run_all(&busy, &specs).unwrap().iter().map(|r| r.exit_code.unwrap()).collect();
        assert_eq!(codes, (0..10).collect::<Vec<_>>());
        assert_eq!(busy.1.into_inner(), 4);
    }
}
