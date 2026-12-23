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
    let seen_plain = plain.as_deref().map(count_seen).unwrap_or_default();
    let behaviours: BTreeSet<Behaviour> = seen_all.keys().chain(seen_plain.keys()).cloned().collect();

    // One search run can answer for several behaviours, but never confirms any.
    let mut searched = BTreeMap::from([(all.clone(), baseline[0].clone())]);
    if let Some(runs) = &plain {
        searched.insert(packages.clone(), runs[0].clone());
    }
    let mut findings = Vec::new();
    for behaviour in behaviours {
        let n_all = seen_all.get(&behaviour).copied().unwrap_or(0);
        let n_plain = seen_plain.get(&behaviour).copied().unwrap_or(0);
        let verdict = if usize::from(n_all) == REPEATS {
            let causes = cause_sets(all, &mut |set| {
                if !searched.contains_key(set) {
                    searched.insert(set.clone(), runner.run(&lab.spec(set))?);
                }
                let run = &searched[set];
                Ok(run.completed && run.behaviours.contains(&behaviour))
            })?;
            lab.confirm(&behaviour, all, causes, exit_code)?
        } else if n_all == 0 && usize::from(n_plain) == REPEATS {
            let pkg_causes = cause_sets(&packages, &mut |set| {
                if !searched.contains_key(set) {
                    searched.insert(set.clone(), runner.run(&lab.spec(set))?);
                }
                let run = &searched[set];
                Ok(run.completed && run.behaviours.contains(&behaviour))
            })?;
            let mut causes = Vec::with_capacity(pkg_causes.len());
            for mut cause in pkg_causes {
                for env in &envs {
                    let mut with_env = cause.clone();
                    with_env.insert(Factor::Env(env.clone()));
                    if !searched.contains_key(&with_env) {
                        searched.insert(with_env.clone(), runner.run(&lab.spec(&with_env))?);
                    }
                    let run = &searched[&with_env];
                    if run.completed && !run.behaviours.contains(&behaviour) {
                        cause.insert(Factor::EnvUnset(env.clone()));
                    }
                }
                causes.push(cause);
            }
            lab.confirm(&behaviour, &packages, causes, exit_code)?
        } else if usize::from(n_plain) == REPEATS {
            Verdict::Inconclusive {
                reason: format!("with {} set, it was seen in {n_all}/{REPEATS} runs", envs.join(", ")),
            }
        } else {
            Verdict::Intermittent { seen: n_all.max(n_plain) }
        };
        findings.push(Finding { behaviour, verdict });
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
        base: &Factors,
        causes: Vec<Factors>,
        exit_code: Option<i32>,
    ) -> anyhow::Result<Verdict> {
        let mut without_any = base.clone();
        for cause in &causes {
            without_any.retain(|factor| !cause.contains(factor));
            let active = run_enabled(cause);
            if let Some(reason) = self.expect(behaviour, &active, true, exit_code)? {
                return Ok(Verdict::Inconclusive { reason });
            }
            for member in cause {
                let mut rest = active.clone();
                match member {
                    Factor::Package(_) | Factor::Env(_) => {
                        rest.remove(member);
                    }
                    // Removing an "unset" condition means setting that variable on.
                    Factor::EnvUnset(name) => {
                        rest.insert(Factor::Env(name.clone()));
                    }
                }
                if let Some(reason) = self.expect(behaviour, &rest, false, exit_code)? {
                    return Ok(Verdict::Inconclusive { reason });
                }
            }
        }
        if let Some(reason) = self.expect(behaviour, &without_any, false, exit_code)? {
            return Ok(Verdict::Inconclusive { reason });
        }
        Ok(Verdict::Proven { causes })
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
    fn noise_floor_is_subtracted() {
        assert!(check(|_, _| done(0, true)).unwrap().is_empty());
        // Even when the noise shows up in only one of the quiet runs.
        assert!(check(|on, nth| done(0, !on.is_empty() || nth == 2)).unwrap().is_empty());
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
