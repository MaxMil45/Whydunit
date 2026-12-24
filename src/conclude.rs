//! Runs a whole investigation: what happened, what caused it, and what it did with secrets.

use crate::{
    influence::{Influence, judge, swap},
    model::{Behaviour, Factors, Project, RunResult, RunSpec, Runner, Stage},
    secrets::Secrets,
    verdict::{Finding, Investigation, Verdict, investigate, packages_in, run_enabled},
};
use serde::Serialize;
use std::{collections::BTreeMap, sync::Mutex};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Conclusions {
    pub findings: Vec<Finding>,
    /// Whether secrets affect what is sent to each host, with every package on.
    pub influence: BTreeMap<String, Influence>,
    /// The same for each cause on its own, where a host has several.
    pub by_cause: BTreeMap<String, Vec<CauseInfluence>>,
    /// Why the clock and username could not be changed, if they could not.
    pub untested: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CauseInfluence {
    pub cause: Factors,
    pub influence: Influence,
}

/// Fills in `conclusions` as it goes, so that a late failure does not lose earlier work.
pub fn conclude(runner: &dyn Runner, project: &Project, factors: &Factors, pair: &[Secrets; 2], conclusions: &mut Conclusions) -> anyhow::Result<()> {
    let Investigation { findings, places, untested } = investigate(runner, project, factors, &pair[0])?;
    conclusions.findings = findings;
    conclusions.untested = untested;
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
    let mut in_every_place = |host: &str, enabled: &Factors, places: &[Factors]| -> anyhow::Result<Option<Influence>> {
        let mut strongest: Option<Influence> = None;
        for place in places {
            if let Some(found) = influence_of(host, enabled | place)? {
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
    Ok(())
}

/// Everything needed to check one experiment by hand.
#[derive(Serialize)]
pub struct Record {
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
            Record { stage: spec.stage, enabled: spec.enabled.clone(), secrets: spec.secrets.clone(), result: result.clone() };
        self.runs.lock().expect("no run panicked").push(record);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::Factor, secrets::FILES};
    use std::{
        collections::BTreeSet,
        sync::atomic::{AtomicUsize, Ordering},
    };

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

    #[test]
    fn a_quiet_project_needs_no_secret_test() {
        let found = concluded(&[p("a")], |_, _| vec![]);
        assert_eq!(found, Conclusions::default());
    }
}
