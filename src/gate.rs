//! Runs scenarios with known answers and scores what the engine concluded.

use crate::{
    influence::{Influence, TOKEN_A, test_influence},
    model::{Behaviour, Factor, Factors, RunResult, RunSpec, Runner},
    verdict::{Finding, Verdict, investigate},
};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::Mutex,
    time::Instant,
};

/// The known answer. Only `env` may reach the engine.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub env: Vec<String>,
    pub findings: Vec<ExpectedFinding>,
    pub influence: BTreeMap<String, ExpectedInfluence>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedFinding {
    pub behaviour: Behaviour,
    pub causes: Vec<Factors>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum ExpectedInfluence {
    Influences,
    NotObserved,
    Inconclusive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Score {
    pub correct: bool,
    pub false_accusations: usize,
}

impl ExpectedInfluence {
    fn matches(self, found: Influence) -> bool {
        matches!(
            (self, found),
            (Self::Influences, Influence::Influences { .. })
                | (Self::NotObserved, Influence::NotObserved)
                | (Self::Inconclusive, Influence::Inconclusive)
        )
    }
}

pub fn score(expected: &Expected, findings: &[Finding], influence: &BTreeMap<String, Influence>) -> Score {
    let answers: BTreeMap<&Behaviour, BTreeSet<&Factors>> =
        expected.findings.iter().map(|f| (&f.behaviour, f.causes.iter().collect())).collect();
    let mut all_match = findings.len() == answers.len();
    let mut false_accusations = 0;
    for finding in findings {
        let answer = answers.get(&finding.behaviour);
        let Verdict::Proven { causes } = &finding.verdict else {
            all_match = false;
            continue;
        };
        all_match &= answer.is_some_and(|answer| *answer == causes.iter().collect());
        let guilty: BTreeSet<&Factor> = answer.into_iter().flatten().copied().flatten().collect();
        let named: BTreeSet<&Factor> = causes.iter().flatten().collect();
        false_accusations += named.difference(&guilty).count();
    }
    let influence_matches = influence.len() == expected.influence.len()
        && expected.influence.iter().all(|(host, want)| influence.get(host).is_some_and(|got| want.matches(*got)));
    Score { correct: all_match && influence_matches, false_accusations }
}

/// Every package in the project that has an install script.
pub fn scripted_packages(tree: &Path) -> anyhow::Result<Factors> {
    let mut found = Factors::new();
    scan(&tree.join("node_modules"), &mut found)?;
    Ok(found)
}

fn scan(modules: &Path, found: &mut Factors) -> anyhow::Result<()> {
    if !modules.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(modules)? {
        let folder = entry?.path();
        if folder.file_name().is_some_and(|name| name.to_string_lossy().starts_with('@')) {
            scan(&folder, found)?;
            continue;
        }
        let manifest = folder.join("package.json");
        if manifest.is_file() {
            let package: serde_json::Value = serde_json::from_slice(&fs::read(&manifest)?)
                .with_context(|| format!("unreadable {}", manifest.display()))?;
            let runs_on_install =
                ["preinstall", "install", "postinstall"].iter().any(|name| package["scripts"][name].is_string());
            if let (true, Some(name)) = (runs_on_install, package["name"].as_str()) {
                found.insert(Factor::Package(name.into()));
            }
        }
        scan(&folder.join("node_modules"), found)?;
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct Outcome {
    pub id: String,
    pub planted: bool,
    pub score: Score,
    pub findings: Vec<Finding>,
    pub influence: BTreeMap<String, Influence>,
    /// Why the investigation could not finish, if it could not.
    pub error: Option<String>,
    pub experiments: usize,
    pub seconds: f64,
}

/// At least 9 of 10 planted answers, all 3 clean ones, and nobody wrongly accused.
pub fn passes(outcomes: &[Outcome]) -> bool {
    let count = |planted: bool, correct: bool| {
        outcomes.iter().filter(|o| o.planted == planted && (o.score.correct || !correct)).count()
    };
    count(true, false) == 10
        && count(false, false) == 3
        && count(true, true) >= 9
        && count(false, true) == 3
        && outcomes.iter().all(|o| o.score.false_accusations == 0)
}

/// Investigates one scenario and saves every raw result to `log`.
pub fn run_scenario(runner: &dyn Runner, folder: &Path, log: &Path) -> anyhow::Result<Outcome> {
    let id = folder.file_name().context("scenario has no name")?.to_string_lossy().into_owned();
    let answer = folder.join("expected.json");
    let expected: Expected = serde_json::from_slice(&fs::read(&answer).with_context(|| format!("no scenario called {id}"))?)
        .with_context(|| format!("unreadable {}", answer.display()))?;
    let tree = folder.join("tree");
    let mut factors = scripted_packages(&tree)?;
    factors.extend(expected.env.iter().cloned().map(Factor::Env));

    let started = Instant::now();
    let recorder = Recorder { runner, runs: Mutex::default() };
    let (findings, influence, error) = match conclude(&recorder, &tree, &factors) {
        Ok((findings, influence)) => (findings, influence, None),
        Err(error) => (Vec::new(), BTreeMap::new(), Some(format!("{error:#}"))),
    };
    let runs = recorder.runs.into_inner().expect("no run panicked");
    fs::write(log, serde_json::to_vec_pretty(&runs)?)?;

    let mut score = score(&expected, &findings, &influence);
    score.correct &= error.is_none();
    Ok(Outcome {
        id,
        planted: !expected.findings.is_empty(),
        score,
        findings,
        influence,
        error,
        experiments: runs.len(),
        seconds: started.elapsed().as_secs_f64(),
    })
}

type Conclusions = (Vec<Finding>, BTreeMap<String, Influence>);

fn conclude(runner: &dyn Runner, tree: &Path, factors: &Factors) -> anyhow::Result<Conclusions> {
    let findings = investigate(runner, tree, factors, TOKEN_A)?;
    let contacts = findings.iter().any(|f| matches!(f.behaviour, Behaviour::Connect(_)));
    let influence = if contacts { test_influence(runner, tree, factors)? } else { BTreeMap::new() };
    Ok((findings, influence))
}

#[derive(Serialize)]
struct Record {
    enabled: Factors,
    token: String,
    result: RunResult,
}

struct Recorder<'a> {
    runner: &'a dyn Runner,
    runs: Mutex<Vec<Record>>,
}

impl Runner for Recorder<'_> {
    fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
        let result = self.runner.run(spec)?;
        let record = Record { enabled: spec.enabled.clone(), token: spec.token.clone(), result: result.clone() };
        self.runs.lock().expect("no run panicked").push(record);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str]) -> Factors {
        names.iter().map(|n| Factor::Package((*n).into())).collect()
    }

    fn contact() -> Behaviour {
        Behaviour::Connect("x.test".into())
    }

    fn proven(causes: &[&[&str]]) -> Vec<Finding> {
        vec![Finding { behaviour: contact(), verdict: Verdict::Proven { causes: causes.iter().map(|c| set(c)).collect() } }]
    }

    fn scored(findings: &[Finding]) -> Score {
        let expected: Expected = serde_json::from_str(
            r#"{"env":[],"findings":[{"behaviour":{"Connect":"x.test"},"causes":[[{"Package":"a"}],[{"Package":"b"}]]}],
                "influence":{"x.test":"Influences"}}"#,
        )
        .unwrap();
        let influence = BTreeMap::from([("x.test".into(), Influence::Influences { token_found: true })]);
        score(&expected, findings, &influence)
    }

    #[test]
    fn exact_match_in_any_order_is_correct() {
        assert_eq!(scored(&proven(&[&["b"], &["a"]])), Score { correct: true, false_accusations: 0 });
    }

    #[test]
    fn missing_alternative_is_wrong_but_accuses_nobody() {
        assert_eq!(scored(&proven(&[&["a"]])), Score { correct: false, false_accusations: 0 });
    }

    #[test]
    fn extra_package_is_a_false_accusation() {
        assert_eq!(scored(&proven(&[&["a", "innocent"], &["b"]])), Score { correct: false, false_accusations: 1 });
    }

    #[test]
    fn unexpected_behaviour_accuses_everyone_named() {
        let mut findings = proven(&[&["a"], &["b"]]);
        findings.push(Finding {
            behaviour: Behaviour::Connect("other.test".into()),
            verdict: Verdict::Proven { causes: vec![set(&["a", "b"])] },
        });
        assert_eq!(scored(&findings), Score { correct: false, false_accusations: 2 });
    }

    #[test]
    fn inconclusive_is_wrong_but_accuses_nobody() {
        let findings = [Finding { behaviour: contact(), verdict: Verdict::Inconclusive { reason: "x".into() } }];
        assert_eq!(scored(&findings), Score { correct: false, false_accusations: 0 });
        assert_eq!(scored(&[]), Score { correct: false, false_accusations: 0 });
    }

    #[test]
    fn influence_must_match_for_every_host() {
        let expected = Expected { influence: BTreeMap::from([("x.test".into(), ExpectedInfluence::NotObserved)]), ..Default::default() };
        let judged = |influence| score(&expected, &[], &BTreeMap::from([("x.test".into(), influence)])).correct;
        assert!(judged(Influence::NotObserved));
        assert!(!judged(Influence::Influences { token_found: false }));
        assert!(!judged(Influence::Inconclusive));
        assert!(!score(&expected, &[], &BTreeMap::new()).correct);
    }

    #[test]
    fn finds_nested_and_scoped_packages_with_install_scripts() {
        let folder = tempfile::tempdir().unwrap();
        for (path, scripts) in [
            ("a", r#"{"postinstall":"x"}"#),
            ("a/node_modules/deep", r#"{"preinstall":"x"}"#),
            ("@scope/b", r#"{"install":"x"}"#),
            ("quiet", r#"{"test":"x"}"#),
        ] {
            let package = folder.path().join("node_modules").join(path);
            fs::create_dir_all(&package).unwrap();
            fs::write(package.join("package.json"), format!(r#"{{"name":"{}","scripts":{scripts}}}"#, path.rsplit("node_modules/").next().unwrap())).unwrap();
        }
        assert_eq!(scripted_packages(folder.path()).unwrap(), set(&["a", "deep", "@scope/b"]));
    }

    #[test]
    fn gate_needs_nine_planted_all_clean_and_no_accusations() {
        let outcomes = |planted_wrong: usize, clean_wrong: usize, false_accusations| -> Vec<Outcome> {
            (0..13)
                .map(|n| {
                    let planted = n < 10;
                    let correct = if planted { n >= planted_wrong } else { n - 10 >= clean_wrong };
                    Outcome {
                        id: n.to_string(),
                        planted,
                        score: Score { correct, false_accusations: if n == 0 { false_accusations } else { 0 } },
                        findings: vec![],
                        influence: BTreeMap::new(),
                        error: None,
                        experiments: 0,
                        seconds: 0.0,
                    }
                })
                .collect()
        };
        assert!(passes(&outcomes(0, 0, 0)));
        assert!(passes(&outcomes(1, 0, 0)));
        assert!(!passes(&outcomes(2, 0, 0)));
        assert!(!passes(&outcomes(0, 1, 0)));
        assert!(!passes(&outcomes(1, 0, 1)));
        assert!(!passes(&outcomes(0, 0, 0)[..12]));
    }
}
