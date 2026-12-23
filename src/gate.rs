//! Runs scenarios with known answers and scores what the engine concluded.

use crate::{
    influence::{Influence, TOKEN_A, test_influence},
    model::{Behaviour, Factor, Factors, Project, RunResult, RunSpec, Runner},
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

/// Offered in every scenario, so that offering one is not a hint.
pub const ENVIRONMENT: [&str; 1] = ["CI"];

/// The known answer, which is never shown to the engine.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub findings: Vec<ExpectedFinding>,
    pub influence: BTreeMap<String, ExpectedInfluence>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedFinding {
    pub behaviour: Behaviour,
    /// Empty when the honest answer is that no cause can be shown.
    pub causes: Vec<Factors>,
    #[serde(default)]
    pub rewritten: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum ExpectedInfluence {
    TokenFound,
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
            (Self::TokenFound, Influence::Influences { token_found: true })
                | (Self::NotObserved, Influence::NotObserved)
                | (Self::Inconclusive, Influence::Inconclusive)
        )
    }
}

pub fn score(expected: &Expected, findings: &[Finding], influence: &BTreeMap<String, Influence>) -> Score {
    let answers: BTreeMap<&Behaviour, BTreeSet<&Factors>> =
        expected.findings.iter().map(|f| (&f.behaviour, f.causes.iter().collect())).collect();
    let rewritten = |b: &Behaviour| expected.findings.iter().find(|f| f.behaviour == *b).map(|f| &f.rewritten);
    let mut all_match = findings.len() == answers.len()
        && findings.iter().all(|f| rewritten(&f.behaviour).is_some_and(|names| *names == f.rewritten));
    let mut false_accusations = 0;
    for finding in findings {
        let answer = answers.get(&finding.behaviour);
        let Verdict::Proven { causes } = &finding.verdict else {
            let unsure = matches!(finding.verdict, Verdict::Inconclusive { .. });
            all_match &= unsure && answer.is_some_and(BTreeSet::is_empty);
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

/// Every package in the project that runs code when installed.
pub fn scripted_packages(tree: &Path) -> anyhow::Result<Factors> {
    let mut found = Factors::new();
    scan(&tree.join("node_modules"), "", &mut found)?;
    Ok(found)
}

/// `prefix` is the install path of `modules` below the top `node_modules`.
fn scan(modules: &Path, prefix: &str, found: &mut Factors) -> anyhow::Result<()> {
    if !modules.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(modules)? {
        let entry = entry?;
        let folder = entry.path();
        let name = entry.file_name().into_string().ok().context("a package folder name is not valid text")?;
        let location = format!("{prefix}{name}");
        if name.starts_with('@') {
            scan(&folder, &format!("{location}/"), found)?;
            continue;
        }
        let manifest = folder.join("package.json");
        if manifest.is_file() {
            let package: serde_json::Value = serde_json::from_slice(&fs::read(&manifest)?)
                .with_context(|| format!("unreadable {}", manifest.display()))?;
            let runs_on_install =
                ["preinstall", "install", "postinstall"].iter().any(|name| package["scripts"][name].is_string());
            // npm builds any package with a binding.gyp, which can run commands too.
            let builds = package["gypfile"] != false && folder.join("binding.gyp").is_file();
            if runs_on_install || builds {
                found.insert(Factor::Package(location.clone()));
            }
        }
        scan(&folder.join("node_modules"), &format!("{location}/node_modules/"), found)?;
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

const PLANTED: usize = 22;
const CLEAN: usize = 3;

/// Every clean answer and all but one planted answer must be right, nobody wrongly
/// accused, and every investigation finished.
pub fn passes(outcomes: &[Outcome]) -> bool {
    let count = |planted: bool, correct: bool| {
        outcomes.iter().filter(|o| o.planted == planted && (o.score.correct || !correct)).count()
    };
    count(true, false) == PLANTED
        && count(false, false) == CLEAN
        && count(true, true) + 1 >= PLANTED
        && count(false, true) == CLEAN
        && outcomes.iter().all(|o| o.score.false_accusations == 0 && o.error.is_none())
}

/// Investigates one scenario and saves every raw result to `log`.
pub fn run_scenario(runner: &dyn Runner, folder: &Path, log: &Path) -> anyhow::Result<Outcome> {
    let id = folder.file_name().context("scenario has no name")?.to_string_lossy().into_owned();
    let answer = folder.join("expected.json");
    let expected: Expected = serde_json::from_slice(&fs::read(&answer).with_context(|| format!("no scenario called {id}"))?)
        .with_context(|| format!("unreadable {}", answer.display()))?;
    let tree = folder.join("tree");
    let mut factors = scripted_packages(&tree)?;
    factors.extend(ENVIRONMENT.iter().map(|name| Factor::Env((*name).into())));

    let started = Instant::now();
    let recorder = Recorder { runner, runs: Mutex::default() };
    let mut findings = Vec::new();
    let mut influence = BTreeMap::new();
    // Findings are kept, and scored, even if a later step fails.
    let error = conclude(&recorder, &Project::Folder(tree), &factors, &mut findings, &mut influence).err().map(|e| format!("{e:#}"));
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

pub fn conclude(
    runner: &dyn Runner,
    project: &Project,
    factors: &Factors,
    findings: &mut Vec<Finding>,
    influence: &mut BTreeMap<String, Influence>,
) -> anyhow::Result<()> {
    *findings = investigate(runner, project, factors, TOKEN_A)?;
    if !findings.iter().any(|f| matches!(f.behaviour, Behaviour::Connect(_))) {
        return Ok(());
    }
    *influence = test_influence(runner, project, factors)?;
    // Code can behave itself on a build server and not elsewhere, so check both.
    let plain: Factors = factors.iter().filter(|f| matches!(f, Factor::Package(_))).cloned().collect();
    if plain != *factors {
        for (host, found) in test_influence(runner, project, &plain)? {
            let known = influence.entry(host).or_insert(found);
            *known = stronger(*known, found);
        }
    }
    Ok(())
}

/// One positive result settles it, and doubt outweighs seeing nothing.
fn stronger(a: Influence, b: Influence) -> Influence {
    let rank = |influence| match influence {
        Influence::Influences { token_found: true } => 3,
        Influence::Influences { token_found: false } => 2,
        Influence::Inconclusive => 1,
        Influence::NotObserved => 0,
    };
    if rank(b) > rank(a) { b } else { a }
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
        vec![Finding { behaviour: contact(), verdict: Verdict::Proven { causes: causes.iter().map(|c| set(c)).collect() }, rewritten: BTreeSet::new() }]
    }

    fn scored(findings: &[Finding]) -> Score {
        let expected: Expected = serde_json::from_str(
            r#"{"findings":[{"behaviour":{"Connect":"x.test"},"causes":[[{"Package":"a"}],[{"Package":"b"}]]}],
                "influence":{"x.test":"TokenFound"}}"#,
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
            rewritten: BTreeSet::new(),
        });
        assert_eq!(scored(&findings), Score { correct: false, false_accusations: 2 });
    }

    #[test]
    fn inconclusive_is_wrong_but_accuses_nobody() {
        let findings = [Finding { behaviour: contact(), verdict: Verdict::Inconclusive { reason: "x".into() }, rewritten: BTreeSet::new() }];
        assert_eq!(scored(&findings), Score { correct: false, false_accusations: 0 });
        assert_eq!(scored(&[]), Score { correct: false, false_accusations: 0 });
    }

    #[test]
    fn some_answers_are_that_no_cause_can_be_shown() {
        let expected = Expected {
            findings: vec![ExpectedFinding { behaviour: contact(), causes: vec![], rewritten: BTreeSet::new() }],
            ..Default::default()
        };
        let unsure = [Finding { behaviour: contact(), verdict: Verdict::Inconclusive { reason: "x".into() }, rewritten: BTreeSet::new() }];
        assert!(score(&expected, &unsure, &BTreeMap::new()).correct);
        assert_eq!(score(&expected, &proven(&[&["a"]]), &BTreeMap::new()), Score { correct: false, false_accusations: 1 });
    }

    #[test]
    fn findings_survive_a_later_error() {
        /// Accuses `p`, then fails as soon as the second token is used.
        struct Breaks;
        impl Runner for Breaks {
            fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
                anyhow::ensure!(spec.token == TOKEN_A, "docker went away");
                Ok(RunResult {
                    completed: true,
                    exit_code: Some(0),
                    behaviours: spec.enabled.contains(&Factor::Package("p".into())).then(contact).into_iter().collect(),
                    ..Default::default()
                })
            }
        }
        let folder = tempfile::tempdir().unwrap();
        let package = folder.path().join("tree/node_modules/p");
        fs::create_dir_all(&package).unwrap();
        fs::write(package.join("package.json"), r#"{"name":"p","scripts":{"install":"x"}}"#).unwrap();
        fs::write(folder.path().join("expected.json"), r#"{"findings":[],"influence":{}}"#).unwrap();
        let outcome = run_scenario(&Breaks, folder.path(), &folder.path().join("log.json")).unwrap();
        assert_eq!(outcome.score, Score { correct: false, false_accusations: 1 });
        assert_eq!(outcome.error.as_deref(), Some("docker went away"));
    }

    #[test]
    fn influence_must_match_for_every_host() {
        let expected = Expected { influence: BTreeMap::from([("x.test".into(), ExpectedInfluence::NotObserved)]), ..Default::default() };
        let judged = |influence| score(&expected, &[], &BTreeMap::from([("x.test".into(), influence)])).correct;
        assert!(judged(Influence::NotObserved));
        assert!(!judged(Influence::Influences { token_found: false }));
        assert!(!judged(Influence::Inconclusive));
        let expected = Expected { influence: BTreeMap::from([("x.test".into(), ExpectedInfluence::TokenFound)]), ..Default::default() };
        let judged = |token_found| {
            score(&expected, &[], &BTreeMap::from([("x.test".into(), Influence::Influences { token_found })])).correct
        };
        assert!(judged(true) && !judged(false));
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
        let native = folder.path().join("node_modules/native");
        let opted_out = folder.path().join("node_modules/opted-out");
        for (package, manifest) in [(&native, "{}"), (&opted_out, r#"{"gypfile":false}"#)] {
            fs::create_dir_all(package).unwrap();
            fs::write(package.join("package.json"), manifest).unwrap();
            fs::write(package.join("binding.gyp"), "{}").unwrap();
        }
        let liar = folder.path().join("node_modules/liar");
        fs::create_dir_all(&liar).unwrap();
        fs::write(liar.join("package.json"), r#"{"name":"a","scripts":{"install":"x"}}"#).unwrap();
        assert_eq!(
            scripted_packages(folder.path()).unwrap(),
            set(&["a", "a/node_modules/deep", "@scope/b", "liar", "native"]),
        );
    }

    #[test]
    fn conclude_tests_secret_influence_for_non_ci_hosts() {
        struct NonCiLeak;
        impl Runner for NonCiLeak {
            fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
                let active = spec.enabled.contains(&Factor::Package("p".into())) && !spec.enabled.contains(&Factor::Env("CI".into()));
                Ok(RunResult {
                    completed: true,
                    exit_code: Some(0),
                    behaviours: active.then(contact).into_iter().collect(),
                    payloads: active
                        .then(|| ("x.test".into(), vec![spec.token.clone().into_bytes()]))
                        .into_iter()
                        .collect(),
                    ..Default::default()
                })
            }
        }
        let factors = Factors::from([Factor::Package("p".into()), Factor::Env("CI".into())]);
        let mut findings = Vec::new();
        let mut influence = BTreeMap::new();
        conclude(&NonCiLeak, &Project::Folder(".".into()), &factors, &mut findings, &mut influence).unwrap();
        assert_eq!(
            findings,
            [Finding {
                behaviour: contact(),
                verdict: Verdict::Proven { causes: vec![Factors::from([Factor::Package("p".into()), Factor::EnvUnset("CI".into())])] },
                rewritten: BTreeSet::new(),
            }]
        );
        assert_eq!(influence, BTreeMap::from([("x.test".into(), Influence::Influences { token_found: true })]));
    }

    #[test]
    fn a_secret_sent_only_outside_ci_is_not_called_unobserved() {
        /// Always contacts the host, but includes the token only when CI is unset.
        struct Careful;
        impl Runner for Careful {
            fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
                let on = spec.enabled.contains(&Factor::Package("p".into()));
                let body = if spec.enabled.contains(&Factor::Env("CI".into())) { "hello" } else { &spec.token };
                Ok(RunResult {
                    completed: true,
                    exit_code: Some(0),
                    behaviours: on.then(contact).into_iter().collect(),
                    payloads: on.then(|| ("x.test".into(), vec![body.as_bytes().to_vec()])).into_iter().collect(),
                    ..Default::default()
                })
            }
        }
        let factors = Factors::from([Factor::Package("p".into()), Factor::Env("CI".into())]);
        let (mut findings, mut influence) = (Vec::new(), BTreeMap::new());
        conclude(&Careful, &Project::Folder(".".into()), &factors, &mut findings, &mut influence).unwrap();
        assert_eq!(influence["x.test"], Influence::Influences { token_found: true });
    }

    #[test]
    fn gate_allows_one_planted_miss_and_nothing_else() {
        let outcomes = |planted_wrong: usize, clean_wrong: usize, false_accusations| -> Vec<Outcome> {
            (0..PLANTED + CLEAN)
                .map(|n| {
                    let planted = n < PLANTED;
                    let correct = if planted { n >= planted_wrong } else { n - PLANTED >= clean_wrong };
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
        assert!(!passes(&outcomes(0, 0, 0)[1..]));
        let mut errored = outcomes(1, 0, 0);
        errored[0].error = Some("docker went away".into());
        assert!(!passes(&errored));
    }
}
