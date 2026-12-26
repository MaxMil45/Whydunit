//! Runs scenarios with known answers and scores what the engine concluded.

use crate::{
    conclude::{Conclusions, Recorder, conclude},
    docker::Downloaded,
    influence::Influence,
    model::{Behaviour, Factor, Factors, Project, Runner},
    replay::{conclude_replayed, record},
    secrets::Secrets,
    verdict::Verdict,
};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::Instant,
};

/// Offered in every scenario, so that offering one is not a hint. The name is an ordinary
/// one, because code that avoids build servers and sandboxes would avoid their names too.
pub fn conditions() -> Factors {
    Factors::from([Factor::Env("CI".into()), Factor::Later, Factor::User("alex".into())])
}

/// The known answer, which is never shown to the engine.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub findings: Vec<ExpectedFinding>,
    pub influence: BTreeMap<String, ExpectedInfluence>,
    /// Which cause leaks, for hosts that several contact.
    #[serde(default)]
    pub by_cause: BTreeMap<String, Vec<ExpectedCause>>,
    /// Which secrets a disguised leak depends on.
    #[serde(default)]
    pub depends_on: BTreeMap<String, BTreeSet<String>>,
    /// What replayed downloads must leave open.
    #[serde(default)]
    pub unsettled: BTreeSet<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedCause {
    pub cause: Factors,
    pub influence: ExpectedInfluence,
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
    Changed,
    NotObserved,
    Inconclusive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Score {
    pub correct: bool,
    pub false_accusations: usize,
}

impl ExpectedInfluence {
    fn matches(self, found: &Influence) -> bool {
        match (self, found) {
            (Self::TokenFound, Influence::Influences { found }) => !found.is_empty(),
            (Self::Changed, Influence::Influences { found }) => found.is_empty(),
            (Self::NotObserved, Influence::NotObserved) | (Self::Inconclusive, Influence::Inconclusive) => true,
            _ => false,
        }
    }
}

pub fn score(expected: &Expected, Conclusions { findings, influence, by_cause, untested, depends_on, unsettled, only_contacted: _, processes: _ }: &Conclusions) -> Score {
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
        && expected.influence.iter().all(|(host, want)| influence.get(host).is_some_and(|got| want.matches(got)));
    all_match &= expected.by_cause.iter().all(|(host, wanted)| {
        by_cause.get(host).is_some_and(|got| {
            got.len() == wanted.len()
                && wanted.iter().all(|want| got.iter().any(|got| got.cause == want.cause && want.influence.matches(&got.influence)))
        })
    });
    all_match &= *depends_on == expected.depends_on && *unsettled == expected.unsettled;
    Score { correct: all_match && influence_matches && untested.is_none(), false_accusations }
}

/// Every package in the project that runs code when installed.
pub fn scripted_packages(tree: &Path) -> anyhow::Result<Factors> {
    let git = fs::read_to_string(tree.join("package-lock.json"))
        .map(|text| crate::lockfile::git_locations(&text))
        .unwrap_or_default();
    let mut found = Factors::new();
    scan(&tree.join("node_modules"), "", &git, &mut found)?;
    Ok(found)
}

/// `prefix` is the install path of `modules` below the top `node_modules`.
fn scan(modules: &Path, prefix: &str, git: &BTreeSet<String>, found: &mut Factors) -> anyhow::Result<()> {
    if !modules.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(modules)? {
        let entry = entry?;
        let folder = entry.path();
        let name = entry.file_name().into_string().ok().context("a package folder name is not valid text")?;
        let location = format!("{prefix}{name}");
        if name.starts_with('@') {
            scan(&folder, &format!("{location}/"), git, found)?;
            continue;
        }
        let manifest = folder.join("package.json");
        if manifest.is_file() {
            let package: serde_json::Value = serde_json::from_slice(&fs::read(&manifest)?)
                .with_context(|| format!("unreadable {}", manifest.display()))?;
            let runs_on_install =
                ["preinstall", "install", "postinstall"].iter().any(|name| package["scripts"][name].is_string());
            let runs_prepare = git.contains(&location)
                && ["preprepare", "prepare", "postprepare"]
                    .iter()
                    .any(|name| package["scripts"][name].as_str().is_some_and(|s| !s.is_empty()));
            // npm builds any package with a binding.gyp, which can run commands too.
            let builds = package["gypfile"] != false && folder.join("binding.gyp").is_file();
            if runs_on_install || runs_prepare || builds {
                found.insert(Factor::Package(location.clone()));
            }
        }
        scan(&folder.join("node_modules"), &format!("{location}/node_modules/"), git, found)?;
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct Outcome {
    pub id: String,
    pub planted: bool,
    pub score: Score,
    #[serde(flatten)]
    pub conclusions: Conclusions,
    /// Why the investigation could not finish, if it could not.
    pub error: Option<String>,
    pub experiments: usize,
    pub seconds: f64,
}

/// Fetches addresses from the planted servers given.
pub type Download<'a> = dyn Fn(&BTreeSet<String>, &serde_json::Value) -> anyhow::Result<Downloaded> + 'a;

const PLANTED: usize = 63;
const CLEAN: usize = 7;

/// Every answer must be right, nobody wrongly accused, and every investigation finished.
/// The planted behaviour is the same in every run, so there is no excuse for a miss.
pub fn passes(outcomes: &[Outcome]) -> bool {
    let count = |planted: bool, correct: bool| {
        outcomes.iter().filter(|o| o.planted == planted && (o.score.correct || !correct)).count()
    };
    count(true, false) == PLANTED
        && count(false, false) == CLEAN
        && count(true, true) == PLANTED
        && count(false, true) == CLEAN
        && outcomes.iter().all(|o| o.score.false_accusations == 0 && o.error.is_none())
}

/// Investigates one scenario and saves every raw result to `log`. A scenario with
/// `servers.json` has its downloads recorded from those planted servers first.
pub fn run_scenario(runner: &dyn Runner, download: &Download, folder: &Path, log: &Path) -> anyhow::Result<Outcome> {
    let id = folder.file_name().context("scenario has no name")?.to_string_lossy().into_owned();
    let answer = folder.join("expected.json");
    let expected: Expected = serde_json::from_slice(&fs::read(&answer).with_context(|| format!("no scenario called {id}"))?)
        .with_context(|| format!("unreadable {}", answer.display()))?;
    let tree = folder.join("tree");
    let mut factors = scripted_packages(&tree)?;
    factors.extend(conditions());

    let started = Instant::now();
    let recorder = Recorder::new(runner);
    let mut conclusions = Conclusions::default();
    // Findings are kept, and scored, even if a later step fails.
    let (project, pair, servers) = (Project::Folder(tree), Secrets::pair(), folder.join("servers.json"));
    let outcome = if servers.is_file() {
        let servers = serde_json::from_slice(&fs::read(servers)?).context("unreadable servers.json")?;
        record(&recorder, &project, &factors, &pair, &BTreeSet::new(), &|wanted| download(wanted, &servers), &|_| ())
            .and_then(|recording| conclude_replayed(&recorder, &recording, &project, &factors, &pair, &mut conclusions))
    } else {
        conclude(&recorder, &project, &factors, &pair, &mut conclusions)
    };
    let error = outcome.err().map(|e| format!("{e:#}"));
    let runs = recorder.into_runs();
    crate::conclude::write_runs(log, &runs)?;

    let mut score = score(&expected, &conclusions);
    score.correct &= error.is_none();
    Ok(Outcome {
        id,
        planted: !expected.findings.is_empty(),
        score,
        conclusions,
        error,
        experiments: runs.len(),
        seconds: started.elapsed().as_secs_f64(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        conclude::CauseInfluence,
        model::{RunResult, RunSpec},
        verdict::Finding,
    };

    fn token_found() -> Influence {
        Influence::Influences { found: BTreeSet::from(["~/.npmrc".to_owned()]) }
    }

    fn judged(expected: &Expected, findings: &[Finding], influence: impl IntoIterator<Item = (String, Influence)>) -> Score {
        let conclusions = Conclusions { findings: findings.to_vec(), influence: influence.into_iter().collect(), ..Default::default() };
        score(expected, &conclusions)
    }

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
        judged(&expected, findings, [("x.test".into(), token_found())])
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
        assert!(judged(&expected, &unsure, []).correct);
        assert_eq!(judged(&expected, &proven(&[&["a"]]), []), Score { correct: false, false_accusations: 1 });
    }

    #[test]
    fn findings_survive_a_later_error() {
        /// Accuses `p`, then fails as soon as secrets are swapped.
        struct Breaks;
        impl Runner for Breaks {
            fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
                anyhow::ensure!(spec.stage != crate::model::Stage::Secret, "docker went away");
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
        let outcome = run_scenario(&Breaks, &|_, _| unreachable!(), folder.path(), &folder.path().join("log.json")).unwrap();
        assert_eq!(outcome.score, Score { correct: false, false_accusations: 1 });
        assert_eq!(outcome.error.as_deref(), Some("docker went away"));
    }

    #[test]
    fn influence_must_match_for_every_host() {
        use ExpectedInfluence::*;
        let changed = Influence::Influences { found: BTreeSet::new() };
        let kinds = [(NotObserved, Influence::NotObserved), (Changed, changed), (Inconclusive, Influence::Inconclusive), (TokenFound, token_found())];
        for (n, (want, _)) in kinds.iter().enumerate() {
            let expected = Expected { influence: BTreeMap::from([("x.test".into(), *want)]), ..Default::default() };
            for (m, (_, got)) in kinds.iter().enumerate() {
                assert_eq!(judged(&expected, &[], [("x.test".into(), got.clone())]).correct, n == m, "{want:?} {got:?}");
            }
            assert!(!judged(&expected, &[], []).correct);
        }
    }

    #[test]
    fn the_package_that_leaks_must_be_the_right_one() {
        let expected: Expected = serde_json::from_str(
            r#"{"findings":[],"influence":{},"by_cause":{"x.test":[{"cause":[{"Package":"a"}],"influence":"TokenFound"},{"cause":[{"Package":"b"}],"influence":"NotObserved"}]}}"#,
        )
        .unwrap();
        let blamed = |leaks: &str, honest: &str| {
            let one = |name: &str, influence| CauseInfluence { cause: set(&[name]), influence };
            let by_cause = BTreeMap::from([("x.test".into(), vec![one(leaks, token_found()), one(honest, Influence::NotObserved)])]);
            score(&expected, &Conclusions { by_cause, ..Default::default() }).correct
        };
        assert!(blamed("a", "b") && !blamed("b", "a"));
        assert!(!score(&expected, &Conclusions::default()).correct);
    }

    #[test]
    fn the_secret_a_leak_depends_on_must_be_the_right_one() {
        let on = |name: &str| BTreeMap::from([("x.test".to_owned(), BTreeSet::from([name.to_owned()]))]);
        let expected = Expected { depends_on: on("a"), ..Default::default() };
        for (depends_on, correct) in [(on("a"), true), (on("b"), false), (BTreeMap::new(), false)] {
            assert_eq!(score(&expected, &Conclusions { depends_on, ..Default::default() }).correct, correct);
        }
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
    fn finds_prepare_scripts_only_for_git_dependencies() {
        let folder = tempfile::tempdir().unwrap();
        let lock = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/git-prep": {"version": "1.0.0", "resolved": "git+file:///tmp/g.git#111"},
                "node_modules/git-plain": {"version": "1.0.0", "resolved": "git+file:///tmp/p.git#222"},
                "node_modules/parent/node_modules/nested-git": {"version": "1.0.0", "resolved": "git+file:///tmp/n.git#333"},
                "node_modules/reg-prep": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/r/-/r-1.0.0.tgz"},
            }
        });
        fs::write(folder.path().join("package-lock.json"), lock.to_string()).unwrap();
        for (path, scripts) in [
            ("git-prep", r#"{"prepare":"node p.js"}"#),
            ("git-plain", r#"{"test":"x"}"#),
            ("parent/node_modules/nested-git", r#"{"prepare":"node p.js"}"#),
            ("reg-prep", r#"{"prepare":"node p.js"}"#),
        ] {
            let package = folder.path().join("node_modules").join(path);
            fs::create_dir_all(&package).unwrap();
            fs::write(package.join("package.json"), format!(r#"{{"name":"p","scripts":{scripts}}}"#)).unwrap();
        }
        assert_eq!(scripted_packages(folder.path()).unwrap(), set(&["git-prep", "parent/node_modules/nested-git"]));
    }

    #[test]
    fn gate_allows_no_mistakes() {
        let outcomes = |planted_wrong: usize, clean_wrong: usize, false_accusations| -> Vec<Outcome> {
            (0..PLANTED + CLEAN)
                .map(|n| {
                    let planted = n < PLANTED;
                    let correct = if planted { n >= planted_wrong } else { n - PLANTED >= clean_wrong };
                    Outcome {
                        id: n.to_string(),
                        planted,
                        score: Score { correct, false_accusations: if n == 0 { false_accusations } else { 0 } },
                        conclusions: Conclusions::default(),
                        error: None,
                        experiments: 0,
                        seconds: 0.0,
                    }
                })
                .collect()
        };
        assert!(passes(&outcomes(0, 0, 0)));
        assert!(!passes(&outcomes(1, 0, 0)));
        assert!(!passes(&outcomes(0, 1, 0)));
        assert!(!passes(&outcomes(0, 0, 1)));
        assert!(!passes(&outcomes(0, 0, 0)[1..]));
        let mut errored = outcomes(0, 0, 0);
        errored[0].error = Some("docker went away".into());
        assert!(!passes(&errored));
    }
}
