//! Loads each direct dependency after the install, to see what its code does when imported.

use crate::{
    baseline::Comparison,
    conclude::{Conclusions, conclude},
    docker::Package,
    gate::conditions,
    lockfile::{Chain, Locked},
    model::{Factor, Factors, Project, RunResult, RunSpec, Runner, Stage},
    secrets::Secrets,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Imports {
    /// The direct dependencies. All of them were meant to be loaded.
    pub packages: Vec<Package>,
    /// Those that did not load normally, and why. Finding nothing in them means nothing.
    pub not_checked: BTreeMap<String, String>,
    #[serde(flatten)]
    pub conclusions: Conclusions,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<Comparison>,
}

/// The packages that a project asks for by name, which bring in all the others.
pub fn direct(package_json: &str, locked: Option<&BTreeMap<String, Locked>>) -> Vec<Package> {
    let project: serde_json::Value = serde_json::from_str(package_json.trim_start_matches('\u{feff}')).unwrap_or_default();
    let names: BTreeSet<&String> = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]
        .iter()
        .filter_map(|kind| project[kind].as_object())
        .flat_map(|list| list.keys())
        .collect();
    names
        .into_iter()
        .map(|name| Package {
            location: name.clone(),
            name: name.clone(),
            version: locked.and_then(|all| all.get(name)).map_or_else(|| "?".into(), |one| one.version.clone()),
            scripts: None,
            files: None,
            missing_dev_dependencies: Vec::new(),
            chain: Some(Chain { names: vec![name.clone()], other_direct_dependencies: 0 }),
        })
        .collect()
}

/// Notes which packages did not load while every one of them was switched on.
struct Watched<'a> {
    runner: &'a dyn Runner,
    loaded: Mutex<BTreeSet<String>>,
    failed: Mutex<BTreeMap<String, BTreeSet<String>>>,
}

impl Runner for Watched<'_> {
    fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
        let result = self.runner.run(spec)?;
        if spec.stage == Stage::Baseline && result.completed {
            for factor in &spec.enabled {
                let Factor::Package(name) = factor else { continue };
                if let Some(reason) = result.not_loaded.get(name) {
                    self.failed.lock().unwrap().entry(name.clone()).or_default().insert(reason.clone());
                } else {
                    self.loaded.lock().unwrap().insert(name.clone());
                }
            }
        }
        Ok(result)
    }
}

/// Investigates loading `imports.packages`, and fills in the rest of `imports` as it goes.
pub fn check(runner: &dyn Runner, project: &Project, pair: &[Secrets; 2], imports: &mut Imports) -> anyhow::Result<()> {
    if imports.packages.is_empty() {
        return Ok(());
    }
    let mut factors: Factors = imports.packages.iter().map(|p| Factor::Package(p.location.clone())).collect();
    factors.extend(conditions());
    let watched = Watched { runner, loaded: Mutex::default(), failed: Mutex::default() };
    let outcome = conclude(&watched, project, &factors, pair, &mut imports.conclusions);
    let loaded = watched.loaded.into_inner().unwrap();
    for (name, reasons) in watched.failed.into_inner().unwrap() {
        let sometimes = if loaded.contains(&name) { "in some runs, " } else { "" };
        let reason = reasons.into_iter().next().unwrap_or_default();
        imports.not_checked.insert(name, format!("{sometimes}{reason}"));
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Behaviour;

    #[test]
    fn every_kind_of_direct_dependency_is_listed_once() {
        let text = r#"{"dependencies":{"a":"1","@s/b":"1"},"devDependencies":{"a":"1","dev":"1"},"optionalDependencies":{"opt":"1"},"peerDependencies":{"peer":"1"}}"#;
        let locked = BTreeMap::from([("a".to_owned(), Locked { version: "1.2.3".into(), contents: None })]);
        let found = direct(&format!("\u{feff}{text}"), Some(&locked));
        assert_eq!(found.iter().map(|p| p.location.as_str()).collect::<Vec<_>>(), ["@s/b", "a", "dev", "opt", "peer"]);
        assert_eq!((found[0].version.as_str(), found[1].version.as_str()), ("?", "1.2.3"));
        for none in ["{}", "[]", "nope", r#"{"dependencies":["a"]}"#] {
            assert!(direct(none, None).is_empty());
        }
    }

    /// Package `bad` never loads, `odd` fails without `CI`, and `sender` makes contact.
    struct Loads(Mutex<usize>);
    impl Runner for Loads {
        fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
            *self.0.lock().unwrap() += 1;
            let on = |name: &str| spec.enabled.contains(&Factor::Package(name.into()));
            let mut result = RunResult { completed: true, exit_code: Some(0), ..Default::default() };
            if on("bad") {
                result.not_loaded.insert("bad".into(), "it broke".into());
            }
            if on("odd") && !spec.enabled.contains(&Factor::Env("CI".into())) {
                result.not_loaded.insert("odd".into(), "it wants CI".into());
            }
            if on("sender") {
                result.behaviours.insert(Behaviour::Connect("x.test".into()));
            }
            Ok(result)
        }
    }

    #[test]
    fn packages_that_do_not_load_are_noted_and_accuse_nobody() {
        let run = |text: &str| {
            let runner = Loads(Mutex::default());
            let mut imports = Imports { packages: direct(text, None), ..Default::default() };
            check(&runner, &Project::Installed("x".into()), &Secrets::pair(), &mut imports).unwrap();
            (imports, runner.0.into_inner().unwrap())
        };
        let (found, _) = run(r#"{"dependencies":{"bad":"1","odd":"1","sender":"1","fine":"1"}}"#);
        assert_eq!(found.not_checked, BTreeMap::from([("bad".into(), "it broke".into()), ("odd".into(), "in some runs, it wants CI".into())]));
        assert_eq!(found.conclusions.findings.len(), 1);
        let saved: Imports = serde_json::from_value(serde_json::to_value(&found).unwrap()).unwrap();
        assert_eq!((saved.packages, saved.not_checked, saved.conclusions), (found.packages, found.not_checked, found.conclusions));

        let (found, runs) = run(r#"{"dependencies":{"bad":"1"}}"#);
        assert!(found.conclusions.findings.is_empty() && found.not_checked.len() == 1);
        assert_eq!(runs, 15);
        assert_eq!(run("{}").1, 0);
    }
}
