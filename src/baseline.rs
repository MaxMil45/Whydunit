//! Compare the evidence behind a finding, before grouping it for display.

use crate::{
    conclude::Conclusions,
    docker::Package,
    lockfile::Locked,
    influence::Influence,
    model::{Behaviour, Factor},
    verdict::{Finding, REPEATS, Verdict},
};
use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, BTreeSet}, fs};

#[derive(Deserialize)]
pub struct Baseline {
    version: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub(crate) error: Option<String>,
    pub(crate) packages: Vec<Package>,
    pub(crate) downloads: BTreeSet<String>,
    /// Every copy in the lockfile. Missing in results saved before this was recorded.
    #[serde(default)]
    pub(crate) locked: Option<BTreeMap<String, Locked>>,
    #[serde(flatten)]
    pub(crate) conclusions: Conclusions,
}

#[derive(Default, Serialize)]
pub struct Comparison {
    pub new: BTreeSet<Behaviour>,
    pub unchanged: BTreeSet<Behaviour>,
    pub gone: BTreeSet<Behaviour>,
    pub changed: BTreeSet<Behaviour>,
    pub resolved: BTreeSet<Behaviour>,
    pub versions: Vec<String>,
    /// Keyed by install path so consumers never have to parse the display strings.
    pub previous_versions: BTreeMap<String, String>,
    pub new_untested: bool,
    /// Doubts about replayed downloads that were not there before.
    pub new_unsettled: BTreeSet<String>,
}

impl Comparison {
    pub fn fails(&self) -> bool {
        !self.new.is_empty() || self.new_untested || !self.new_unsettled.is_empty()
    }

    pub fn label(&self, behaviour: &Behaviour) -> &'static str {
        if self.resolved.contains(behaviour) {
            "UNCHANGED contact (secret test now shows no effect)"
        } else if self.changed.contains(behaviour) {
            "NEW (changed)"
        } else if self.new.contains(behaviour) {
            "NEW"
        } else {
            "UNCHANGED"
        }
    }
}

impl Baseline {
    pub fn read(path: &str) -> anyhow::Result<Self> {
        let saved = Self::load(path).with_context(|| format!("could not use baseline {path}"))?;
        ensure!(saved.error.is_none(), "baseline investigation did not finish");
        Ok(saved)
    }

    /// Also accepts a result that stopped early. Callers must check `error`.
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let contents = fs::read(path).context("could not read the file")?;
        let mut saved: Self = serde_json::from_slice(&contents).context("invalid result JSON")?;
        ensure!(saved.version == env!("CARGO_PKG_VERSION"), "the result must come from version {}", env!("CARGO_PKG_VERSION"));
        if saved.error.is_some() {
            saved.conclusions.forget_secrets();
        }
        saved.validate()?;
        Ok(saved)
    }

    fn validate(&self) -> anyhow::Result<()> {
        let packages: BTreeSet<_> = self.packages.iter().map(|p| &p.location).collect();
        ensure!(packages.len() == self.packages.len(), "duplicate package in result");
        let c = &self.conclusions;
        ensure!(!packages.is_empty() || (c.findings.is_empty() && c.untested.is_none()), "the result has no packages to test");
        let mut seen = BTreeSet::new();
        let mut contacts = BTreeSet::new();
        for finding in &c.findings {
            ensure!(seen.insert(&finding.behaviour), "duplicate finding in result");
            if let Behaviour::Connect(host) = &finding.behaviour {
                contacts.insert(host);
            }
            match &finding.verdict {
                Verdict::Proven { causes } => {
                    ensure!(!causes.is_empty(), "missing cause in result");
                    for cause in causes {
                        ensure!(cause.iter().any(|f| matches!(f, Factor::Package(_))), "missing package in cause");
                        for factor in cause {
                            if let Factor::Package(p) = factor {
                                ensure!(packages.contains(p), "unknown package in cause");
                            }
                        }
                    }
                    if let Behaviour::Connect(host) = &finding.behaviour && c.influence.contains_key(host) && causes.len() > 1 {
                        let each = c.by_cause.get(host).context("missing per-cause secret results in result")?;
                        ensure!(each.len() == causes.len() && causes.iter().all(|cause| each.iter().any(|e| &e.cause == cause)),
                            "wrong per-cause secret results in result");
                    }
                }
                Verdict::Intermittent { seen } => ensure!((1..REPEATS).contains(&usize::from(*seen)), "invalid run count in result"),
                Verdict::Inconclusive { reason } => ensure!(!reason.is_empty(), "missing reason in result"),
            }
        }
        ensure!(c.influence.keys().all(|h| contacts.contains(h))
            && c.by_cause.keys().chain(c.depends_on.keys()).all(|h| c.influence.contains_key(h)),
            "unmatched secret result in result");
        Ok(())
    }

    pub fn compare(&self, packages: &[Package], current: &Conclusions) -> Comparison {
        let old = &self.conclusions;
        let mut previous: BTreeMap<_, _> = old.findings.iter().map(|f| (&f.behaviour, f)).collect();
        let mut result = Comparison {
            new_untested: current.untested.is_some()
                && untested_reason(current.untested.as_deref()) != untested_reason(old.untested.as_deref()),
            new_unsettled: current.unsettled.difference(&old.unsettled).cloned().collect(),
            ..Default::default()
        };
        for finding in &current.findings {
            let key = &finding.behaviour;
            if let Some(before) = previous.remove(key) {
                if same_cause(before, finding) {
                    let change = secret_change(key, old, current);
                    if change != SecretChange::Review {
                        if change == SecretChange::Resolved {
                            result.resolved.insert(key.clone());
                        }
                        result.unchanged.insert(key.clone());
                        continue;
                    }
                }
                result.changed.insert(key.clone());
            }
            result.new.insert(key.clone());
        }
        result.gone.extend(previous.into_keys().cloned());
        let versions: BTreeMap<_, _> = self.packages.iter().map(|p| (&p.location, &p.version)).collect();
        for p in packages {
            if let Some(&before) = versions.get(&p.location) && before != &p.version {
                result.previous_versions.insert(p.location.clone(), before.clone());
                result.versions.push(format!("{}: {before} -> {}", p.location, p.version));
            }
        }
        result
    }
}

fn untested_reason(reason: Option<&str>) -> Option<&str> {
    reason.map(|text| text.split_once(crate::verdict::INSTALL_OUTPUT_LABEL).map_or(text, |(head, _)| head.trim_end()))
}

fn same_cause(before: &Finding, now: &Finding) -> bool {
    let verdict = match (&before.verdict, &now.verdict) {
        (Verdict::Proven { causes: a }, Verdict::Proven { causes: b }) => a.len() == b.len() && a.iter().all(|cause| b.contains(cause)),
        (Verdict::Intermittent { seen: a }, Verdict::Intermittent { seen: b }) => b <= a,
        _ => before.verdict == now.verdict,
    };
    verdict && before.rewritten == now.rewritten
}

#[derive(PartialEq)]
pub(crate) enum SecretChange {
    Same,
    Resolved,
    Review,
}

pub(crate) fn secret_change(key: &Behaviour, old: &Conclusions, current: &Conclusions) -> SecretChange {
    let Behaviour::Connect(host) = key else { return SecretChange::Same };
    let each = |c: &Conclusions| -> BTreeMap<_, Influence> {
        c.by_cause.get(host).into_iter().flatten().map(|one| (one.cause.clone(), one.influence.clone())).collect()
    };
    let now = each(current);
    if old.influence.get(host) == current.influence.get(host)
        && old.depends_on.get(host) == current.depends_on.get(host)
        && each(old) == now
    {
        SecretChange::Same
    } else if current.influence.get(host) == Some(&Influence::NotObserved)
        && now.values().all(|i| *i == Influence::NotObserved)
        && !current.depends_on.contains_key(host)
    {
        SecretChange::Resolved
    } else {
        SecretChange::Review
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn example() -> Baseline {
        serde_json::from_value(json!({
            "version": env!("CARGO_PKG_VERSION"), "error": null, "downloads": [],
            "packages": [{"location": "tool", "name": "tool", "version": "1"}],
            "findings": [{"behaviour": {"Connect": "x.test"}, "rewritten": [],
                          "verdict": {"Proven": {"causes": [[{"Package": "tool"}]]}}}],
            "influence": {"x.test": "NotObserved"}, "by_cause": {}, "untested": null, "depends_on": {}
        })).unwrap()
    }

    #[test]
    fn baseline_rejects_inconsistent_evidence() {
        let mut saved = example();
        saved.validate().unwrap();
        saved.packages[0].location = "wrong".into();
        assert!(saved.validate().is_err());
        let mut saved = example();
        saved.conclusions.findings.push(saved.conclusions.findings[0].clone());
        assert!(saved.validate().is_err());
        let mut saved = example();
        saved.conclusions.findings.clear();
        assert!(saved.validate().is_err());
    }

    #[test]
    fn chains_are_context_only_even_for_an_old_baseline() {
        let saved = example();
        let mut packages = saved.packages.clone();
        packages[0].chain = Some(crate::lockfile::Chain { names: vec!["tool".into()], other_direct_dependencies: 1 });
        let diff = saved.compare(&packages, &saved.conclusions);
        assert!(!diff.fails() && diff.unchanged.len() == 1 && diff.versions.is_empty());
    }

    #[test]
    fn baseline_labels_additions_removals_and_version_changes() {
        let baseline = example();
        let mut packages = baseline.packages.clone();
        packages[0].version = "2<script>\u{202e}".into();
        let mut current = baseline.conclusions.clone();
        let diff = baseline.compare(&packages, &current);
        assert!(!diff.fails());
        assert_eq!(diff.unchanged.len(), 1);
        assert_eq!(diff.previous_versions["tool"], "1");
        let page = crate::receipt::report(&packages, &current, None, &BTreeSet::new(), None, Some(&diff));
        assert!(page.contains("UNCHANGED") && page.contains(r"1 -&gt; 2&lt;script&gt;\u{202e}"));
        current.findings.clear();
        current.influence.clear();
        let diff = baseline.compare(&packages, &current);
        assert!(!diff.fails() && diff.gone.len() == 1);
        current.findings.push(Finding {
            behaviour: Behaviour::Read("/home/node/.npmrc".into()), verdict: Verdict::Intermittent { seen: 2 }, rewritten: BTreeSet::new(),
        });
        let diff = baseline.compare(&packages, &current);
        assert!(diff.fails());
        let text = crate::receipt::render_comparison(&packages, &current, Some(&diff));
        assert!(text.contains("[NEW] READS") && text.contains("GONE  CONTACTS  x.test"));
        assert!(text.contains(r"1 -> 2<script>\u{202e}"));
    }

    #[test]
    fn baseline_tracks_causes_conditions_secret_results_and_coverage() {
        let mut baseline = example();
        let accepted = &baseline.conclusions;
        for factor in [Factor::Later, Factor::EnvUnset("CI".into()), Factor::Package("other".into())] {
            let mut current = accepted.clone();
            let Verdict::Proven { causes } = &mut current.findings[0].verdict else { panic!() };
            causes[0].insert(factor);
            assert!(baseline.compare(&[], &current).fails());
        }
        let mut changed = accepted.clone();
        changed.influence.clear();
        assert!(baseline.compare(&[], &changed).fails());
        changed.influence.insert("x.test".into(), Influence::Influences { found: BTreeSet::new() });
        assert!(baseline.compare(&[], &changed).fails());
        let clean = accepted.clone();
        baseline.conclusions = changed.clone();
        assert!(!baseline.compare(&[], &clean).fails());
        changed.depends_on.insert("x.test".into(), BTreeSet::from(["NPM_TOKEN".into()]));
        assert!(baseline.compare(&[], &changed).fails());
        changed.depends_on.clear();
        changed.untested = Some("date test failed".into());
        assert!(baseline.compare(&[], &changed).fails());
        baseline.conclusions = changed.clone();
        assert!(!baseline.compare(&[], &changed).fails());
        // Hostile or changing install output must not turn an unchanged untested reason into a failure.
        let mut with_output = changed.clone();
        with_output.untested = Some(format!("date test failed {}dynamic error 123", crate::verdict::INSTALL_OUTPUT_LABEL));
        assert!(!baseline.compare(&[], &with_output).fails());
        changed.unsettled.insert("x.test: changed".into());
        assert!(baseline.compare(&[], &changed).fails());
        baseline.conclusions = changed.clone();
        changed.unsettled.clear();
        assert!(!baseline.compare(&[], &baseline.conclusions).fails() && !baseline.compare(&[], &changed).fails());
    }

    #[test]
    fn baseline_checks_each_cause_even_when_the_overall_result_is_unchanged() {
        let mut baseline = example();
        let causes = vec![BTreeSet::from([Factor::Package("tool".into())]), BTreeSet::from([Factor::Package("other".into())])];
        baseline.conclusions.findings[0].verdict = Verdict::Proven { causes: causes.clone() };
        let each = causes.into_iter().map(|cause| crate::conclude::CauseInfluence { cause, influence: Influence::NotObserved }).collect();
        baseline.conclusions.by_cause.insert("x.test".into(), each);
        let mut current = baseline.conclusions.clone();
        let each = current.by_cause.get_mut("x.test").unwrap();
        each.reverse();
        assert!(!baseline.compare(&[], &current).fails());
        current.by_cause.get_mut("x.test").unwrap()[0].influence = Influence::Inconclusive;
        assert!(baseline.compare(&[], &current).fails());
    }
}
