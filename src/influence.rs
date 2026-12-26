//! Tests whether a secret affects what is sent, by swapping one set of fakes for another.

use crate::{
    model::{Behaviour, Factors, Project, RunResult, RunSpec, Runner, Stage},
    pattern::matches,
    secrets::Secrets,
    verdict::{REPEATS, run_all},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Influence {
    /// What was sent depends on the secrets. Names those that were found inside it.
    Influences { found: BTreeSet<String> },
    NotObserved,
    Inconclusive,
}

impl Influence {
    /// One positive result settles it, and doubt outweighs seeing nothing.
    #[must_use]
    pub fn stronger(self, other: Self) -> Self {
        let rank = |influence: &Self| match influence {
            Self::Influences { found } if !found.is_empty() => 3,
            Self::Influences { .. } => 2,
            Self::Inconclusive => 1,
            Self::NotObserved => 0,
        };
        match (self, other) {
            (Self::Influences { found: a }, Self::Influences { found: b }) => Self::Influences { found: a.union(&b).cloned().collect() },
            (a, b) if rank(&b) > rank(&a) => b,
            (a, _) => a,
        }
    }
}

/// Runs five experiments with each set of secrets, alternating so that drift affects both.
pub fn swap(runner: &dyn Runner, project: &Project, all: &Factors, enabled: &Factors, pair: &[Secrets; 2]) -> anyhow::Result<Vec<RunResult>> {
    let specs: Vec<_> = (0..REPEATS * 2)
        .map(|n| RunSpec {
            stage: Stage::Secret,
            project: project.clone(),
            all: all.clone(),
            enabled: enabled.clone(),
            secrets: pair[n % 2].clone(),
        })
        .collect();
    run_all(runner, &specs)
}

/// Finds which secrets change what is sent when swapped alone, the rest staying as they
/// were. The unchanged set is run again by turns, so that drift is not taken for an effect.
pub fn each_alone(
    runner: &dyn Runner,
    project: &Project,
    all: &Factors,
    enabled: &Factors,
    pair: &[Secrets; 2],
    host: &str,
) -> anyhow::Result<BTreeSet<String>> {
    let names: Vec<&'static str> = pair[0].names().collect();
    let sets: Vec<Secrets> = std::iter::once(pair[0].clone()).chain(names.iter().map(|name| pair[0].with(name, &pair[1]))).collect();
    let spec = |secrets: &Secrets| RunSpec {
        stage: Stage::Secret,
        project: project.clone(),
        all: all.clone(),
        enabled: enabled.clone(),
        secrets: secrets.clone(),
    };
    let specs: Vec<_> = (0..REPEATS).flat_map(|_| sets.iter().map(spec)).collect();
    let runs = run_all(runner, &specs)?;
    let mut enough = BTreeSet::new();
    for (n, name) in names.iter().enumerate() {
        let turns: Vec<RunResult> = runs.chunks(sets.len()).flat_map(|turn| [turn[0].clone(), turn[n + 1].clone()]).collect();
        if matches!(judge(host, &turns, &[sets[0].clone(), sets[n + 1].clone()]), Some(Influence::Influences { .. })) {
            enough.insert((*name).to_owned());
        }
    }
    Ok(enough)
}

/// Judges one host, or a shared name such as `*.evil.test`. Returns `None` if nothing
/// went there. `runs` alternates between the two sets, starting with the first.
pub fn judge(name: &str, runs: &[RunResult], pair: &[Secrets; 2]) -> Option<Influence> {
    let used: Vec<BTreeSet<String>> = runs.iter().map(|run| hosts(name, run)).collect();
    if used.iter().all(BTreeSet::is_empty) {
        return None;
    }

    // The values are random, so finding one even once can only mean that it was sent.
    let mut found = BTreeSet::new();
    for (n, (run, hosts)) in runs.iter().zip(&used).enumerate() {
        let secrets = &pair[n % 2];
        for host in hosts {
            found.extend(secrets.found_in_host(host));
            found.extend(run.payloads.get(host).into_iter().flatten().flat_map(|sent| secrets.found_in(sent)));
        }
    }
    if !found.is_empty() {
        return Some(Influence::Influences { found });
    }
    if runs.iter().any(|run| !run.completed) {
        return Some(Influence::Inconclusive);
    }
    // A host used with every run of one set and never with the other was chosen by it.
    if [0, 1].iter().any(|parity| used.iter().enumerate().all(|(n, hosts)| hosts.is_empty() != (n % 2 == *parity))) {
        return Some(Influence::Influences { found });
    }
    let sent = |first: usize| {
        let runs = runs.iter().zip(&used).skip(first).step_by(2);
        constant(runs.map(|(run, hosts)| {
            let mut sent: Vec<_> = hosts.iter().map(|host| (host, run.payloads.get(host).cloned().unwrap_or_default())).collect();
            sent.iter_mut().for_each(|(_, bodies)| bodies.sort());
            sent
        }))
    };
    Some(match (sent(0), sent(1)) {
        (Some(a), Some(b)) if a != b => Influence::Influences { found },
        // Seeing no change means nothing unless everything sent was recorded.
        (Some(_), Some(_)) if runs.iter().zip(&used).all(|(run, hosts)| !run.uncaptured && recorded(run, hosts)) => Influence::NotObserved,
        _ => Influence::Inconclusive,
    })
}

/// Whether a host was contacted without anything that was sent there being read.
pub fn only_contacted<'a>(name: &str, runs: impl Iterator<Item = &'a RunResult>) -> bool {
    let used: Vec<_> = runs.map(|run| (run, hosts(name, run))).collect();
    used.iter().any(|(_, hosts)| !hosts.is_empty()) && used.iter().all(|(run, hosts)| hosts.iter().all(|host| !run.payloads.contains_key(host)))
}

/// The hosts in one run that a name, which may be shared, stands for.
fn hosts(name: &str, run: &RunResult) -> BTreeSet<String> {
    let shared = Behaviour::Connect(name.to_owned());
    let named = run.behaviours.iter().filter_map(|behaviour| match behaviour {
        Behaviour::Connect(host) => Some(host),
        _ => None,
    });
    named
        .chain(run.payloads.keys())
        .filter(|host| *host == name || matches(&shared, &Behaviour::Connect((*host).clone())))
        .cloned()
        .collect()
}

fn recorded(run: &RunResult, hosts: &BTreeSet<String>) -> bool {
    !hosts.is_empty() && hosts.iter().all(|host| run.payloads.contains_key(host))
}

/// The value every run agrees on, if they do.
fn constant<T: PartialEq>(mut runs: impl Iterator<Item = T>) -> Option<T> {
    let first = runs.next()?;
    runs.all(|run| run == first).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::FILES;
    use std::collections::BTreeMap;

    fn pair() -> [Secrets; 2] {
        [Secrets::from_seed(1, 0), Secrets::from_seed(2, 4)]
    }

    fn aws(secrets: &Secrets) -> String {
        secrets.files()[FILES[0]].clone()
    }

    fn token_found() -> Influence {
        Influence::Influences { found: BTreeSet::from(["~/.aws/credentials".to_owned()]) }
    }

    fn changed() -> Influence {
        Influence::Influences { found: BTreeSet::new() }
    }

    /// Judges `name` over ten runs, where `run` builds each from its secrets and number.
    fn judged_runs(name: &str, run: impl Fn(&Secrets, usize) -> RunResult) -> Option<Influence> {
        let pair = pair();
        let runs: Vec<_> = (0..10).map(|n| run(&pair[n % 2], n)).collect();
        judge(name, &runs, &pair)
    }

    fn sending(host: &str, bodies: &[String]) -> RunResult {
        RunResult {
            completed: true,
            behaviours: BTreeSet::from([Behaviour::Connect(host.into())]),
            payloads: BTreeMap::from([(host.into(), bodies.iter().map(|b| b.clone().into_bytes()).collect())]),
            ..Default::default()
        }
    }

    fn contacting(host: &str) -> RunResult {
        RunResult { payloads: BTreeMap::new(), ..sending(host, &[]) }
    }

    fn judged(body: impl Fn(&Secrets, usize) -> Vec<String>) -> Influence {
        judged_runs("x.test", |secrets, n| sending("x.test", &body(secrets, n))).unwrap()
    }

    #[test]
    fn a_secret_inside_what_was_sent_is_found() {
        assert_eq!(judged(|s, _| vec![format!("key={}", aws(s))]), token_found());
        assert_eq!(judged(|s, n| vec![format!("{}-{n}", aws(s))]), token_found());
    }

    #[test]
    fn a_secret_sent_only_sometimes_is_still_found() {
        assert_eq!(judged(|s, n| vec![if n == 3 { aws(s) } else { "hello".into() }]), token_found());
    }

    #[test]
    fn a_secret_seen_in_an_unfinished_run_still_counts() {
        let run = |s: &Secrets, n| RunResult { completed: n != 3, ..sending("x.test", &[aws(s)]) };
        assert_eq!(judged_runs("x.test", run), Some(token_found()));
    }

    #[test]
    fn a_digest_part_or_length_of_a_secret_is_influence() {
        assert_eq!(judged(|s, _| vec![aws(s).bytes().map(u32::from).sum::<u32>().to_string()]), changed());
        assert_eq!(judged(|s, _| vec![s.environment()["NPM_TOKEN"][..12].to_owned()]), changed());
        assert_eq!(judged(|s, _| vec![aws(s).len().to_string()]), changed());
    }

    #[test]
    fn a_constant_body_is_not_influence() {
        assert_eq!(judged(|_, _| vec!["hello".into()]), Influence::NotObserved);
        let body = |_: &Secrets, n: usize| if n.is_multiple_of(3) { vec!["a".into(), "b".into()] } else { vec!["b".into(), "a".into()] };
        assert_eq!(judged(body), Influence::NotObserved);
    }

    #[test]
    fn a_random_body_is_inconclusive() {
        assert_eq!(judged(|_, n| vec![format!("id={n}")]), Influence::Inconclusive);
    }

    #[test]
    fn an_unfinished_run_is_inconclusive() {
        let run = |_: &Secrets, n| RunResult { completed: n != 3, ..sending("x.test", &["hi".into()]) };
        assert_eq!(judged_runs("x.test", run), Some(Influence::Inconclusive));
    }

    #[test]
    fn a_contact_with_no_recorded_content_is_inconclusive() {
        assert_eq!(judged_runs("https.test", |_, _| contacting("https.test")), Some(Influence::Inconclusive));
        assert_eq!(judged_runs("other.test", |_, _| contacting("https.test")), None);
    }

    #[test]
    fn silence_is_not_evidence_when_something_was_not_captured() {
        let run = |_: &Secrets, _| RunResult { uncaptured: true, ..sending("x.test", &["hi".into()]) };
        assert_eq!(judged_runs("x.test", run), Some(Influence::Inconclusive));
    }

    #[test]
    fn a_secret_in_a_changing_host_name_is_found() {
        let leak = |s: &Secrets, n| {
            let hex: String = aws(s).bytes().map(|b| format!("{b:02x}")).collect();
            contacting(&format!("{}.r{n}.evil.test", hex.as_bytes().chunks(60).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(".")))
        };
        assert_eq!(judged_runs("*.evil.test", leak), Some(token_found()));
        assert_eq!(judged_runs("*.evil.test", |_, n| contacting(&format!("r{n}.evil.test"))), Some(Influence::Inconclusive));
    }

    #[test]
    fn a_host_chosen_by_the_secret_is_influence() {
        let first = pair()[0].clone();
        let run = |s: &Secrets, _| contacting(if *s == first { "one.test" } else { "two.test" });
        assert_eq!(judged_runs("one.test", run), Some(changed()));
    }

    #[test]
    fn the_stronger_result_wins() {
        assert_eq!(Influence::NotObserved.stronger(Influence::Inconclusive), Influence::Inconclusive);
        assert_eq!(changed().stronger(Influence::Inconclusive), changed());
        assert_eq!(changed().stronger(token_found()), token_found());
    }
}
