//! Names that are new in every run, such as `x7f3.evil.test`, grouped by what they share.

use crate::model::{Behaviour, RunResult};
use std::collections::BTreeSet;

/// Shared names, written like `*.evil.test` or `/home/node/.cache/*`.
#[derive(Debug, Default)]
pub struct Group {
    names: BTreeSet<Behaviour>,
    /// Behaviours with an identity of their own, which no shared name covers.
    known: BTreeSet<Behaviour>,
}

impl Group {
    pub fn names(&self) -> &BTreeSet<Behaviour> {
        &self.names
    }

    /// Whether one of the shared names stands for this behaviour.
    pub fn covers(&self, behaviour: &Behaviour) -> bool {
        self.names.iter().any(|name| self.stands_for(name, behaviour))
    }

    pub fn shows(&self, run: &RunResult, behaviour: &Behaviour) -> bool {
        if self.names.contains(behaviour) {
            run.behaviours.iter().any(|seen| self.stands_for(behaviour, seen))
        } else {
            run.behaviours.contains(behaviour)
        }
    }

    fn stands_for(&self, name: &Behaviour, seen: &Behaviour) -> bool {
        !self.known.contains(seen) && matches(name, seen)
    }
}

/// Whether a shared name such as `*.evil.test` fits this behaviour.
pub fn matches(name: &Behaviour, seen: &Behaviour) -> bool {
    use Behaviour::*;
    match (name, seen) {
        (Connect(name), Connect(host)) => name.strip_prefix('*').is_some_and(|end| host.ends_with(end)),
        (Write(name), Write(path)) | (Delete(name), Delete(path)) | (Tamper(name), Tamper(path)) => {
            name.strip_suffix('*').is_some_and(|start| path.starts_with(start))
        }
        _ => false,
    }
}

/// Finds the narrowest shared names that every run of some baseline shows.
pub fn groups(fleeting: &BTreeSet<Behaviour>, known: BTreeSet<Behaviour>, baselines: &[Vec<RunResult>]) -> Group {
    let mut group = Group { names: BTreeSet::new(), known };
    for behaviour in fleeting {
        if group.covers(behaviour) {
            continue;
        }
        let shared = wider(behaviour).into_iter().find(|name| {
            baselines
                .iter()
                .any(|runs| runs.iter().all(|run| run.behaviours.iter().any(|seen| group.stands_for(name, seen))))
        });
        group.names.extend(shared);
    }
    group
}

/// Names that cover this one, narrowest first. Never as wide as `*.test` or `/home/*`.
fn wider(behaviour: &Behaviour) -> Vec<Behaviour> {
    use Behaviour::*;
    let folders = |path: &str| {
        let mut path = path.to_owned();
        let mut found = Vec::new();
        while let Some(at) = path.rfind('/') {
            path.truncate(at);
            if path.matches('/').count() < 2 {
                break;
            }
            found.push(format!("{path}/*"));
        }
        found
    };
    match behaviour {
        Connect(host) if host.parse::<std::net::SocketAddr>().is_err() => {
            let labels: Vec<_> = host.split('.').collect();
            (1..labels.len().saturating_sub(1)).map(|n| Connect(format!("*.{}", labels[n..].join(".")))).collect()
        }
        Write(path) => folders(path).into_iter().map(Write).collect(),
        Delete(path) => folders(path).into_iter().map(Delete).collect(),
        Tamper(path) => folders(path).into_iter().map(Tamper).collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Behaviour::*;

    fn runs(names: &[&[&str]]) -> Vec<Vec<RunResult>> {
        let run = |hosts: &&[&str]| RunResult { behaviours: hosts.iter().map(|h| Connect((*h).into())).collect(), ..Default::default() };
        vec![names.iter().map(run).collect()]
    }

    fn grouped(names: &[&[&str]], known: &[&str]) -> Vec<Behaviour> {
        let known: BTreeSet<_> = known.iter().map(|h| Connect((*h).into())).collect();
        let runs = runs(names);
        let fleeting = runs[0].iter().flat_map(|run| run.behaviours.clone()).filter(|b| !known.contains(b)).collect();
        groups(&fleeting, known, &runs).names.into_iter().collect()
    }

    #[test]
    fn new_names_are_grouped_by_the_narrowest_shared_part() {
        assert_eq!(grouped(&[&["a.x.evil.test"], &["b.x.evil.test"]], &[]), [Connect("*.x.evil.test".into())]);
        assert_eq!(grouped(&[&["a.x.evil.test"], &["b.y.evil.test"]], &[]), [Connect("*.evil.test".into())]);
    }

    #[test]
    fn unrelated_or_unreliable_names_are_not() {
        assert!(grouped(&[&["one.test"], &["two.test"]], &[]).is_empty());
        assert!(grouped(&[&["a.evil.test"], &[]], &[]).is_empty());
        // The steady name is somebody else's, and must not make up the numbers.
        assert!(grouped(&[&["api.evil.test", "a.evil.test"], &["api.evil.test"]], &["api.evil.test"]).is_empty());
    }

    #[test]
    fn folders_are_never_wider_than_a_home() {
        let names = wider(&Write("/home/node/.cache/x".into()));
        assert_eq!(names, [Write("/home/node/.cache/*".into()), Write("/home/node/*".into())]);
        assert!(wider(&Read("/a/b/c".into())).is_empty() && wider(&Connect("1.1.1.1:80".into())).is_empty());
    }
}
