//! Records what an install downloads, so that later runs can finish without a network,
//! and keeps track of every way in which the recording may differ from the real thing.
//!
//! The install itself never touches the real internet. It asks the fake one, which writes
//! down the address, and a separate container with no package code fetches that address.

use crate::{
    conclude::{Conclusions, conclude},
    docker::Downloaded,
    model::{Behaviour, Factors, Project, RunResult, RunSpec, Runner, Stage},
    pattern::matches,
    policy::is_reportable,
    receipt::action,
    secrets::Secrets,
    verdict::{packages_in, run_all, surroundings},
};
use anyhow::bail;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

const ROUNDS: usize = 8;
const MAX_DOWNLOADS: usize = 200;

const ONE_TIME: &str = "it was asked for an address that differs from run to run, so that was not fetched";
const FOLLOWS_SECRETS: &str = "it was asked for an address that changes with the fake secrets, so nothing more was fetched";
const HELD_BACK: &str = "nothing was fetched from it, because another address changes with the fake secrets";
const CHANGED: &str = "it sent something different when asked again, so another install may get something else";
const STAND_IN: &str = "it was sent something that cannot be replayed, and only got a stand-in reply";
const UNREADABLE: &str = "something was sent that could not be read, so it got no real reply";
const STILL_FAILS: &str = "every download it asked for was replayed and the install still fails, so it needs something else";

/// What was fetched on behalf of an install, and what is doubtful about it.
#[derive(Debug, Default)]
pub struct Recording {
    pub supplied: BTreeSet<String>,
    /// Hosts whose answer was not the same twice.
    changed: BTreeSet<String>,
    /// Why some addresses at a host were not fetched.
    missing: BTreeMap<String, BTreeSet<String>>,
    /// What the install did while it was still missing a download.
    before: BTreeSet<Behaviour>,
}

pub fn host_of(url: &str) -> &str {
    url.split_once("://").map_or("", |(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default())
}

/// Why an address should not be sent to a real server, if there is a reason.
pub fn refusal(url: &str, secrets: &Secrets, hosts: &BTreeSet<String>) -> Option<&'static str> {
    let host = host_of(url);
    if !secrets.found_in(url.as_bytes()).is_empty() || !secrets.found_in_host(host).is_empty() {
        return Some("it contains a fake secret");
    }
    (!hosts.is_empty() && !hosts.contains(host)).then_some("its host was not allowed")
}

/// Which addresses are safe to ask for, judged by who asked for them in one place.
#[derive(Default)]
struct Asked {
    steady: BTreeSet<String>,
    fleeting: BTreeSet<String>,
    follows_secrets: BTreeSet<String>,
}

/// `runs` alternates between the two sets of secrets, starting with the first.
fn judge(runs: &[RunResult]) -> Asked {
    let mut asked = Asked::default();
    for url in runs.iter().flat_map(|run| &run.downloads) {
        let by = |set: usize| runs.iter().skip(set).step_by(2).filter(|run| run.downloads.contains(url)).count();
        let (each, seen) = (runs.len() / 2, (by(0), by(1)));
        let list = if seen == (each, each) {
            &mut asked.steady
        } else if seen == (each, 0) || seen == (0, each) {
            &mut asked.follows_secrets
        } else {
            &mut asked.fleeting
        };
        list.insert(url.clone());
    }
    asked
}

/// Finds what the install downloads, a layer at a time, since one file can lead to another.
/// Checks every surrounding, so downloads made only outside CI are supplied too.
///
/// A web address can carry a secret in a form that nobody would recognise, so an address is
/// only fetched if it is asked for with both sets of fake secrets.
pub fn record(
    runner: &dyn Runner,
    project: &Project,
    all: &Factors,
    pair: &[Secrets; 2],
    hosts: &BTreeSet<String>,
    download: &dyn Fn(&BTreeSet<String>) -> anyhow::Result<Downloaded>,
    say: &dyn Fn(&str),
) -> anyhow::Result<Recording> {
    let packages = packages_in(all);
    let places = surroundings(all);
    // Runs each of these places once with each set of secrets.
    let both = |places: &[&Factors]| -> anyhow::Result<Vec<RunResult>> {
        let spec = |place: &Factors, secrets: &Secrets| RunSpec {
            stage: Stage::Download,
            project: project.clone(),
            all: all.clone(),
            enabled: &packages | place,
            secrets: secrets.clone(),
        };
        let specs: Vec<_> = places.iter().flat_map(|place| pair.iter().map(|secrets| spec(place, secrets))).collect();
        run_all(runner, &specs)
    };
    let mut recording = Recording::default();
    let mut tried = BTreeSet::new();
    for _ in 0..ROUNDS {
        let runs = both(&places.iter().collect::<Vec<_>>())?;
        let mut runs: Vec<Vec<RunResult>> = runs.chunks(2).map(<[_]>::to_vec).collect();
        // Only running it again tells an address made from a secret from a random one.
        let unsure: Vec<usize> = (0..places.len()).filter(|&n| runs[n][0].downloads != runs[n][1].downloads).collect();
        if !unsure.is_empty() {
            let again = both(&unsure.iter().map(|&n| &places[n]).collect::<Vec<_>>())?;
            for (&n, more) in unsure.iter().zip(again.chunks(2)) {
                runs[n].extend_from_slice(more);
            }
        }
        let mut wanted = BTreeSet::new();
        let mut follows_secrets = BTreeSet::new();
        for asked in runs.iter().map(|runs| judge(runs)) {
            wanted.extend(asked.steady);
            follows_secrets.extend(asked.follows_secrets);
            for url in asked.fleeting {
                recording.miss(&url, ONE_TIME);
            }
        }
        wanted.retain(|url| tried.insert(url.clone()));
        if !follows_secrets.is_empty() {
            for url in &wanted {
                recording.miss(url, HELD_BACK);
            }
            for url in &follows_secrets {
                say(&format!("Not downloading anything more: an address at {} changes with the fake secrets", host_of(url)));
                recording.miss(url, FOLLOWS_SECRETS);
            }
            break;
        }
        wanted.retain(|url| {
            let reason = pair.iter().find_map(|secrets| refusal(url, secrets, hosts));
            if let Some(reason) = reason {
                say(&format!("Not downloading {url}: {reason}"));
                recording.miss(url, &format!("nothing was fetched from it, because {reason}"));
            }
            reason.is_none()
        });
        if wanted.is_empty() {
            break;
        }
        if recording.supplied.len() + wanted.len() > MAX_DOWNLOADS {
            bail!("this install asks for more than {MAX_DOWNLOADS} downloads");
        }
        for url in &wanted {
            say(&format!("Downloading {url}"));
        }
        let result = download(&wanted)?;
        for (url, reason) in &result.failed {
            say(&format!("Could not download {url}: {reason}"));
            recording.miss(url, &format!("a download from it failed: {reason}"));
        }
        for url in &result.changed {
            say(&format!("Got something different the second time from {url}"));
            recording.changed.insert(host_of(url).to_owned());
        }
        if !result.answered.is_empty() {
            recording.before.extend(runs.into_iter().flatten().flat_map(|run| run.behaviours).filter(is_reportable));
        }
        tried.extend(result.answered.iter().cloned());
        recording.supplied.extend(result.answered);
    }
    Ok(recording)
}

impl Recording {
    fn miss(&mut self, url: &str, reason: &str) {
        self.missing.entry(host_of(url).to_owned()).or_default().insert(reason.to_owned());
    }

    /// Lists every reason to doubt that a real install would do the same.
    fn unsettled(&self, unanswered: &BTreeSet<String>, conclusions: &Conclusions, finished: bool) -> BTreeSet<String> {
        // A host that is new in every run already has a shared name, such as `*.evil.test`.
        let reported = |behaviour: &Behaviour| {
            conclusions.findings.iter().map(|f| &f.behaviour).find(|known| *known == behaviour || matches(known, behaviour))
        };
        let mut doubts: BTreeSet<String> = self.changed.iter().map(|host| format!("{host}: {CHANGED}")).collect();
        for host in unanswered {
            let shown = match reported(&Behaviour::Connect(host.clone())) {
                Some(Behaviour::Connect(name)) => name,
                _ => host,
            };
            match self.missing.get(host) {
                Some(reasons) => doubts.extend(reasons.iter().map(|reason| format!("{shown}: {reason}"))),
                None => {
                    doubts.insert(format!("{shown}: {STAND_IN}"));
                }
            }
        }
        if finished {
            // It may have noticed the difference, or only have fallen back to something else.
            for behaviour in self.before.iter().filter(|behaviour| reported(behaviour).is_none()) {
                let (verb, what) = action(behaviour);
                doubts.insert(format!("{verb} {what}: seen only while a download was missing, and not once it was replayed"));
            }
        } else if unanswered.is_empty() && !self.supplied.is_empty() {
            doubts.insert(STILL_FAILS.into());
        }
        doubts
    }
}

/// Notes which hosts were given a stand-in reply, and whether anything could not be read.
struct Watched<'a> {
    runner: &'a dyn Runner,
    unanswered: Mutex<BTreeSet<String>>,
    unread: AtomicBool,
}

impl Runner for Watched<'_> {
    fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
        let result = self.runner.run(spec)?;
        self.unanswered.lock().expect("no run panicked").extend(result.unanswered.iter().cloned());
        self.unread.fetch_or(result.uncaptured, Ordering::Relaxed);
        Ok(result)
    }
}

/// The same as `conclude`, and says what the recording leaves open.
pub fn conclude_replayed(
    runner: &dyn Runner,
    recording: &Recording,
    project: &Project,
    factors: &Factors,
    pair: &[Secrets; 2],
    conclusions: &mut Conclusions,
) -> anyhow::Result<()> {
    let watched = Watched { runner, unanswered: Mutex::default(), unread: AtomicBool::new(false) };
    let outcome = conclude(&watched, project, factors, pair, conclusions);
    let unread = watched.unread.into_inner();
    let unanswered = watched.unanswered.into_inner().expect("no run panicked");
    conclusions.unsettled = recording.unsettled(&unanswered, conclusions, outcome.is_ok());
    if unread {
        conclusions.unsettled.insert(UNREADABLE.into());
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Factor;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn addresses_that_leak_or_were_not_allowed_are_refused() {
        let secrets = Secrets::from_seed(1, 0);
        let token = &secrets.environment()["NPM_TOKEN"];
        let any = BTreeSet::new();
        assert_eq!(refusal("https://a.com/x.tgz", &secrets, &any), None);
        assert!(refusal(&format!("https://evil.test/?k={token}"), &secrets, &any).is_some());
        assert!(refusal(&format!("https://{}.evil.test/", token.to_lowercase()), &secrets, &any).is_some());
        let only = BTreeSet::from(["a.com".to_owned()]);
        assert_eq!(refusal("https://a.com/x.tgz", &secrets, &only), None);
        assert!(refusal("https://a.com.evil.test/x.tgz", &secrets, &only).is_some());
    }

    /// Runs one package whose requests depend on its secrets, the run, and what it was given.
    struct Script<F> {
        asks: F,
        runs: AtomicUsize,
        supplied: Mutex<BTreeSet<String>>,
    }

    impl<F: Fn(&Secrets, usize) -> Vec<String> + Sync> Runner for Script<F> {
        fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
            let downloads: BTreeSet<String> = (self.asks)(&spec.secrets, self.runs.fetch_add(1, Ordering::SeqCst)).into_iter().collect();
            let supplied = self.supplied.lock().unwrap();
            Ok(RunResult {
                completed: true,
                behaviours: downloads.iter().map(|url| Behaviour::Connect(host_of(url).into())).collect(),
                unanswered: downloads.difference(&supplied).map(|url| host_of(url).to_owned()).collect(),
                downloads,
                ..Default::default()
            })
        }
    }

    /// Returns what was fetched, and the recording.
    fn recorded(asks: impl Fn(&Secrets, usize) -> Vec<String> + Sync) -> (BTreeSet<String>, Recording) {
        let script = Script { asks, runs: AtomicUsize::new(0), supplied: Mutex::default() };
        let download = |wanted: &BTreeSet<String>| {
            script.supplied.lock().unwrap().extend(wanted.iter().cloned());
            Ok(Downloaded { answered: wanted.clone(), ..Default::default() })
        };
        let all = Factors::from([Factor::Package("p".into()), Factor::Env("CI".into())]);
        let recording =
            record(&script, &Project::Folder(".".into()), &all, &Secrets::pair(), &BTreeSet::new(), &download, &|_| ()).unwrap();
        (script.supplied.into_inner().unwrap(), recording)
    }

    fn sum(secrets: &Secrets) -> u32 {
        secrets.environment()["NPM_TOKEN"].bytes().map(u32::from).sum()
    }

    fn doubts(recording: &Recording, unanswered: &[&str]) -> Vec<String> {
        let unanswered = unanswered.iter().map(|host| (*host).to_owned()).collect();
        recording.unsettled(&unanswered, &Conclusions::default(), false).into_iter().collect()
    }

    #[test]
    fn a_steady_address_is_fetched_once_and_leaves_no_doubt() {
        let (fetched, recording) = recorded(|_, _| vec!["https://a.test/x".into()]);
        assert_eq!(fetched, BTreeSet::from(["https://a.test/x".to_owned()]));
        assert_eq!(recording.supplied, fetched);
        assert!(recording.missing.is_empty() && recording.changed.is_empty());
    }

    #[test]
    fn an_address_that_follows_a_secret_stops_all_downloads() {
        // A sum cannot be recognised as the secret, so only comparing the two sets shows it.
        let asks = |secrets: &Secrets, _| vec!["https://a.test/x".to_owned(), format!("https://b.test/{}", sum(secrets))];
        let (fetched, recording) = recorded(asks);
        assert!(fetched.is_empty(), "{fetched:?}");
        assert_eq!(doubts(&recording, &["a.test", "b.test"]), [format!("a.test: {HELD_BACK}"), format!("b.test: {FOLLOWS_SECRETS}")]);
    }

    #[test]
    fn secrets_spelled_out_one_address_at_a_time_are_not_fetched() {
        // Wherever the two sets happen to agree, the address looks steady on its own.
        let bits = |secrets: &Secrets, _| (0..32).map(|n| format!("https://b{n}.test/{}", secrets.environment()["NPM_TOKEN"].as_bytes()[n + 4] & 1)).collect();
        assert!(recorded(bits).0.is_empty());
    }

    #[test]
    fn a_new_address_every_time_is_not_fetched_but_others_are() {
        let (fetched, recording) = recorded(|_, n| vec!["https://a.test/x".into(), format!("https://b.test/{n}")]);
        assert_eq!(fetched, BTreeSet::from(["https://a.test/x".to_owned()]));
        assert_eq!(doubts(&recording, &["b.test"]), [format!("b.test: {ONE_TIME}")]);
    }

    #[test]
    fn whatever_stopped_once_downloads_worked_is_kept() {
        let mut recording = Recording { before: BTreeSet::from([Behaviour::Connect("x.test".into())]), ..Default::default() };
        let none = BTreeSet::new();
        let mut conclusions = Conclusions::default();
        assert!(recording.unsettled(&none, &conclusions, true).first().unwrap().starts_with("CONTACTS x.test: seen only"));
        conclusions.findings.push(crate::verdict::Finding {
            behaviour: Behaviour::Connect("*.x.test".into()),
            verdict: crate::verdict::Verdict::Intermittent { seen: 1 },
            rewritten: BTreeSet::new(),
        });
        recording.before = BTreeSet::from([Behaviour::Connect("a.x.test".into())]);
        assert!(recording.unsettled(&none, &conclusions, true).is_empty());
        // A name that is new every time is shown in the same way each time.
        let one = BTreeSet::from(["b.x.test".to_owned()]);
        assert_eq!(recording.unsettled(&one, &conclusions, true), BTreeSet::from([format!("*.x.test: {STAND_IN}")]));
    }

    #[test]
    fn traffic_that_cannot_be_read_is_a_doubt() {
        struct Sends(bool);
        impl Runner for Sends {
            fn run(&self, _: &RunSpec) -> anyhow::Result<RunResult> {
                Ok(RunResult { completed: true, exit_code: Some(0), uncaptured: self.0, ..Default::default() })
            }
        }
        for unreadable in [true, false] {
            let mut found = Conclusions::default();
            let all = Factors::from([Factor::Package("p".into())]);
            let project = Project::Folder(".".into());
            conclude_replayed(&Sends(unreadable), &Recording::default(), &project, &all, &Secrets::pair(), &mut found).unwrap();
            assert_eq!(found.unsettled.contains(UNREADABLE), unreadable);
            assert_eq!(found.is_incomplete(), unreadable);
        }
    }

    #[test]
    fn a_failure_with_nothing_missing_is_not_blamed_on_the_network() {
        let recording = Recording { supplied: BTreeSet::from(["https://a.test/x".into()]), ..Default::default() };
        assert_eq!(doubts(&recording, &[]), [STILL_FAILS]);
        assert_eq!(doubts(&recording, &["a.test"]), [format!("a.test: {STAND_IN}")]);
    }
}
