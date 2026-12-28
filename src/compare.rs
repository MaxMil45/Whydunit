//! Compares two saved results, such as before and after an upgrade.
//!
//! Something missing from one result is only called new or gone when that result could have
//! shown it. Everything else is unsure, with the reason.

use crate::{
    baseline::{Baseline, Comparison, SecretChange, secret_change},
    conclude::Conclusions,
    influence::Influence,
    lockfile::Locked,
    model::Behaviour,
    pattern::matches,
    verdict::{Finding, Verdict},
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Change {
    New,
    Gone,
    Changed,
    Unsure,
    /// Seen in both results. This is not a promise that nothing else changed.
    InBoth,
}

#[derive(Debug, Serialize)]
pub struct Difference<'a> {
    pub behaviour: &'a Behaviour,
    pub change: Change,
    pub why: Option<&'static str>,
    pub before: Option<&'a Finding>,
    pub after: Option<&'a Finding>,
    pub new_secret: Option<NewSecret<'a>>,
}

/// An effect of the fake secrets on what is sent, which only the new result showed.
/// The secret test does not need a proven cause, so this is never held back for want of one.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct NewSecret<'a> {
    /// Found in what was sent. Empty if what was sent only changed with the secrets.
    pub found: BTreeSet<&'a str>,
    pub depends_on: BTreeSet<&'a str>,
    pub cause_proven: bool,
}

/// A dependency that is not the same in both lockfiles.
#[derive(Debug, Serialize)]
pub struct Moved<'a> {
    pub location: &'a str,
    pub before: Option<&'a Locked>,
    pub after: Option<&'a Locked>,
}

#[derive(Debug, Serialize)]
pub struct ScriptChange<'a> {
    pub location: &'a str,
    pub script: &'a str,
    pub before: Option<&'a str>,
    pub after: Option<&'a str>,
}

/// A file that an install script names, and that is not the same in both results.
/// `before` and `after` are checksums, and one is missing if only one result has the file.
#[derive(Debug, Serialize)]
pub struct FileChange<'a> {
    pub location: &'a str,
    pub file: &'a str,
    pub before: Option<&'a str>,
    pub after: Option<&'a str>,
}

#[derive(Debug, Serialize)]
pub struct ProcessChange<'a> {
    pub program: &'a str,
    pub change: Change,
}

#[derive(Serialize)]
pub struct Changes<'a> {
    version: &'static str,
    #[serde(skip)]
    pub(crate) old: &'a Baseline,
    #[serde(skip)]
    pub(crate) new: &'a Baseline,
    /// Why something missing from a result may still happen. Empty if both are complete.
    pub gaps: Vec<String>,
    /// These four are missing when a result does not hold what is needed to tell.
    pub dependencies: Option<Vec<Moved<'a>>>,
    pub scripts: Option<Vec<ScriptChange<'a>>>,
    pub files: Option<Vec<FileChange<'a>>>,
    pub processes: Option<Vec<ProcessChange<'a>>>,
    pub behaviours: Vec<Difference<'a>>,
}

impl Changes<'_> {
    /// Whether either investigation stopped before it was done.
    pub fn stopped(&self) -> bool {
        self.old.error.is_some() || self.new.error.is_some()
    }

    /// What `--fail-on-findings` fails for, by the same rules as `--baseline`.
    pub fn attention(&self) -> Comparison {
        self.old
            .compare(&self.new.packages, &self.new.conclusions)
    }
}

const NOT_COMPLETE: &str = "seen in only one result, but the comparison is incomplete";
pub(crate) const NOT_PROVEN: &str =
    "seen in only one result, with no proven cause, so it may just vary between runs";
const SIMILAR: &str = "the other result has a similar name, so this may be the same thing";
const CAUSE_LOST: &str = "seen in both, but a cause was proven in only one";
const CAUSE_UNCLEAR: &str =
    "seen in both with a different cause or secret result, but the comparison is incomplete";
const SECRET_UNCLEAR: &str = "seen in both, but a secret test gave no clear answer";
const NEW_CAUSE: &str = "the proven cause or its conditions are different";
const NEW_SECRETS: &str = "the effect of the fake secrets on what is sent is different";

pub fn compare<'a>(old: &'a Baseline, new: &'a Baseline) -> Changes<'a> {
    Changes {
        version: env!("CARGO_PKG_VERSION"),
        old,
        new,
        gaps: gaps("old", old).chain(gaps("new", new)).collect(),
        dependencies: old
            .locked
            .as_ref()
            .zip(new.locked.as_ref())
            .map(|(a, b)| moved(a, b)),
        scripts: scripts(old).zip(scripts(new)).map(|(a, b)| {
            let changed = both(&a, &b).filter(|(_, a, b)| a != b);
            changed
                .map(|(&(location, script), a, b)| ScriptChange {
                    location,
                    script,
                    before: a.copied(),
                    after: b.copied(),
                })
                .collect()
        }),
        files: files(old).zip(files(new)).map(|(a, b)| changed_files(&a, &b)),
        processes: processes(old, new),
        behaviours: behaviours(old, new),
    }
}

fn gaps(name: &str, side: &Baseline) -> impl Iterator<Item = String> {
    let c = &side.conclusions;
    let stopped = side
        .error
        .as_ref()
        .map(|e| format!("The {name} investigation stopped early: {e}"));
    let untested = c.untested.as_ref().map(|reason| {
        format!("The {name} result left something untested: {reason}")
    });
    let replayed = (!side.downloads.is_empty()).then(|| {
        format!(
            "The {name} result replayed {} downloads, and a real install may differ",
            side.downloads.len()
        )
    });
    let doubts = c
        .unsettled
        .iter()
        .map(move |doubt| format!("The {name} result is unresolved: {doubt}"));
    [stopped, untested, replayed].into_iter().flatten().chain(doubts)
}

/// Every key in either map, in order, with what each map has for it.
fn both<'m, K: Ord, V>(
    a: &'m BTreeMap<K, V>,
    b: &'m BTreeMap<K, V>,
) -> impl Iterator<Item = (&'m K, Option<&'m V>, Option<&'m V>)> {
    let keys: BTreeSet<&K> = a.keys().chain(b.keys()).collect();
    keys.into_iter()
        .map(move |key| (key, a.get(key), b.get(key)))
}

fn moved<'a>(
    old: &'a BTreeMap<String, Locked>,
    new: &'a BTreeMap<String, Locked>,
) -> Vec<Moved<'a>> {
    let same = |a: &Locked, b: &Locked| {
        // Lockfiles of different ages can use different kinds of checksum for one file.
        let kind = |text: &str| text.split_once('-').map(|(kind, _)| kind.to_owned());
        match (&a.contents, &b.contents) {
            (Some(x), Some(y)) if kind(x) == kind(y) => x == y,
            _ => a.version == b.version,
        }
    };
    both(old, new)
        .filter(|(_, a, b)| !a.zip(*b).is_some_and(|(a, b)| same(a, b)))
        .map(|(location, before, after)| Moved {
            location,
            before,
            after,
        })
        .collect()
}

/// Returns `None` if the text of the scripts was never saved.
fn scripts(side: &Baseline) -> Option<BTreeMap<(&str, &str), &str>> {
    // It may have stopped before it had looked for any.
    if side.error.is_some() && side.packages.is_empty() {
        return None;
    }
    let mut found = BTreeMap::new();
    for package in &side.packages {
        for (script, text) in package.scripts.as_ref()? {
            found.insert((package.location.as_str(), script.as_str()), text.as_str());
        }
    }
    Some(found)
}

type Files<'a> = BTreeMap<&'a str, &'a BTreeMap<String, String>>;

/// The files that each package's scripts name. `None` if they were never saved.
fn files(side: &Baseline) -> Option<Files<'_>> {
    if side.error.is_some() && side.packages.is_empty() {
        return None;
    }
    let each = side.packages.iter();
    each.map(|p| Some((p.location.as_str(), p.files.as_ref()?)))
        .collect()
}

/// A package that only one result has is left out, since its scripts are listed already.
fn changed_files<'a>(old: &Files<'a>, new: &Files<'a>) -> Vec<FileChange<'a>> {
    let mut changes = Vec::new();
    for (&location, &a) in old {
        let Some(&b) = new.get(location) else {
            continue;
        };
        let changed = both(a, b).filter(|(_, a, b)| a != b);
        changes.extend(changed.map(|(file, a, b)| FileChange {
            location,
            file,
            before: a.map(String::as_str),
            after: b.map(String::as_str),
        }));
    }
    changes
}

/// What to say about something that only one result has.
fn one_sided(old: &Baseline, new: &Baseline, is_new: bool) -> Change {
    let lacking = if is_new { old } else { new };
    // A replay on either side means that the two installs were not given the same things.
    let replayed = !old.downloads.is_empty() || !new.downloads.is_empty();
    if lacking.error.is_some() || lacking.conclusions.is_incomplete() || replayed {
        Change::Unsure
    } else if is_new {
        Change::New
    } else {
        Change::Gone
    }
}

fn processes<'a>(old: &'a Baseline, new: &'a Baseline) -> Option<Vec<ProcessChange<'a>>> {
    let (a, b) = (
        old.conclusions.processes.as_ref()?,
        new.conclusions.processes.as_ref()?,
    );
    // A program that only some runs start says nothing when it is missing.
    let changed = both(a, b).filter_map(|(program, a, b)| match (a, b) {
        (Some(true), None) => Some(ProcessChange {
            program,
            change: one_sided(old, new, false),
        }),
        (None, Some(true)) => Some(ProcessChange {
            program,
            change: one_sided(old, new, true),
        }),
        _ => None,
    });
    Some(changed.collect())
}

fn behaviours<'a>(old: &'a Baseline, new: &'a Baseline) -> Vec<Difference<'a>> {
    let index = |side: &'a Baseline| -> BTreeMap<&'a Behaviour, &'a Finding> {
        side.conclusions
            .findings
            .iter()
            .map(|f| (&f.behaviour, f))
            .collect()
    };
    let (a, b) = (index(old), index(new));
    let mut differences: Vec<_> = both(&a, &b)
        .map(|(&behaviour, before, after)| {
            let (before, after) = (before.copied(), after.copied());
            let (change, why) = match (before, after) {
                (Some(before), Some(after)) => shared(old, new, before, after),
                (one, other) => {
                    let finding = one.or(other).expect("one of them has it");
                    let others = if one.is_some() { &b } else { &a };
                    let similar =
                        |other: &&Behaviour| matches(other, behaviour) || matches(behaviour, other);
                    if one_sided(old, new, one.is_none()) == Change::Unsure {
                        (Change::Unsure, Some(NOT_COMPLETE))
                    } else if others.keys().any(similar) {
                        (Change::Unsure, Some(SIMILAR))
                    } else if matches!(finding.verdict, Verdict::Proven { .. }) {
                        (one_sided(old, new, one.is_none()), None)
                    } else {
                        (Change::Unsure, Some(NOT_PROVEN))
                    }
                }
            };
            Difference {
                behaviour,
                change,
                why,
                before,
                after,
                new_secret: after.and_then(|after| new_secret(old, new, after)),
            }
        })
        .collect();
    differences.sort_by_key(|d| {
        let contact = matches!(d.behaviour, Behaviour::Connect(_));
        (d.new_secret.is_none(), !contact)
    });
    differences
}

/// The secrets behind what was sent to a host, and `None` if they had no known effect.
fn secrets_sent<'a>(host: &str, c: &'a Conclusions) -> Option<[BTreeSet<&'a str>; 2]> {
    let each = c.by_cause.get(host).into_iter().flatten();
    let mut found = BTreeSet::new();
    let mut affected = false;
    for influence in each.map(|one| &one.influence).chain(c.influence.get(host)) {
        if let Influence::Influences { found: names } = influence {
            affected = true;
            found.extend(names.iter().map(String::as_str));
        }
    }
    let depends_on = c.depends_on.get(host).into_iter().flatten();
    affected.then(|| [found, depends_on.map(String::as_str).collect()])
}

fn new_secret<'a>(old: &Baseline, new: &'a Baseline, after: &Finding) -> Option<NewSecret<'a>> {
    let Behaviour::Connect(host) = &after.behaviour else {
        return None;
    };
    let [found, depends_on] = secrets_sent(host, &new.conclusions)?;
    if let Some([a, b]) = secrets_sent(host, &old.conclusions) {
        let mut names = found.iter().chain(&depends_on);
        if names.all(|name| a.contains(name) || b.contains(name)) {
            return None;
        }
    }
    Some(NewSecret {
        found,
        depends_on,
        cause_proven: matches!(after.verdict, Verdict::Proven { .. }),
    })
}

fn shared(
    old: &Baseline,
    new: &Baseline,
    before: &Finding,
    after: &Finding,
) -> (Change, Option<&'static str>) {
    let differs = |why| {
        let complete = [true, false].map(|is_new| one_sided(old, new, is_new) != Change::Unsure);
        if complete == [true, true] {
            (Change::Changed, Some(why))
        } else {
            (Change::Unsure, Some(CAUSE_UNCLEAR))
        }
    };
    match (&before.verdict, &after.verdict) {
        (Verdict::Proven { causes: a }, Verdict::Proven { causes: b }) => {
            if a.len() != b.len() || !a.iter().all(|cause| b.contains(cause)) {
                return differs(NEW_CAUSE);
            }
        }
        (Verdict::Proven { .. }, _) | (_, Verdict::Proven { .. }) => {
            return (Change::Unsure, Some(CAUSE_LOST));
        }
        _ => {}
    }
    // An investigation that stopped early has no secret results to compare.
    if old.error.is_some() || new.error.is_some() {
        return (Change::InBoth, None);
    }
    let (a, b) = (&old.conclusions, &new.conclusions);
    if secret_change(&before.behaviour, a, b) == SecretChange::Same {
        (Change::InBoth, None)
    } else if settled(&before.behaviour, a) && settled(&before.behaviour, b) {
        differs(NEW_SECRETS)
    } else {
        (Change::Unsure, Some(SECRET_UNCLEAR))
    }
}

/// Whether every secret test for this contact gave a clear answer.
fn settled(behaviour: &Behaviour, c: &Conclusions) -> bool {
    let Behaviour::Connect(host) = behaviour else {
        return true;
    };
    let each = c
        .by_cause
        .get(host)
        .into_iter()
        .flatten()
        .map(|one| &one.influence);
    let clear = each
        .chain(c.influence.get(host))
        .all(|i| *i != Influence::Inconclusive);
    let unnamed =
        matches!(c.influence.get(host), Some(Influence::Influences { found }) if found.is_empty());
    clear && c.influence.contains_key(host) && (!unnamed || c.depends_on.contains_key(host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::render_changes;
    use serde_json::{Value, json};

    fn contact(host: &str, package: &str) -> Value {
        json!({"behaviour": {"Connect": host}, "rewritten": [], "verdict": {"Proven": {"causes": [[{"Package": package}]]}}})
    }

    /// A finished result with `tool` and `other`, where these are the findings.
    fn result(tool: &str, other: &str, findings: &[Value]) -> Value {
        let influence: BTreeMap<_, _> = findings
            .iter()
            .filter_map(|f| f["behaviour"]["Connect"].as_str())
            .map(|host| (host, "NotObserved"))
            .collect();
        json!({
            "version": env!("CARGO_PKG_VERSION"), "error": null, "downloads": [], "findings": findings,
            "packages": [
                {"location": "tool", "name": "tool", "version": tool, "scripts": {"postinstall": "node a.js"}, "files": {"a.js": "1"}},
                {"location": "other", "name": "other", "version": other, "scripts": {"install": "node b.js"}, "files": {"b.js": "2"}},
            ],
            "locked": {
                "tool": {"version": tool, "contents": format!("sha512-tool{tool}")},
                "other": {"version": other, "contents": format!("sha512-other{other}")},
            },
            "influence": influence, "by_cause": {}, "untested": null, "depends_on": {}, "unsettled": [],
            "processes": {"/usr/bin/sh": true},
        })
    }

    fn load(value: &Value) -> Baseline {
        serde_json::from_value(value.clone()).unwrap()
    }

    fn check(old: &Value, new: &Value, expected: &[(&str, Change)]) -> String {
        let (old, new) = (load(old), load(new));
        let changes = compare(&old, &new);
        let found: Vec<_> = changes
            .behaviours
            .iter()
            .map(|d| (crate::receipt::action(d.behaviour).1, d.change))
            .collect();
        assert_eq!(found, expected);
        render_changes(&changes)
    }

    #[test]
    fn additions_removals_and_what_stayed_are_told_apart() {
        let mut old = result(
            "1.0.0",
            "1.0.0",
            &[contact("gone.test", "tool"), contact("same.test", "tool")],
        );
        let mut new = result(
            "2.0.0",
            "1.0.0",
            &[contact("new.test", "tool"), contact("same.test", "tool")],
        );
        old["processes"] = json!({"/usr/bin/sh": true, "/usr/bin/make": true, "/usr/bin/cc": true, "/tmp/x1": false});
        new["processes"] = json!({"/usr/bin/sh": true, "/usr/bin/curl": true, "/usr/bin/cc": false, "/tmp/x2": false});
        new["packages"][0]["scripts"] =
            json!({"preinstall": "node c.js", "postinstall": "node a.js\u{1b}[2J --now"});
        let text = check(
            &old,
            &new,
            &[
                ("gone.test", Change::Gone),
                ("new.test", Change::New),
                ("same.test", Change::InBoth),
            ],
        );
        for line in [
            "1 new, 1 gone, 0 changed, 0 unsure, 1 in both",
            "  tool  1.0.0 -> 2.0.0\n",
            "Only this dependency differs",
            "  ADDED    tool  preinstall: node c.js\n",
            r"now  node a.js\u{1b}[2J --now",
            "NEW  CONTACTS  new.test",
            "GONE  CONTACTS  gone.test",
            "  NEW     /usr/bin/curl\n",
            "  GONE    /usr/bin/make\n",
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
        assert!(
            !text.contains("/tmp/x")
                && !text.contains("/usr/bin/cc")
                && !text.contains("INCOMPLETE")
        );
    }

    #[test]
    fn nothing_different_is_said_plainly() {
        let same = result("1.0.0", "1.0.0", &[contact("same.test", "tool")]);
        let text = check(&same, &same, &[("same.test", Change::InBoth)]);
        assert!(
            text.contains("No difference was shown") && text.contains("No dependency differs"),
            "{text}"
        );
    }

    #[test]
    fn a_changed_file_behind_the_same_command_is_shown() {
        let old = result("1.0.0", "1.0.0", &[]);
        let mut new = old.clone();
        new["packages"][0]["files"] = json!({"a.js": "9", "b\u{1b}[2J.js": "3"});
        let text = check(&old, &new, &[]);
        for line in [
            "No install script was added, removed or reworded.",
            "  CHANGED  tool  a.js\n",
            "  ADDED    tool  b\\u{1b}[2J.js\n",
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
        assert!(!text.contains("No difference was shown in what"), "{text}");
        assert!(check(&new, &old, &[]).contains("  REMOVED  tool  b"));

        // A package that is new is listed with its scripts, so its files add nothing.
        let mut more = old.clone();
        more["packages"].as_array_mut().unwrap().push(json!(
            {"location": "extra", "name": "extra", "version": "1.0.0", "scripts": {"install": "node c.js"}, "files": {"c.js": "4"}}
        ));
        let text = check(&old, &more, &[]);
        assert!(text.contains("ADDED    extra  install") && !text.contains("extra  c.js"), "{text}");

        // Older results have no checksums, and that is never taken for "nothing changed".
        let mut older = old.clone();
        older["packages"][0].as_object_mut().unwrap().remove("files");
        for (a, b) in [(&older, &old), (&old, &older)] {
            let text = check(a, b, &[]);
            assert!(text.contains("were not compared, because a result does not hold their checksums"), "{text}");
            assert!(!text.contains("No difference was shown in what"), "{text}");
        }
    }

    #[test]
    fn an_incomplete_result_never_shows_that_something_is_gone_or_new() {
        let full = result("1.0.0", "1.0.0", &[contact("x.test", "tool")]);
        let empty = result("2.0.0", "1.0.0", &[]);
        for (key, value) in [
            ("error", json!("the install did not finish")),
            ("untested", json!("with the date moved, it fails")),
            ("unsettled", json!(["x.test: it changed"])),
            ("downloads", json!(["https://x.test/a"])),
        ] {
            let mut partial = empty.clone();
            partial[key] = value;
            partial["processes"] = json!({});
            for (old, new) in [(&full, &partial), (&partial, &full)] {
                let text = check(old, new, &[("x.test", Change::Unsure)]);
                assert!(text.starts_with("INCOMPLETE COMPARISON"), "{text}");
                assert!(text.contains("  UNSURE  /usr/bin/sh"), "{text}");
                assert!(
                    !text.contains("No difference") && !text.contains("GONE"),
                    "{text}"
                );
            }
        }
        // What a complete old result never did is new, even if the new one missed something.
        let mut partial = full.clone();
        partial["untested"] = json!("it fails");
        check(&empty, &partial, &[("x.test", Change::New)]);
        // Before the packages were read, no script can be called removed.
        let mut stopped = empty.clone();
        stopped["error"] = json!("Docker is not running");
        stopped["packages"] = json!([]);
        assert!(
            check(&full, &stopped, &[("x.test", Change::Unsure)])
                .contains("Install scripts were not compared")
        );
    }

    #[test]
    fn another_dependency_that_moved_is_not_hidden() {
        let old = result("1.0.0", "1.0.0", &[]);
        let new = result("2.0.0", "1.1.0", &[contact("x.test", "other")]);
        let text = check(&old, &new, &[("x.test", Change::New)]);
        assert!(
            text.contains("2 dependencies differ") && text.contains("any of them"),
            "{text}"
        );
        assert!(
            text.contains("Cause     other 1.1.0")
                && text.contains("Version   other  1.0.0 -> 1.1.0"),
            "{text}"
        );
        // The package behind it stayed the same, so its own code is not what changed.
        let new = result("2.0.0", "1.0.0", &[contact("x.test", "other")]);
        let text = check(&old, &new, &[("x.test", Change::New)]);
        assert!(
            text.contains("other is the same in both lockfiles"),
            "{text}"
        );
        // Older results did not save the lockfile, which must not read as "nothing moved".
        let mut older = old.clone();
        for key in ["locked", "processes"] {
            older.as_object_mut().unwrap().remove(key);
        }
        let text = check(&older, &new, &[("x.test", Change::New)]);
        assert!(
            text.contains("Dependencies were not compared")
                && text.contains("Processes were not compared"),
            "{text}"
        );
    }

    #[test]
    fn activity_that_varies_is_unsure_and_a_different_cause_is_a_change() {
        let sometimes = |host: &str| json!({"behaviour": {"Connect": host}, "rewritten": [], "verdict": {"Intermittent": {"seen": 2}}});
        let old = result(
            "1.0.0",
            "1.0.0",
            &[
                sometimes("m1.test"),
                contact("*.cdn.test", "tool"),
                contact("x.test", "tool"),
            ],
        );
        let new = result(
            "2.0.0",
            "1.0.0",
            &[
                sometimes("m2.test"),
                contact("a.cdn.test", "tool"),
                contact("x.test", "other"),
            ],
        );
        let unsure = |host| (host, Change::Unsure);
        let text = check(
            &old,
            &new,
            &[
                unsure("*.cdn.test"),
                unsure("a.cdn.test"),
                unsure("m1.test"),
                unsure("m2.test"),
                ("x.test", Change::Changed),
            ],
        );
        assert!(
            text.contains("Was       tool 1.0.0") && text.contains("Cause     other 1.0.0"),
            "{text}"
        );
        let mut leaks = old.clone();
        leaks["influence"]["x.test"] = json!({"Influences": {"found": ["NPM_TOKEN"]}});
        let (old, leaks) = (load(&old), load(&leaks));
        let changes = compare(&old, &leaks);
        assert_eq!(
            changes
                .behaviours
                .iter()
                .filter(|d| d.change == Change::Changed)
                .count(),
            1
        );
    }

    fn unproven(host: &str) -> Value {
        json!({"behaviour": {"Connect": host}, "rewritten": [], "verdict": {"Inconclusive": {"reason": "no \u{1b}cause"}}})
    }

    fn leak(names: &[&str]) -> Value {
        json!({"Influences": {"found": names}})
    }

    #[test]
    fn a_secret_sent_somewhere_new_comes_first_even_without_a_proven_cause() {
        let old = result("1.0.0", "1.0.0", &[]);
        let mut new = result(
            "2.0.0",
            "1.0.0",
            &[contact("a.test", "tool"), unproven("evil.test")],
        );
        new["influence"]["evil.test"] = leak(&["NPM_TOKEN\u{1b}"]);
        let expected = [("evil.test", Change::Unsure), ("a.test", Change::New)];
        let text = check(&old, &new, &expected);
        assert!(
            text.starts_with(
                "WARNING: fake secrets affected what was sent to 1 contact, which the old result did not show"
            ),
            "{text}"
        );
        for line in [
            "NEW RESULT ONLY  CONTACTS  evil.test  CAUSE NOT PROVEN\n",
            "  Why       no \\u{1b}cause\n",
            "  Secret    the fake NPM_TOKEN\\u{1b} was found in what was sent\n",
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
        // It is shown once, and nothing calls it proven or plays it down.
        assert_eq!(text.matches("evil.test").count(), 1, "{text}");
        assert!(
            !text.contains("may just vary") && !text.contains('\u{1b}'),
            "{text}"
        );
        let (a, b) = (load(&old), load(&new));
        let saved = serde_json::to_value(compare(&a, &b)).unwrap();
        assert_eq!(
            saved["behaviours"][0]["new_secret"],
            json!({"found": ["NPM_TOKEN\u{1b}"], "depends_on": [], "cause_proven": false})
        );
        assert_eq!(saved["behaviours"][1]["new_secret"], json!(null));

        // A gap in either result, or a similar name, is said but does not hide it.
        let mut partial = old.clone();
        partial["untested"] = json!("it fails");
        let text = check(
            &partial,
            &new,
            &[("evil.test", Change::Unsure), ("a.test", Change::Unsure)],
        );
        assert!(
            text.starts_with("WARNING")
                && text.contains("INCOMPLETE COMPARISON")
                && text.contains("  Compared  seen in only one result, but the comparison"),
            "{text}"
        );
        // One hidden in another form counts as well, without saying that it was found.
        new["influence"]["evil.test"] = leak(&[]);
        let text = check(&old, &new, &expected);
        assert!(
            text.starts_with("WARNING") && text.contains("secrets changed what was sent"),
            "{text}"
        );
        // Going back again sends nothing new.
        let text = check(
            &new,
            &old,
            &[("a.test", Change::Gone), ("evil.test", Change::Unsure)],
        );
        assert!(!text.contains("WARNING"), "{text}");
    }

    #[test]
    fn a_known_contact_that_starts_sending_a_secret_comes_first() {
        let before = |verdict: Value, influence: Value| {
            let mut value = result("1.0.0", "1.0.0", &[contact("a.test", "tool"), verdict]);
            value["influence"]["x.test"] = influence;
            value
        };
        let quiet = json!("NotObserved");
        let proven = contact("x.test", "tool");
        for (old, new, change, status) in [
            // The secret test was clear both times.
            (
                before(proven.clone(), quiet.clone()),
                before(proven.clone(), leak(&["NPM_TOKEN"])),
                Change::Changed,
                "CHANGED  CONTACTS  x.test  CAUSE PROVEN\n",
            ),
            // A cause was proven only before, which used to hide the secret.
            (
                before(proven.clone(), quiet.clone()),
                before(unproven("x.test"), leak(&["NPM_TOKEN"])),
                Change::Unsure,
                "IN BOTH RESULTS  CONTACTS  x.test  CAUSE NOT PROVEN\n",
            ),
            (
                before(proven.clone(), json!("Inconclusive")),
                before(proven.clone(), leak(&["NPM_TOKEN"])),
                Change::Unsure,
                "IN BOTH RESULTS  CONTACTS  x.test  CAUSE PROVEN\n",
            ),
            // Another secret is new too.
            (
                before(proven.clone(), leak(&["GITHUB_TOKEN"])),
                before(proven.clone(), leak(&["GITHUB_TOKEN", "NPM_TOKEN"])),
                Change::Changed,
                "CHANGED  CONTACTS  x.test  CAUSE PROVEN\n",
            ),
        ] {
            let text = check(&old, &new, &[("x.test", change), ("a.test", Change::InBoth)]);
            assert!(text.starts_with("WARNING") && text.contains(status), "{text}");
            assert!(text.contains("  Was       "), "{text}");
            assert_eq!(text.matches("CONTACTS  x.test").count(), 1, "{text}");
        }
        // What the old result already showed is not news.
        let same = before(unproven("x.test"), leak(&["NPM_TOKEN"]));
        let text = check(
            &same,
            &same,
            &[("a.test", Change::InBoth), ("x.test", Change::InBoth)],
        );
        assert!(!text.contains("WARNING"), "{text}");
    }

    #[test]
    fn one_file_with_two_kinds_of_checksum_has_not_moved() {
        let locked = |version: &str, contents: &str| {
            BTreeMap::from([(
                "a".to_owned(),
                Locked {
                    version: version.into(),
                    contents: Some(contents.into()),
                },
            )])
        };
        let count =
            |a: (&str, &str), b: (&str, &str)| moved(&locked(a.0, a.1), &locked(b.0, b.1)).len();
        assert_eq!(count(("1", "sha1-x"), ("1", "sha512-y")), 0);
        assert_eq!(count(("1", "sha512-x"), ("1", "sha512-y")), 1);
        assert_eq!(count(("?", "abc"), ("1", "abc")), 0);
    }
}
