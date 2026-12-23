//! Writes what was found in plain words, claiming no more than was shown.

use crate::{
    docker::Package,
    influence::Influence,
    model::{Behaviour, Factor, Factors},
    verdict::{Finding, REPEATS, Verdict},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

const LIMITS: &str = "This covers one tested setup: Linux, a fake internet and fake secrets. \
                      It does not mean a package is safe.";

pub fn render(packages: &[Package], findings: &[Finding], influence: &BTreeMap<String, Influence>) -> String {
    if packages.is_empty() {
        return format!("No package runs code during install.\n\n{LIMITS}\n");
    }
    let mut text = String::new();
    write_receipt(&mut text, packages, findings, influence).expect("writing to a string cannot fail");
    text
}

fn write_receipt(
    text: &mut String,
    packages: &[Package],
    findings: &[Finding],
    influence: &BTreeMap<String, Influence>,
) -> std::fmt::Result {
    if findings.is_empty() {
        writeln!(text, "No reportable behaviour seen.\n")?;
    }
    let mut named = BTreeSet::new();
    let mut unexplained = 0;
    for finding in findings {
        let (verb, what) = match &finding.behaviour {
            Behaviour::Connect(host) => ("CONTACTS", host),
            Behaviour::Read(path) => ("READS", path),
            Behaviour::Write(path) => ("WRITES", path),
            Behaviour::Delete(path) => ("DELETES", path),
            Behaviour::Exec(path) => ("RUNS", path),
        };
        let verdict = match &finding.verdict {
            Verdict::Proven { .. } => "PROVEN",
            Verdict::Intermittent { .. } => "INTERMITTENT",
            Verdict::Inconclusive { .. } => "INCONCLUSIVE",
        };
        writeln!(text, "{verb:<10}{:<46}{verdict}", printable(what))?;
        match &finding.verdict {
            Verdict::Proven { causes } => {
                for (n, cause) in causes.iter().enumerate() {
                    let label = if n == 0 { "Cause    " } else { "     or  " };
                    write_cause(text, label, cause, packages)?;
                    named.extend(cause.iter().filter_map(location));
                }
                if causes.len() == 1 {
                    writeln!(text, "  Evidence  present {REPEATS}/{REPEATS} runs with this alone, 0/{REPEATS} without it")?;
                } else {
                    writeln!(text, "  Evidence  each does it alone in {REPEATS}/{REPEATS} runs, 0/{REPEATS} without any")?;
                    writeln!(text, "            There are at least these causes; there may be others.")?;
                }
            }
            Verdict::Intermittent { seen } => {
                unexplained += 1;
                writeln!(text, "  Why       seen in only {seen} of {REPEATS} identical runs, so no cause is named")?;
            }
            Verdict::Inconclusive { reason } => {
                unexplained += 1;
                writeln!(text, "  Why       {}", printable(reason))?;
            }
        }
        if let Behaviour::Connect(host) = &finding.behaviour
            && let Some(influence) = influence.get(host)
        {
            let words = match influence {
                Influence::Influences { token_found: true } => "the fake token was found in what was sent",
                Influence::Influences { token_found: false } => "changing the fake token changed what was sent",
                Influence::NotObserved => "changing the fake token changed nothing that was sent",
                Influence::Inconclusive => "could not tell whether the token affects what was sent",
            };
            writeln!(text, "  Secret    {words}")?;
        }
        writeln!(text)?;
    }

    let list = |wanted: bool| -> Vec<String> {
        packages.iter().filter(|p| named.contains(p.location.as_str()) == wanted).map(describe).collect()
    };
    let (review, quiet) = (list(true), list(false));
    if !review.is_empty() {
        writeln!(text, "Review:   {}", review.join(", "))?;
    }
    if unexplained > 0 {
        let (noun, verb) = if unexplained == 1 { ("behaviour", "has") } else { ("behaviours", "have") };
        writeln!(text, "{unexplained} {noun} {verb} no proven cause, so no package is cleared of them.")?;
    } else if !quiet.is_empty() {
        let noun = if quiet.len() == 1 { "package" } else { "packages" };
        writeln!(text, "No reportable behaviour linked to {} {noun}: {}", quiet.len(), quiet.join(", "))?;
    }
    writeln!(text, "\n{LIMITS}")
}

fn write_cause(text: &mut String, label: &str, cause: &Factors, packages: &[Package]) -> std::fmt::Result {
    let names: Vec<String> = cause
        .iter()
        .filter_map(location)
        .map(|place| packages.iter().find(|p| p.location == place).map_or_else(|| printable(place), describe))
        .collect();
    let conditions: Vec<String> = cause
        .iter()
        .filter_map(|factor| match factor {
            Factor::Env(name) => Some(format!("{name} is set")),
            Factor::Package(_) => None,
        })
        .collect();
    let together = if names.len() > 1 { ", only together" } else { "" };
    if names.is_empty() {
        return writeln!(text, "  {label} {}", conditions.join(" and "));
    }
    writeln!(text, "  {label} {}{together}", names.join(" and "))?;
    if !conditions.is_empty() {
        writeln!(text, "  Only when {}", conditions.join(" and "))?;
    }
    Ok(())
}

fn location(factor: &Factor) -> Option<&str> {
    match factor {
        Factor::Package(location) => Some(location),
        Factor::Env(_) => None,
    }
}

/// The name comes from where the package is installed, because its own can lie.
fn describe(package: &Package) -> String {
    let steps: Vec<_> = package.location.split("/node_modules/").collect();
    let name = steps.last().copied().unwrap_or_default();
    let path = if steps.len() > 1 { format!(" ({})", steps.join(" > ")) } else { String::new() };
    printable(&format!("{name} {}{path}", package.version))
}

/// Paths and names come from the code under test, so they may hold terminal commands.
fn printable(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { c.escape_default().to_string() } else { c.to_string() }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::{Behaviour, Factor, Factors},
        verdict::Verdict,
    };

    fn package(location: &str) -> Package {
        let name = location.rsplit("node_modules/").next().unwrap().to_owned();
        Package { location: location.into(), name, version: "1.2.3".into() }
    }

    fn set(names: &[&str]) -> Factors {
        names
            .iter()
            .map(|n| if *n == "CI" { Factor::Env("CI".into()) } else { Factor::Package((*n).into()) })
            .collect()
    }

    fn finding(behaviour: Behaviour, verdict: Verdict) -> Finding {
        Finding { behaviour, verdict }
    }

    fn contact(verdict: Verdict) -> Finding {
        finding(Behaviour::Connect("x.test".into()), verdict)
    }

    fn proven(causes: &[&[&str]]) -> Verdict {
        Verdict::Proven { causes: causes.iter().map(|c| set(c)).collect() }
    }

    fn receipt(findings: &[Finding], influence: Option<Influence>) -> String {
        let packages = [package("a"), package("b"), package("a/node_modules/deep")];
        render(&packages, findings, &influence.map(|i| ("x.test".into(), i)).into_iter().collect())
    }

    #[test]
    fn a_proven_cause_shows_its_evidence_and_path() {
        let text = receipt(&[contact(proven(&[&["a/node_modules/deep", "CI"]]))], Some(Influence::Influences { token_found: true }));
        assert_eq!(
            text,
            "\
CONTACTS  x.test                                        PROVEN
  Cause     deep 1.2.3 (a > deep)
  Only when CI is set
  Evidence  present 5/5 runs with this alone, 0/5 without it
  Secret    the fake token was found in what was sent

Review:   deep 1.2.3 (a > deep)
No reportable behaviour linked to 2 packages: a 1.2.3, b 1.2.3

This covers one tested setup: Linux, a fake internet and fake secrets. It does not mean a package is safe.
"
        );
    }

    #[test]
    fn cooperating_and_alternative_causes_read_differently() {
        let together = receipt(&[contact(proven(&[&["a", "b"]]))], None);
        assert!(together.contains("  Cause     a 1.2.3 and b 1.2.3, only together\n"), "{together}");
        let either = receipt(&[contact(proven(&[&["a"], &["b"]]))], None);
        assert!(either.contains("  Cause     a 1.2.3\n       or   b 1.2.3\n"), "{either}");
        assert!(either.contains("at least these causes"), "{either}");
    }

    #[test]
    fn every_kind_of_behaviour_has_a_verb() {
        for (behaviour, start) in [
            (Behaviour::Read("/p".into()), "READS     /p "),
            (Behaviour::Write("/p".into()), "WRITES    /p "),
            (Behaviour::Delete("/p".into()), "DELETES   /p "),
            (Behaviour::Exec("/p".into()), "RUNS      /p "),
        ] {
            let text = receipt(&[finding(behaviour, proven(&[&["a"]]))], None);
            assert!(text.starts_with(start), "{text}");
        }
    }

    #[test]
    fn secret_wording_matches_the_evidence() {
        for (influence, words) in [
            (Influence::Influences { token_found: false }, "changing the fake token changed what was sent"),
            (Influence::NotObserved, "changing the fake token changed nothing that was sent"),
            (Influence::Inconclusive, "could not tell whether the token affects what was sent"),
        ] {
            let text = receipt(&[contact(proven(&[&["a"]]))], Some(influence));
            assert!(text.contains(&format!("  Secret    {words}\n")), "{text}");
        }
    }

    #[test]
    fn unexplained_behaviour_clears_nobody() {
        let text = receipt(
            &[contact(Verdict::Inconclusive { reason: "because".into() }), finding(Behaviour::Write("/x".into()), Verdict::Intermittent { seen: 2 })],
            None,
        );
        assert!(text.contains("INCONCLUSIVE\n  Why       because\n"), "{text}");
        assert!(text.contains("INTERMITTENT\n  Why       seen in only 2 of 5 identical runs, so no cause is named\n"), "{text}");
        assert!(text.contains("2 behaviours have no proven cause, so no package is cleared of them.\n"), "{text}");
        assert!(!text.contains("No reportable behaviour linked"), "{text}");
    }

    #[test]
    fn quiet_projects_say_so() {
        assert!(receipt(&[], None).starts_with("No reportable behaviour seen.\n"));
        assert!(render(&[], &[], &BTreeMap::new()).starts_with("No package runs code during install.\n"));
    }

    #[test]
    fn control_characters_cannot_reach_the_terminal() {
        let text = receipt(&[finding(Behaviour::Write("/x\u{1b}[2J\n".into()), proven(&[&["a"]]))], None);
        assert!(!text.contains('\u{1b}') && text.contains("/x\\u{1b}[2J\\n"), "{text}");
    }
}
