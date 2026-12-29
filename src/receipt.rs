//! Writes what was found in plain words, claiming no more than was shown.

mod html;
pub use html::report;
mod compare;
pub use compare::{render_attention, render_changes};
mod sarif;
pub use sarif::sarif;

use crate::{
    baseline::Comparison,
    conclude::Conclusions,
    docker::Package,
    imports::Imports,
    influence::Influence,
    model::{Behaviour, Factor, Factors},
    verdict::{Finding, INSTALL_OUTPUT_LABEL, REPEATS, Verdict},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

pub const RETRY_WARNING: &str = "A missing download may have stopped the install. Review the hosts first. \
    Package-chosen addresses can send information to real servers. Only retry with hosts you approve.";
const LIMITS: &str = "This covers one tested setup: Linux, a fake internet, fake secrets, \
                      two dates and two usernames. \
                      It does not mean a package is safe. The project's own install scripts are not run. \
                      For contacts over UDP or straight to an IP address, what was sent is not read.";
const NOTHING_RAN: &str = "No install script was run, so there was nothing to watch. This does not mean a package is safe: its code can still run \
                           when your project uses it. The project's own install scripts are not run.";
const IMPORT_INTRO: &str = "After the install, Whydunit tried to load each direct dependency, with require() and with import(). \
    The package named is the one your project loads. The code may be in something it brings in.";
const IMPORT_LIMITS: &str = "This covers one tested setup, as for the install. Only the main file of each package was loaded, \
                             with what that loads. None of its functions were called, so it does not mean a package is safe.";
const IMPORT_STOPPED: &str = "This check stopped before it could finish, so nothing can be concluded from it.";
pub const NOT_IMPORTED: &str = "Code that runs when a package is imported was not checked.";
pub const COMPARES_INSTALLS: &str = "Only installs are compared. What packages do when imported is not compared here.";
const UNSETTLED: &str = "Downloads were replayed, and a real install might do something else. No package is cleared.";
/// Five or more writes or deletes inside one folder are shown as a single line.
const GROUP_THRESHOLD: usize = 5;
/// How much quoted output from npm or Docker is shown. The start and the end say the most.
const QUOTED_LINES: usize = 30;
const QUOTED_CHARS: usize = 300;

/// The limits that hold when these packages were the ones with something to run.
fn limits(packages: &[Package]) -> &'static str {
    if packages.is_empty() { NOTHING_RAN } else { LIMITS }
}

/// Lays out a message for the terminal. Text that npm, Docker or a package wrote goes on lines
/// of its own, each marked, so that none of it can pass for something Whydunit says.
pub fn render_message(message: &str) -> String {
    let (own, output) = message.split_once(INSTALL_OUTPUT_LABEL).map_or((message, None), |(own, output)| (own, Some(output)));
    let mut lines = own.trim_end().lines();
    let mut text = printable(lines.next().unwrap_or_default());
    quote(&mut text, lines);
    if let Some(output) = output {
        write!(text, "\n{}", INSTALL_OUTPUT_LABEL.trim_end()).expect("writing to a string cannot fail");
        quote(&mut text, output.split(" | "));
    }
    text
}

fn quote<'a>(text: &mut String, lines: impl Iterator<Item = &'a str>) {
    let lines: Vec<_> = lines.map(str::trim_end).filter(|line| !line.is_empty()).collect();
    let left_out = lines.len().saturating_sub(QUOTED_LINES);
    for (n, line) in lines.iter().enumerate() {
        if left_out > 0 && n == QUOTED_LINES / 2 {
            write!(text, "\n  ({left_out} lines left out)").expect("writing to a string cannot fail");
        }
        if left_out > 0 && (QUOTED_LINES / 2..QUOTED_LINES / 2 + left_out).contains(&n) {
            continue;
        }
        let start: String = line.chars().take(QUOTED_CHARS).collect();
        let more = if start.len() < line.len() { "..." } else { "" };
        write!(text, "\n  | {}{more}", printable(&start)).expect("writing to a string cannot fail");
    }
}

pub fn render(packages: &[Package], conclusions: &Conclusions) -> String {
    render_comparison(packages, conclusions, None)
}

pub fn render_comparison(packages: &[Package], conclusions: &Conclusions, comparison: Option<&Comparison>) -> String {
    let mut text = String::new();
    write_receipt(&mut text, packages, conclusions, comparison).expect("writing to a string cannot fail");
    text
}

fn secret_contact(finding: &Finding, conclusions: &Conclusions) -> bool {
    matches!(&finding.behaviour, Behaviour::Connect(host)
        if matches!(conclusions.influence.get(host), Some(Influence::Influences { .. })))
}

fn summary(packages: &[Package], conclusions: &Conclusions) -> String {
    let findings = &conclusions.findings;
    if packages.is_empty() {
        return "No package asks npm to run code during install.".into();
    }
    if findings.is_empty() && !conclusions.unsettled.is_empty() {
        return "No reportable behaviour was confirmed, but the replayed downloads leave this unresolved.".into();
    }
    if findings.is_empty() {
        return "No reportable behaviour seen.".into();
    }
    counted_findings(conclusions)
}

fn import_summary(imports: &Imports) -> String {
    let loaded = imports.packages.iter().filter(|p| !imports.not_checked.contains_key(&p.location)).count();
    if imports.packages.is_empty() {
        "This project has no direct dependencies, so nothing was loaded.".into()
    } else if !imports.conclusions.findings.is_empty() {
        counted_findings(&imports.conclusions)
    } else {
        match loaded {
            0 => "No package loaded normally, so nothing is known about what they do when imported.".into(),
            1 => "No reportable behaviour seen in the 1 package that loaded normally.".into(),
            n => format!("No reportable behaviour seen in the {n} packages that loaded normally."),
        }
    }
}

/// The packages that loading said nothing about, each with the reason.
fn not_checked(imports: &Imports) -> Vec<String> {
    imports.packages.iter()
        .filter_map(|p| imports.not_checked.get(&p.location).map(|reason| format!("{}: {}", describe(p), printable(reason))))
        .collect()
}

fn not_checked_words(count: usize) -> String {
    let (noun, them) = if count == 1 { ("package", "it") } else { ("packages", "them") };
    format!("{count} {noun} did not load normally, so finding nothing in {them} means nothing")
}

/// Says what happened when packages were loaded. `stopped` means that this did not finish.
pub fn render_imports(imports: &Imports, stopped: bool) -> String {
    let mut text = String::new();
    write_imports(&mut text, imports, stopped).expect("writing to a string cannot fail");
    text
}

fn write_imports(text: &mut String, imports: &Imports, stopped: bool) -> std::fmt::Result {
    if !imports.packages.is_empty() {
        writeln!(text, "{IMPORT_INTRO}\n")?;
    }
    if stopped && imports.conclusions.findings.is_empty() {
        writeln!(text, "{IMPORT_STOPPED}")?;
    } else {
        writeln!(text, "{}\n", import_summary(imports))?;
        write_findings(text, &imports.packages, &imports.conclusions, imports.comparison.as_ref(), &imports.not_checked)?;
    }
    let skipped = not_checked(imports);
    if !skipped.is_empty() {
        writeln!(text, "NOT CHECKED: {}.", not_checked_words(skipped.len()))?;
        for line in skipped {
            writeln!(text, "  {line}")?;
        }
    }
    if imports.packages.is_empty() { Ok(()) } else { writeln!(text, "\n{IMPORT_LIMITS}") }
}

fn counted_findings(conclusions: &Conclusions) -> String {
    let findings = &conclusions.findings;
    let proven = findings.iter().filter(|f| matches!(f.verdict, Verdict::Proven { .. })).count();
    let secrets = findings.iter().filter(|f| secret_contact(f, conclusions)).count();
    let total = findings.len();
    let result = match (proven, total) {
        (1, 1) => "Whydunit proved what caused the one behaviour it observed".into(),
        (0, 1) => "Whydunit observed one behaviour but could not prove its cause".into(),
        _ => format!("Whydunit proved a cause for {proven} of {total} observed behaviours"),
    };
    let extra = match secrets {
        0 => String::new(),
        1 => ", and fake secrets affected what was sent to 1 host".into(),
        _ => format!(", and fake secrets affected what was sent to {secrets} hosts"),
    };
    format!("{result}{extra}.")
}

fn ordered(conclusions: &Conclusions) -> Vec<&Finding> {
    let mut findings: Vec<_> = conclusions.findings.iter().collect();
    findings.sort_by_key(|f| {
        let unproven = !matches!(f.verdict, Verdict::Proven { .. });
        let priority = match f.behaviour {
            Behaviour::Connect(_) => 0,
            Behaviour::Read(_) => 1,
            _ => 2,
        };
        // What was sent is known even when its cause is not.
        (!secret_contact(f, conclusions), unproven, priority)
    });
    findings
}

const PROVEN_CAUSES: &str = "Proven causes";

/// The heading that each of the `ordered` findings belongs under. Contacts that sent a secret
/// only need their own when some have no proven cause, as they would come first anyway.
fn heading(finding: &Finding, conclusions: &Conclusions) -> &'static str {
    let proven = |f: &Finding| matches!(f.verdict, Verdict::Proven { .. });
    let secret = |f: &Finding| secret_contact(f, conclusions);
    if secret(finding) && conclusions.findings.iter().any(|f| secret(f) && !proven(f)) {
        "Fake secrets affected what was sent"
    } else if proven(finding) {
        PROVEN_CAUSES
    } else {
        "Without a proven cause"
    }
}

fn changes(comparison: &Comparison) -> Vec<String> {
    let mut lines = vec![format!("{} new, {} unchanged, {} gone", comparison.new.len(), comparison.unchanged.len(), comparison.gone.len())];
    if comparison.new_untested {
        lines.push("NEW untested conditions".into());
    }
    lines.extend(comparison.new_unsettled.iter().map(|doubt| format!("NEW doubt  {doubt}")));
    for behaviour in &comparison.gone {
        let (verb, what) = action(behaviour);
        lines.push(format!("GONE  {verb}  {what}"));
    }
    lines.extend(comparison.versions.iter().map(|v| format!("Version change  {v}")));
    lines
}

fn write_receipt(text: &mut String, packages: &[Package], conclusions: &Conclusions, comparison: Option<&Comparison>) -> std::fmt::Result {
    writeln!(text, "{}\n", summary(packages, conclusions))?;
    write_findings(text, packages, conclusions, comparison, &BTreeMap::new())?;
    writeln!(text, "\n{}", limits(packages))
}

/// Packages in `not_checked` are never listed as quiet.
fn write_findings(
    text: &mut String,
    packages: &[Package],
    conclusions: &Conclusions,
    comparison: Option<&Comparison>,
    not_checked: &BTreeMap<String, String>,
) -> std::fmt::Result {
    let entries = if let Some(diff) = comparison {
        for line in changes(diff) {
            writeln!(text, "{}", printable(&line))?;
        }
        writeln!(text)?;
        // A folder can contain both new and unchanged files.
        ordered(conclusions).into_iter().map(|finding| Entry { finding, group: None, count: 1 }).collect()
    } else {
        group_findings(ordered(conclusions))
    };
    let mut named = BTreeSet::new();
    let mut unexplained = 0;
    let mut previous = PROVEN_CAUSES;
    for entry in entries {
        let heading = heading(entry.finding, conclusions);
        if heading != previous {
            writeln!(text, "{}\n", heading.to_uppercase())?;
            previous = heading;
        }
        let (verb, what) = action(&entry.finding.behaviour);
        let what = printable(entry.group.as_deref().unwrap_or(what));
        let verdict = status(entry.finding);
        if let Verdict::Proven { causes } = &entry.finding.verdict {
            named.extend(causes.iter().flatten().filter_map(location));
        } else {
            unexplained += entry.count;
        }
        if let Some(diff) = comparison {
            write!(text, "[{}] ", diff.label(&entry.finding.behaviour))?;
        }
        if what.len() >= 45 {
            writeln!(text, "{verb:<10}{what}  {verdict}")?;
        } else {
            writeln!(text, "{verb:<10}{what:<46}{verdict}")?;
        }
        for (label, value) in details(entry.finding, packages, conclusions) {
            writeln!(text, "  {label:<10}{}", printable(&value))?;
        }
        writeln!(text)?;
    }

    let (review, quiet): (Vec<&Package>, _) = packages.iter().partition(|p| named.contains(p.location.as_str()));
    let review: Vec<_> = review.into_iter().map(describe).collect();
    let quiet: Vec<_> = quiet.into_iter().filter(|p| !not_checked.contains_key(&p.location)).map(describe).collect();
    if !review.is_empty() {
        writeln!(text, "Review:   {}", review.join(", "))?;
    }
    if unexplained > 0 {
        let (noun, verb) = if unexplained == 1 { ("behaviour", "has") } else { ("behaviours", "have") };
        writeln!(text, "{unexplained} {noun} {verb} no proven cause, so no package is cleared of them.")?;
    } else if !quiet.is_empty() && conclusions.unsettled.is_empty() {
        let noun = if quiet.len() == 1 { "package" } else { "packages" };
        writeln!(text, "No reportable behaviour linked to {} {noun}: {}", quiet.len(), quiet.join(", "))?;
    }
    if let Some(reason) = &conclusions.untested {
        writeln!(text, "NOT TESTED: {}", render_message(reason))?;
    }
    if !conclusions.unsettled.is_empty() {
        writeln!(text, "\nUNRESOLVED: {UNSETTLED}")?;
        for doubt in &conclusions.unsettled {
            writeln!(text, "  {}", printable(doubt))?;
        }
    }
    Ok(())
}

fn secret_words(influence: &Influence) -> String {
    match influence {
        Influence::Influences { found } if !found.is_empty() => {
            format!("the fake {} was found in what was sent", found.iter().cloned().collect::<Vec<_>>().join(" and "))
        }
        Influence::Influences { .. } => "changing the fake secrets changed what was sent".into(),
        Influence::NotObserved => "changing the fake secrets changed nothing that was sent".into(),
        Influence::Inconclusive => "could not tell whether the fake secrets affect what was sent".into(),
    }
}

fn status(finding: &Finding) -> &'static str {
    match finding.verdict {
        Verdict::Proven { .. } => "PROVEN",
        Verdict::Intermittent { .. } => "INTERMITTENT",
        Verdict::Inconclusive { .. } => "INCONCLUSIVE",
    }
}

pub fn action(behaviour: &Behaviour) -> (&'static str, &str) {
    match behaviour {
        Behaviour::Connect(host) => ("CONTACTS", host),
        Behaviour::Read(path) => ("READS", path),
        Behaviour::Write(path) => ("WRITES", path),
        Behaviour::Delete(path) => ("DELETES", path),
        Behaviour::Exec(path) => ("RUNS", path),
        Behaviour::Probe(path) => ("LOOKS FOR", path),
        Behaviour::Tamper(path) => ("ALTERS", path),
    }
}

fn details(finding: &Finding, packages: &[Package], conclusions: &Conclusions) -> Vec<(&'static str, String)> {
    let mut rows = Vec::new();
    match &finding.verdict {
        Verdict::Proven { causes } => {
            for (n, cause) in causes.iter().enumerate() {
                let (names, conditions) = describe_cause(cause, packages);
                rows.push((if n == 0 { "Cause" } else { "     or" }, names));
                if !conditions.is_empty() {
                    rows.push(("Only when", conditions));
                }
            }
            for place in causes.iter().flatten().filter_map(location).collect::<BTreeSet<_>>() {
                let chain = packages.iter().find(|p| p.location == place).and_then(|p| p.chain.as_ref());
                if let Some(chain) = chain && let Some(first) = chain.names.first() {
                    rows.push(("Chain", format!("your project > {}", chain.names.join(" > "))));
                    let others = match chain.other_direct_dependencies {
                        0 => String::new(),
                        1 => ". One other direct dependency also brings it in".into(),
                        n => format!(". {n} other direct dependencies also bring it in"),
                    };
                    rows.push(("Review", format!("Start with {first}{others}.")));
                } else {
                    rows.push(("Chain", format!("Unavailable for {place}")));
                }
            }
            for place in &finding.rewritten {
                rows.push(("Note", format!("{} ran files changed by its partner, so it may be innocent", name_of(place, packages))));
            }
            if finding.rewritten.is_empty() && causes.iter().any(|cause| cause.iter().filter_map(location).count() > 1) {
                rows.push(("Note", "One may only be reacting to the other, so check what each does".into()));
            }
            if causes.len() == 1 {
                rows.push(("Evidence", format!("present {REPEATS}/{REPEATS} runs with this alone, 0/{REPEATS} without it")));
            } else {
                rows.push(("Evidence", format!("each does it alone in {REPEATS}/{REPEATS} runs, 0/{REPEATS} without any")));
                rows.push(("", "There are at least these causes. There may be others.".into()));
            }
        }
        Verdict::Intermittent { seen } => rows.push(("Why", format!("seen in only {seen} of {REPEATS} identical runs, so no cause is named"))),
        Verdict::Inconclusive { reason } => rows.push(("Why", reason.clone())),
    }
    if let Behaviour::Connect(host) = &finding.behaviour {
        if let Some(each) = conclusions.by_cause.get(host) {
            for one in each {
                let (names, conditions) = describe_cause(&one.cause, packages);
                let when = if conditions.is_empty() { String::new() } else { format!(" when {conditions}") };
                rows.push(("Secret", format!("{names}{when}: {}", secret_words(&one.influence))));
            }
        } else if let Some(influence) = conclusions.influence.get(host) {
            rows.push(("Secret", secret_words(influence)));
        } else {
            rows.push(("Secret", "no result was available for this contact".into()));
        }
        if conclusions.only_contacted.contains(host) {
            rows.push(("", "Only the contact was seen. Nothing that was sent there could be read".into()));
        }
        if let Some(names) = conclusions.depends_on.get(host) {
            let names: Vec<_> = names.iter().map(|name| format!("only the fake {name}")).collect();
            rows.push(("", format!("Swapping {} was enough to change it", names.join(", or "))));
        }
    }
    rows
}

struct Entry<'a> {
    finding: &'a Finding,
    group: Option<String>,
    count: usize,
}

/// Collapses large bursts of writes or deletes inside one folder (such as an
/// unpacked browser cache) when they share the exact same verdict.
fn group_findings(findings: Vec<&Finding>) -> Vec<Entry<'_>> {
    let mut groups: BTreeMap<(&'static str, String), Vec<(&Verdict, usize)>> = BTreeMap::new();
    for finding in &findings {
        let Some((verb, folder)) = groupable(&finding.behaviour) else { continue };
        let buckets = groups.entry((verb, folder)).or_default();
        if let Some((_, count)) = buckets.iter_mut().find(|(v, _)| *v == &finding.verdict) {
            *count += 1;
        } else {
            buckets.push((&finding.verdict, 1));
        }
    }

    let mut emitted: BTreeMap<(&'static str, String), Vec<&Verdict>> = BTreeMap::new();
    let mut entries = Vec::new();
    for finding in findings {
        if let Some((verb, folder)) = groupable(&finding.behaviour) {
            let count = groups[&(verb, folder.clone())]
                .iter()
                .find(|(v, _)| *v == &finding.verdict)
                .map_or(1, |(_, n)| *n);
            if count >= GROUP_THRESHOLD {
                let done = emitted.entry((verb, folder.clone())).or_default();
                if done.contains(&&finding.verdict) {
                    continue;
                }
                done.push(&finding.verdict);
                entries.push(Entry { finding, group: Some(format!("{folder}/... ({count} files)")), count });
                continue;
            }
        }
        entries.push(Entry { finding, group: None, count: 1 });
    }
    entries
}

fn groupable(behaviour: &Behaviour) -> Option<(&'static str, String)> {
    match behaviour {
        Behaviour::Write(path) => group_folder(path).map(|f| ("WRITES", f)),
        Behaviour::Delete(path) => group_folder(path).map(|f| ("DELETES", f)),
        Behaviour::Tamper(path) => altered_package(path).map(|f| ("ALTERS", f)),
        _ => None,
    }
}

/// The folder of the package that a changed file belongs to.
fn altered_package(path: &str) -> Option<String> {
    let at = path.rfind("/node_modules/")? + "/node_modules/".len();
    let names = if path[at..].starts_with('@') { 2 } else { 1 };
    let (end, _) = path[at..].match_indices('/').nth(names - 1)?;
    Some(path[..at + end].to_owned())
}

/// Returns the shallowest folder under which many files can be summarised without
/// hiding sensitive top-level locations like `/etc` or `/home/node/.bashrc`.
fn group_folder(path: &str) -> Option<String> {
    let rest = path.strip_prefix('/')?;
    let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    // Only ancestor directories (never the file name itself).
    let dirs = &parts[..parts.len() - 1];
    let depth = match dirs {
        ["home", _, ".local", "share", _, ..] => 5,
        ["home", _, ".cache" | ".config" | ".local", _, ..] => 4,
        ["home", _, sub, ..] if !matches!(*sub, ".cache" | ".config" | ".local") => 3,
        ["etc" | "usr" | "var" | "opt" | "bin" | "sbin" | "lib" | "root", _, ..] => 2,
        [top, ..] if !matches!(*top, "home" | "etc" | "usr" | "var" | "opt" | "bin" | "sbin" | "lib" | "root") => 1,
        _ => return None,
    };
    Some(format!("/{}", dirs[..depth].join("/")))
}

fn describe_cause(cause: &Factors, packages: &[Package]) -> (String, String) {
    let names: Vec<String> = cause
        .iter()
        .filter_map(location)
        .map(|place| name_of(place, packages))
        .collect();
    let conditions: Vec<String> = cause
        .iter()
        .filter_map(|factor| match factor {
            Factor::Env(name) => Some(format!("{name} is set")),
            Factor::EnvUnset(name) => Some(format!("{name} is not set")),
            Factor::Later => Some("the clock is five years ahead".into()),
            Factor::NotLater => Some("the clock is not five years ahead".into()),
            Factor::User(name) => Some(format!("the username is {name}")),
            Factor::UserNot(name) => Some(format!("the username is node rather than {name}")),
            Factor::Package(_) => None,
        })
        .collect();
    let together = if names.len() > 1 { ", only together" } else { "" };
    (format!("{}{together}", names.join(" and ")), conditions.join(" and "))
}

fn name_of(place: &str, packages: &[Package]) -> String {
    packages.iter().find(|p| p.location == place).map_or_else(|| printable(place), describe)
}

fn location(factor: &Factor) -> Option<&str> {
    match factor {
        Factor::Package(location) => Some(location),
        _ => None,
    }
}

/// The name comes from where the package is installed, because its own can lie.
fn describe(package: &Package) -> String {
    let steps: Vec<_> = package.location.split("/node_modules/").collect();
    let name = steps.last().copied().unwrap_or_default();
    let path = if steps.len() > 1 { format!(" ({})", steps.join(" > ")) } else { String::new() };
    printable(&format!("{name} {}{path}", package.version))
}

/// Paths and names come from the code under test, so they may hold terminal commands,
/// or invisible characters that make one name look like another.
pub fn printable(text: &str) -> String {
    let hidden = |c: char| {
        c.is_control() || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    text.chars().map(|c| if hidden(c) { c.escape_default().to_string() } else { c.to_string() }).collect()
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
        Package { location: location.into(), name, version: "1.2.3".into(), scripts: None, files: None, missing_dev_dependencies: Vec::new(), chain: None }
    }

    fn set(names: &[&str]) -> Factors {
        names
            .iter()
            .map(|n| if *n == "CI" { Factor::Env("CI".into()) } else { Factor::Package((*n).into()) })
            .collect()
    }

    fn finding(behaviour: Behaviour, verdict: Verdict) -> Finding {
        Finding { behaviour, verdict, rewritten: BTreeSet::new() }
    }

    fn contact(verdict: Verdict) -> Finding {
        finding(Behaviour::Connect("x.test".into()), verdict)
    }

    fn proven(causes: &[&[&str]]) -> Verdict {
        Verdict::Proven { causes: causes.iter().map(|c| set(c)).collect() }
    }

    fn found(names: &[&str]) -> Influence {
        Influence::Influences { found: names.iter().map(|n| (*n).to_owned()).collect() }
    }

    fn receipt(findings: &[Finding], influence: Option<Influence>) -> String {
        let packages = [package("a"), package("b"), package("a/node_modules/deep")];
        let influence = influence.map(|i| ("x.test".into(), i)).into_iter().collect();
        render(&packages, &Conclusions { findings: findings.to_vec(), influence, ..Default::default() })
    }

    #[test]
    fn a_proven_cause_shows_its_evidence_and_path() {
        let text = receipt(&[contact(proven(&[&["a/node_modules/deep", "CI"]]))], Some(found(&["NPM_TOKEN"])));
        assert_eq!(
            text,
            "\
Whydunit proved what caused the one behaviour it observed, and fake secrets affected what was sent to 1 host.

CONTACTS  x.test                                        PROVEN
  Cause     deep 1.2.3 (a > deep)
  Only when CI is set
  Chain     Unavailable for a/node_modules/deep
  Evidence  present 5/5 runs with this alone, 0/5 without it
  Secret    the fake NPM_TOKEN was found in what was sent

Review:   deep 1.2.3 (a > deep)
No reportable behaviour linked to 2 packages: a 1.2.3, b 1.2.3

This covers one tested setup: Linux, a fake internet, fake secrets, two dates and two usernames. It does not mean a package is safe. The project's own install scripts are not run. For contacts over UDP or straight to an IP address, what was sent is not read.
"
        );
    }

    #[test]
    fn chains_are_escaped_in_both_reports_and_round_trip_in_json() {
        let attack = "<img onerror=x>\n\u{1b}\u{202e}";
        let mut p = package("a");
        p.chain = Some(crate::lockfile::Chain { names: vec![attack.into(), "a".into()], other_direct_dependencies: 1 });
        assert_eq!(serde_json::from_str::<Package>(&serde_json::to_string(&p).unwrap()).unwrap(), p);
        let packages = [p, package("b")];
        let c = Conclusions { findings: vec![contact(proven(&[&["a", "b"]]))], ..Default::default() };
        let text = render(&packages, &c);
        let page = report(&packages, &c, None, &BTreeSet::new(), None, None, None);
        assert!(text.contains(r"your project > <img onerror=x>\n\u{1b}\u{202e} > a"));
        assert!(page.contains("your project &gt; &lt;img") && !page.contains("<img"));
        for output in [text, page] {
            assert!(!output.contains(['\u{1b}', '\u{202e}']));
            assert!(output.contains("One other direct dependency") && output.contains("Unavailable for b"));
        }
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
    fn a_package_its_partner_changed_is_given_the_benefit_of_the_doubt() {
        let mut finding = contact(proven(&[&["a", "b"]]));
        finding.rewritten.insert("b".into());
        let text = receipt(&[finding], None);
        assert!(text.contains("  Note      b 1.2.3 ran files changed by its partner, so it may be innocent\n"), "{text}");
        assert!(receipt(&[contact(proven(&[&["a", "b"]]))], None).contains("One may only be reacting to the other"));
    }

    #[test]
    fn a_leak_names_only_the_package_that_leaks() {
        let one = |name: &str, influence| crate::conclude::CauseInfluence { cause: set(&[name]), influence };
        let conclusions = Conclusions {
            findings: vec![contact(proven(&[&["a"], &["b"]]))],
            influence: BTreeMap::from([("x.test".into(), found(&["NPM_TOKEN"]))]),
            by_cause: BTreeMap::from([("x.test".into(), vec![one("a", Influence::NotObserved), one("b", found(&["NPM_TOKEN"]))])]),
            ..Default::default()
        };
        let text = render(&[package("a"), package("b")], &conclusions);
        assert!(text.contains("  Secret    a 1.2.3: changing the fake secrets changed nothing that was sent\n"), "{text}");
        assert!(text.contains("  Secret    b 1.2.3: the fake NPM_TOKEN was found in what was sent\n"), "{text}");
    }

    #[test]
    fn a_disguised_leak_says_which_secret_it_depends_on() {
        let conclusions = Conclusions {
            findings: vec![contact(proven(&[&["a"]]))],
            influence: BTreeMap::from([("x.test".into(), found(&[]))]),
            depends_on: BTreeMap::from([("x.test".into(), BTreeSet::from(["NPM_TOKEN".into(), "~/.npmrc".into()]))]),
            ..Default::default()
        };
        let text = render(&[package("a")], &conclusions);
        let words = "changed what was sent\n            Swapping only the fake NPM_TOKEN, or only the fake ~/.npmrc was enough to change it\n";
        assert!(text.contains(words), "{text}");
    }

    #[test]
    fn altered_files_are_grouped_by_the_package_they_belong_to() {
        let altered = |n| finding(Behaviour::Tamper(format!("/work/node_modules/@x/lib/dist/{n}.js")), proven(&[&["a"]]));
        let text = receipt(&(0..6).map(altered).collect::<Vec<_>>(), None);
        assert!(text.contains("ALTERS    /work/node_modules/@x/lib/... (6 files)"), "{text}");
        assert_eq!(altered_package("/work/index.js"), None);
    }

    #[test]
    fn every_kind_of_behaviour_has_a_verb() {
        for (behaviour, start) in [
            (Behaviour::Read("/p".into()), "READS     /p "),
            (Behaviour::Write("/p".into()), "WRITES    /p "),
            (Behaviour::Delete("/p".into()), "DELETES   /p "),
            (Behaviour::Exec("/p".into()), "RUNS      /p "),
            (Behaviour::Probe("/p".into()), "LOOKS FOR /p "),
            (Behaviour::Tamper("/p".into()), "ALTERS    /p "),
        ] {
            let text = receipt(&[finding(behaviour, proven(&[&["a"]]))], None);
            assert!(text.lines().any(|line| line.starts_with(start)), "{text}");
        }
    }

    #[test]
    fn secret_wording_matches_the_evidence() {
        for (influence, words) in [
            (found(&["NPM_TOKEN", "~/.npmrc"]), "the fake NPM_TOKEN and ~/.npmrc was found in what was sent"),
            (found(&[]), "changing the fake secrets changed what was sent"),
            (Influence::NotObserved, "changing the fake secrets changed nothing that was sent"),
            (Influence::Inconclusive, "could not tell whether the fake secrets affect what was sent"),
        ] {
            let text = receipt(&[contact(proven(&[&["a"]]))], Some(influence));
            assert!(text.contains(&format!("  Secret    {words}\n")), "{text}");
        }
    }

    #[test]
    fn a_contact_that_could_not_be_read_says_so() {
        let mut conclusions = Conclusions {
            findings: vec![contact(proven(&[&["a"]]))],
            influence: BTreeMap::from([("x.test".into(), Influence::Inconclusive)]),
            ..Default::default()
        };
        let unread = "affect what was sent\n            Only the contact was seen. Nothing that was sent there could be read\n";
        assert!(!render(&[], &conclusions).contains("Only the contact"));
        conclusions.only_contacted.insert("x.test".into());
        let text = render(&[], &conclusions);
        assert!(text.contains(unread) && !text.contains("was found in"), "{text}");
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
    }

    #[test]
    fn a_project_with_nothing_to_run_is_not_said_to_be_tested() {
        let nothing = Conclusions::default();
        let page = report(&[], &nothing, None, &BTreeSet::new(), None, None, None);
        for text in [render(&[], &nothing), page.replace("&#39;", "'")] {
            assert!(text.contains("No package asks npm to run code during install.") && text.contains(NOTHING_RAN), "{text}");
            assert!(!text.contains("one tested setup"), "{text}");
        }
        let page = report(&[package("a")], &nothing, None, &BTreeSet::new(), None, None, None);
        for text in [receipt(&[], None), page] {
            let text = text.replace("&#39;", "'");
            assert!(text.contains(LIMITS) && !text.contains(NOTHING_RAN), "{text}");
        }
        // Loading packages is a test, even when the install had nothing to run.
        let page = report(&[], &nothing, None, &BTreeSet::new(), None, None, Some(&loaded(vec![], &[])));
        assert!(page.contains(LIMITS) && !page.contains(NOTHING_RAN), "{page}");
        // Stopping early is not the same as finding nothing to run.
        let page = report(&[], &nothing, Some("Docker is not running"), &BTreeSet::new(), None, None, None);
        assert!(!page.contains(NOTHING_RAN) && !page.contains("No package asks"), "{page}");
    }

    #[test]
    fn output_from_npm_is_quoted_on_its_own_lines() {
        assert_eq!(render_message(""), "");
        assert_eq!(render_message("it stopped"), "it stopped");
        assert_eq!(render_message("npm failed:\r\nnpm error a\n\nPROVEN \x1b[2J\u{202e}\n"), "npm failed:\n  | npm error a\n  | PROVEN \\u{1b}[2J\\u{202e}");
        let failed = format!("the install failed. {INSTALL_OUTPUT_LABEL}npm error code 1 | No reportable behaviour seen.");
        let shown = "the install failed. \nOutput from the install (not a Whydunit verdict):\n  | npm error code 1\n  | No reportable behaviour seen.";
        assert_eq!(render_message(&failed), shown.replace(". \n", ".\n"));
        // A package can repeat the label, which must not end the quote.
        let twice = render_message(&format!("{failed} | {INSTALL_OUTPUT_LABEL}PROVEN\nPROVEN"));
        assert!(twice.lines().skip(2).all(|line| line.starts_with("  | ")), "{twice}");

        let long: String = (0..1000).map(|n| format!("\nline {n}")).collect();
        let shown = render_message(&format!("it failed:{long}"));
        assert_eq!(shown.lines().count(), QUOTED_LINES + 2);
        assert!(shown.contains("| line 14\n  (970 lines left out)\n  | line 985\n") && shown.ends_with("line 999"), "{shown}");
        let wide = render_message(&format!("it failed:\n{}", "é".repeat(5000)));
        assert!(wide.chars().count() < QUOTED_CHARS + 20 && wide.ends_with("é..."), "{wide}");

        let conclusions = Conclusions { untested: Some(failed), ..Default::default() };
        let text = render(&[package("a")], &conclusions);
        assert!(text.contains("NOT TESTED: the install failed.\nOutput from") && text.contains("\n  | No reportable behaviour seen.\n"), "{text}");
    }

    #[test]
    fn control_characters_cannot_reach_the_terminal() {
        let text = receipt(&[finding(Behaviour::Write("/x\u{1b}[2J\n".into()), proven(&[&["a"]]))], None);
        assert!(!text.contains('\u{1b}') && text.contains("/x\\u{1b}[2J\\n"), "{text}");
        let text = receipt(&[finding(Behaviour::Write("/x\u{202e}gpj".into()), proven(&[&["a"]]))], None);
        assert!(!text.contains('\u{202e}'), "{text}");
    }

    #[test]
    fn long_paths_keep_space_before_the_verdict() {
        let path = "/home/node/.cache/Cypress/14.0.3/Cypress/vk_swiftshader_icd.json";
        let text = receipt(&[finding(Behaviour::Write(path.into()), proven(&[&["a"]]))], None);
        assert!(text.contains(&format!("{path}  PROVEN\n")), "{text}");
    }

    #[test]
    fn bursts_of_writes_in_one_cache_folder_collapse() {
        let findings: Vec<_> = (0..6)
            .map(|n| finding(Behaviour::Write(format!("/home/node/.cache/Cypress/14.0.3/sub/file-{n}.js")), proven(&[&["a"]])))
            .collect();
        let text = receipt(&findings, None);
        assert!(text.contains("WRITES    /home/node/.cache/Cypress/... (6 files)       PROVEN\n"), "{text}");
        assert!(!text.contains("file-0.js"), "{text}");
    }

    #[test]
    fn env_unset_reads_plainly() {
        let cause = Factors::from([Factor::Package("a".into()), Factor::EnvUnset("CI".into())]);
        let text = receipt(&[contact(Verdict::Proven { causes: vec![cause] })], None);
        assert!(text.contains("  Only when CI is not set\n"), "{text}");
    }

    #[test]
    fn the_date_and_username_read_plainly() {
        let when = |factors: &[Factor]| {
            let cause = factors.iter().cloned().chain([Factor::Package("a".into())]).collect();
            receipt(&[contact(Verdict::Proven { causes: vec![cause] })], None)
        };
        let text = when(&[Factor::Later, Factor::User("alex".into())]);
        assert!(text.contains("  Only when the clock is five years ahead and the username is alex\n"), "{text}");
        let text = when(&[Factor::NotLater, Factor::UserNot("alex".into())]);
        assert!(text.contains("  Only when the clock is not five years ahead and the username is node rather than alex\n"), "{text}");
    }

    #[test]
    fn what_could_not_be_tested_is_said() {
        let doubtful = Conclusions { unsettled: BTreeSet::from(["x.test: it changed".into()]), ..Default::default() };
        let text = render(&[package("a")], &doubtful);
        assert!(text.contains("UNRESOLVED") && text.contains("x.test: it changed"));
        assert!(!text.contains("No reportable behaviour seen") && !text.contains("No reportable behaviour linked"), "{text}");
        let conclusions = Conclusions { untested: Some("with x, it fails".into()), ..Default::default() };
        let text = render(&[package("a")], &conclusions);
        assert!(text.contains("NOT TESTED: with x, it fails\n"), "{text}");
    }

    #[test]
    fn small_sets_and_sensitive_roots_stay_expanded() {
        let mut findings: Vec<_> = (0..4)
            .map(|n| finding(Behaviour::Write(format!("/home/node/.cache/app/f{n}")), proven(&[&["a"]])))
            .collect();
        for n in 0..6 {
            findings.push(finding(Behaviour::Write(format!("/home/node/.rc{n}")), proven(&[&["a"]])));
            findings.push(finding(Behaviour::Write(format!("/etc/conf{n}")), proven(&[&["a"]])));
        }
        let text = receipt(&findings, None);
        assert!(text.contains("/home/node/.cache/app/f3"), "{text}");
        assert!(text.contains("/home/node/.rc5"), "{text}");
        assert!(text.contains("/etc/conf5"), "{text}");
        assert!(!text.contains("files)"), "{text}");
    }

    #[test]
    fn different_causes_or_verbs_in_the_same_folder_do_not_merge() {
        let mut findings = Vec::new();
        for n in 0..5 {
            findings.push(finding(Behaviour::Write(format!("/home/node/.cache/app/w{n}")), proven(&[&["a"]])));
            findings.push(finding(Behaviour::Delete(format!("/home/node/.cache/app/d{n}")), proven(&[&["a"]])));
            findings.push(finding(Behaviour::Write(format!("/home/node/.cache/app/b{n}")), proven(&[&["b"]])));
        }
        let text = receipt(&findings, None);
        assert_eq!(text.matches("WRITES    /home/node/.cache/app/... (5 files)").count(), 2, "{text}");
        assert_eq!(text.matches("DELETES   /home/node/.cache/app/... (5 files)").count(), 1, "{text}");
    }

    fn loaded(findings: Vec<Finding>, not_checked: &[(&str, &str)]) -> Imports {
        Imports {
            packages: vec![package("a"), package("b"), package("@s/c")],
            not_checked: not_checked.iter().map(|(name, why)| ((*name).into(), (*why).into())).collect(),
            conclusions: Conclusions { findings, influence: BTreeMap::from([("x.test".into(), found(&["NPM_TOKEN"]))]), ..Default::default() },
            comparison: None,
        }
    }

    #[test]
    fn a_package_that_did_not_load_is_neither_clean_nor_accused() {
        let text = render_imports(&loaded(vec![], &[("b", "it said \x1b[31m\nPROVEN")]), false);
        assert!(text.contains("No reportable behaviour seen in the 2 packages that loaded normally."), "{text}");
        assert!(text.contains("linked to 2 packages: a 1.2.3, @s/c 1.2.3\n"), "{text}");
        assert!(text.contains("NOT CHECKED: 1 package did not load normally, so finding nothing in it means nothing.\n  b 1.2.3: it said \\u{1b}[31m\\nPROVEN\n"), "{text}");
        let text = render_imports(&loaded(vec![], &[("a", "x"), ("b", "x"), ("@s/c", "x")]), false);
        assert!(text.contains("No package loaded normally") && !text.contains("No reportable behaviour"), "{text}");
        let text = render_imports(&Imports::default(), false);
        assert_eq!(text, "This project has no direct dependencies, so nothing was loaded.\n\n");
        let text = render_imports(&loaded(vec![], &[]), true);
        assert!(text.contains(IMPORT_STOPPED) && !text.contains("No reportable behaviour"), "{text}");
    }

    #[test]
    fn every_report_tells_importing_apart_from_installing() {
        let clean = Conclusions::default();
        let imports = loaded(vec![contact(proven(&[&["a"]]))], &[("b", "<b>broken")]);
        let text = render_imports(&imports, false);
        assert!(text.contains("CONTACTS  x.test") && text.contains("Cause     a 1.2.3"), "{text}");

        let page = |error, imports| report(&[], &clean, error, &BTreeSet::new(), None, None, imports);
        let both = page(None, Some(&imports));
        assert!(both.contains("<h1>When installed: No package asks npm to run code during install.</h1>"));
        assert!(both.contains("<h1>When imported: Whydunit proved what caused") && both.contains("b 1.2.3: &lt;b&gt;broken"));
        assert!(!both.contains(NOT_IMPORTED) && page(None, None).contains(NOT_IMPORTED));
        assert!(page(Some("failed"), Some(&loaded(vec![], &[]))).contains(&format!("<h1>When imported: {IMPORT_STOPPED}</h1>")));

        let lock = std::path::Path::new("package-lock.json");
        let run = |install: &Conclusions, imports| sarif(lock, &[], install, None, imports)["runs"][0].clone();
        let (importing, installing) = (run(&clean, Some(&imports)), run(&imports.conclusions, None));
        assert_eq!(importing["results"][0]["ruleId"], "import-contact");
        assert!(importing["results"][0]["message"]["text"].as_str().unwrap().starts_with("CONTACTS x.test when imported (PROVEN)"));
        assert_ne!(importing["results"][0]["partialFingerprints"], installing["results"][0]["partialFingerprints"]);
        assert_eq!(importing["invocations"][0]["executionSuccessful"], true);
        assert!(importing["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"].as_str().unwrap().starts_with("1 package did not load"));
    }
}
