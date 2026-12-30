//! Plain text for the difference between two results.

use super::*;
use crate::compare::{
    Change, Changes, Difference, ImportChanges, ImportsStatus, Moved, NOT_PROVEN,
    NotCheckedChange, PackageChange, ProcessChange,
};

/// Longer lists are cut short here. The JSON has everything.
const SHOWN: usize = 20;
const SCRIPT_SHOWN: usize = 300;

pub fn render_changes(changes: &Changes) -> String {
    let mut text = String::new();
    write_changes(&mut text, changes).expect("writing to a string cannot fail");
    text
}

/// Says what `--fail-on-findings` failed for, since some of it is only unsure above.
pub fn render_attention(changes: &Changes) -> String {
    let mut text = String::from("\nNEEDS ATTENTION, because it is new or changed\n");
    let show_phases = changes.imports.is_some();
    let install = changes.attention();
    if install.fails() {
        if show_phases {
            writeln!(text, "  WHEN INSTALLED").expect("writing to a string cannot fail");
        }
        write_attention_items(&mut text, &changes.behaviours, &install);
    }
    if let (Some(imports), Some(wanted)) = (&changes.imports, changes.import_attention())
        && wanted.fails()
    {
        writeln!(text, "  WHEN IMPORTED").expect("writing to a string cannot fail");
        write_attention_items(&mut text, &imports.behaviours, &wanted);
    }
    text
}

fn write_attention_items(text: &mut String, behaviours: &[Difference], wanted: &Comparison) {
    // These are already in order of importance.
    let mut lines: Vec<_> = behaviours
        .iter()
        .map(|d| d.behaviour)
        .filter(|behaviour| wanted.new.contains(behaviour))
        .map(|behaviour| {
            let (verb, target) = action(behaviour);
            format!("{verb}  {target}")
        })
        .collect();
    if wanted.new_untested {
        lines.push("something the new result could not test".into());
    }
    lines.extend(wanted.new_unsettled.iter().cloned());
    for one in lines.iter().take(SHOWN) {
        line(text, &format!("  {one}")).expect("writing to a string cannot fail");
    }
    write_rest(text, lines.len()).expect("writing to a string cannot fail");
}

/// Every line may hold text from a package, so none is written in any other way.
fn line(text: &mut String, value: &str) -> std::fmt::Result {
    writeln!(text, "{}", printable(value))
}

struct Section<'a> {
    old_packages: &'a [Package],
    old_conclusions: &'a Conclusions,
    new_packages: &'a [Package],
    new_conclusions: &'a Conclusions,
    dependencies: Option<&'a [Moved<'a>]>,
    package_changes: Option<&'a [PackageChange<'a>]>,
    behaviours: &'a [Difference<'a>],
}

fn install_section<'a>(changes: &'a Changes<'a>) -> Section<'a> {
    Section {
        old_packages: &changes.old.packages,
        old_conclusions: &changes.old.conclusions,
        new_packages: &changes.new.packages,
        new_conclusions: &changes.new.conclusions,
        dependencies: changes.dependencies.as_deref(),
        package_changes: None,
        behaviours: &changes.behaviours,
    }
}

fn import_section<'a>(changes: &'a Changes<'a>, imports: &'a ImportChanges<'a>) -> Option<Section<'a>> {
    let (old, new) = (changes.old.imports.as_ref()?, changes.new.imports.as_ref()?);
    Some(Section {
        old_packages: &old.packages,
        old_conclusions: &old.conclusions,
        new_packages: &new.packages,
        new_conclusions: &new.conclusions,
        dependencies: None,
        package_changes: Some(&imports.packages),
        behaviours: &imports.behaviours,
    })
}

fn count_behaviours(behaviours: &[Difference]) -> ([usize; 4], usize) {
    let count = |change| behaviours.iter().filter(|d| d.change == change).count();
    (
        [Change::New, Change::Gone, Change::Changed, Change::Unsure].map(count),
        count(Change::InBoth),
    )
}

fn write_changes(text: &mut String, changes: &Changes) -> std::fmt::Result {
    let install = install_section(changes);
    let imports = changes
        .imports
        .as_ref()
        .and_then(|i| import_section(changes, i).map(|s| (i, s)));
    write_secrets(text, &install, imports.as_ref().map(|(_, s)| s))?;
    if imports.is_some() {
        writeln!(text, "WHEN INSTALLED\n")?;
    }
    let (counts, shared) = count_behaviours(&changes.behaviours);
    if !changes.gaps.is_empty() {
        writeln!(text, "INCOMPLETE COMPARISON")?;
        for gap in &changes.gaps {
            line(text, &format!("  {gap}"))?;
        }
        writeln!(
            text,
            "What an incomplete result does not show may still happen.\n"
        )?;
    }
    for (name, c) in [("Old", &changes.old_coverage), ("New", &changes.new_coverage)] {
        let install = if c.install_incomplete { "incomplete" } else { "finished" };
        write!(text, "{name}: install {install}, ")?;
        match (c.import_targets, c.imports_not_checked, c.imports_incomplete) {
            (Some(total), Some(missed), Some(incomplete)) => {
                let status = if incomplete { "incomplete" } else { "finished" };
                writeln!(text, "imports {status} ({total} targeted, {missed} not checked)")?;
            }
            _ => writeln!(text, "imports not recorded")?,
        }
    }
    writeln!(text)?;
    let [new, gone, changed, unsure] = counts;
    writeln!(
        text,
        "Behaviours: {new} new, {gone} gone, {changed} changed, {unsure} unsure, {shared} in both"
    )?;
    let quiet = counts == [0; 4]
        && changes.scripts.as_ref().is_some_and(Vec::is_empty)
        && changes.files.as_ref().is_some_and(Vec::is_empty)
        && changes.processes.as_ref().is_some_and(Vec::is_empty);
    if quiet && changes.gaps.is_empty() {
        writeln!(text, "No difference was shown in what the install did.")?;
    }

    write_dependencies(text, changes.dependencies.as_deref())?;
    write_scripts(text, changes)?;
    write_files(text, changes)?;
    write_behaviours(text, &install)?;
    write_processes(text, changes.processes.as_deref())?;

    match imports {
        Some((import_changes, section)) => {
            writeln!(text, "\n{LIMITS}")?;
            write_import_changes(text, import_changes, &section)
        }
        None => {
            write_imports_not_compared(text, changes)?;
            writeln!(text, "\n{LIMITS}")
        }
    }
}

fn write_import_changes(
    text: &mut String,
    imports: &ImportChanges,
    section: &Section,
) -> std::fmt::Result {
    writeln!(text, "\nWHEN IMPORTED\n")?;
    let (counts, shared) = count_behaviours(&imports.behaviours);
    if !imports.gaps.is_empty() {
        writeln!(text, "INCOMPLETE COMPARISON")?;
        for gap in &imports.gaps {
            line(text, &format!("  {gap}"))?;
        }
        writeln!(
            text,
            "What an incomplete result does not show may still happen.\n"
        )?;
    }
    let [new, gone, changed, unsure] = counts;
    writeln!(
        text,
        "Behaviours: {new} new, {gone} gone, {changed} changed, {unsure} unsure, {shared} in both"
    )?;
    let quiet = counts == [0; 4]
        && imports.packages.is_empty()
        && imports.not_checked.is_empty()
        && imports.processes.as_ref().is_some_and(Vec::is_empty);
    if quiet && imports.gaps.is_empty() {
        writeln!(text, "No difference was shown in what importing did.")?;
    }
    write_direct_packages(text, &imports.packages)?;
    write_not_checked(text, &imports.not_checked)?;
    write_behaviours(text, section)?;
    write_processes(text, imports.processes.as_deref())?;
    writeln!(text, "\n{IMPORT_LIMITS}")
}

fn write_direct_packages(text: &mut String, packages: &[PackageChange]) -> std::fmt::Result {
    if packages.is_empty() {
        return writeln!(
            text,
            "\nNo direct dependency was added, removed or changed version."
        );
    }
    writeln!(text, "\nDIRECT DEPENDENCIES THAT DIFFER")?;
    for one in packages.iter().take(SHOWN) {
        let change = format_package_change(one);
        line(text, &format!("  {change}"))?;
    }
    write_rest(text, packages.len())
}

fn format_package_change(one: &PackageChange) -> String {
    match (one.before, one.after) {
        (Some(a), Some(b)) => format!("{}  {a} -> {b}", one.location),
        (Some(a), None) => format!("{}  {a} (removed)", one.location),
        (None, Some(b)) => format!("{}  {b} (added)", one.location),
        (None, None) => one.location.to_owned(),
    }
}

fn write_not_checked(text: &mut String, not_checked: &[NotCheckedChange]) -> std::fmt::Result {
    if not_checked.is_empty() {
        return Ok(());
    }
    writeln!(text, "\nNOT CHECKED ON IMPORT")?;
    for one in not_checked.iter().take(SHOWN) {
        let note = match (one.before, one.after) {
            (Some(a), Some(b)) if a == b => format!("BOTH     {}  {b}", one.location),
            (Some(a), Some(b)) => format!("CHANGED  {}  was: {a} | now: {b}", one.location),
            (Some(a), None) => format!("OLD ONLY {}  {a}", one.location),
            (None, Some(b)) => format!("NEW ONLY {}  {b}", one.location),
            (None, None) => one.location.to_owned(),
        };
        line(text, &format!("  {note}"))?;
    }
    write_rest(text, not_checked.len())
}

fn write_imports_not_compared(text: &mut String, changes: &Changes) -> std::fmt::Result {
    let message = match changes.imports_status {
        ImportsStatus::Neither => {
            "Only installs were compared. Neither result checked what packages do when imported."
        }
        ImportsStatus::OnlyOld => {
            "Import behaviour was not compared, because only the old result checked what packages do when imported."
        }
        ImportsStatus::OnlyNew => {
            "Import behaviour was not compared, because only the new result checked what packages do when imported."
        }
        ImportsStatus::Compared => return Ok(()),
    };
    writeln!(text, "\n{message}")?;
    let single = match changes.imports_status {
        ImportsStatus::OnlyOld => changes.old.imports.as_ref().map(|i| ("old", i)),
        ImportsStatus::OnlyNew => changes.new.imports.as_ref().map(|i| ("new", i)),
        _ => None,
    };
    if let Some((side, imports)) = single && !imports.conclusions.findings.is_empty() {
        let count = imports.conclusions.findings.len();
        let (noun, verb) = if count == 1 {
            ("finding", "was")
        } else {
            ("findings", "were")
        };
        writeln!(text, "The {side} result holds {count} import {noun} that {verb} not compared.")?;
    }
    Ok(())
}

fn write_dependencies(text: &mut String, moved: Option<&[Moved]>) -> std::fmt::Result {
    let Some(moved) = moved else {
        return writeln!(
            text,
            "\nDependencies were not compared, because a result does not list them. Others may have changed too."
        );
    };
    if moved.is_empty() {
        return writeln!(
            text,
            "\nNo dependency differs between the lockfiles, so an upgrade does not explain any difference."
        );
    }
    writeln!(text, "\nDEPENDENCIES THAT DIFFER")?;
    for one in moved.iter().take(SHOWN) {
        line(text, &format!("  {}", versions(one)))?;
    }
    write_rest(text, moved.len())?;
    if moved.len() == 1 {
        writeln!(text, "Only this dependency differs between the lockfiles.")
    } else {
        writeln!(
            text,
            "{} dependencies differ, and a difference below may come from any of them. Only a proven cause names a package.",
            moved.len()
        )
    }
}

fn versions(moved: &Moved) -> String {
    let place = moved.location.replace("/node_modules/", " > ");
    match (moved.before, moved.after) {
        (Some(a), Some(b)) if a.version == b.version => {
            format!("{place}  {} (same version, different contents)", a.version)
        }
        (Some(a), Some(b)) => format!("{place}  {} -> {}", a.version, b.version),
        (Some(a), None) => format!("{place}  {} (removed)", a.version),
        (None, Some(b)) => format!("{place}  {} (added)", b.version),
        (None, None) => place,
    }
}

fn write_rest(text: &mut String, total: usize) -> std::fmt::Result {
    if total > SHOWN {
        writeln!(text, "  and {} more, listed by --json", total - SHOWN)?;
    }
    Ok(())
}

fn write_scripts(text: &mut String, changes: &Changes) -> std::fmt::Result {
    let Some(scripts) = &changes.scripts else {
        return writeln!(
            text,
            "\nInstall scripts were not compared, because a result does not hold their text."
        );
    };
    if scripts.is_empty() {
        return writeln!(
            text,
            "\nNo install script was added, removed or reworded."
        );
    }
    let cut = |script: &str| {
        let start: String = script.chars().take(SCRIPT_SHOWN).collect();
        if start.len() < script.len() {
            format!("{start}...")
        } else {
            start
        }
    };
    writeln!(text, "\nINSTALL SCRIPTS")?;
    for one in scripts {
        let name = format!("{}  {}", one.location, one.script);
        match (one.before, one.after) {
            (Some(a), Some(b)) => {
                line(text, &format!("  CHANGED  {name}"))?;
                line(text, &format!("      was  {}", cut(a)))?;
                line(text, &format!("      now  {}", cut(b)))?;
            }
            (Some(a), None) => line(text, &format!("  REMOVED  {name}: {}", cut(a)))?,
            (_, b) => line(
                text,
                &format!("  ADDED    {name}: {}", cut(b.unwrap_or_default())),
            )?,
        }
    }
    Ok(())
}

/// The command can stay the same while the file it runs does not.
fn write_files(text: &mut String, changes: &Changes) -> std::fmt::Result {
    let Some(files) = &changes.files else {
        return writeln!(
            text,
            "The files that install scripts run were not compared, because a result does not hold their checksums."
        );
    };
    if files.is_empty() {
        return writeln!(
            text,
            "No file named by an install script differs. What those files load is not compared."
        );
    }
    writeln!(text, "\nFILES THAT INSTALL SCRIPTS NAME")?;
    for one in files.iter().take(SHOWN) {
        let what = match (one.before, one.after) {
            (_, None) => "REMOVED",
            (None, _) => "ADDED  ",
            _ => "CHANGED",
        };
        line(text, &format!("  {what}  {}  {}", one.location, one.file))?;
    }
    write_rest(text, files.len())?;
    writeln!(text, "What those files load is not compared.")
}

/// Comes before everything else. A missing cause or a gap in either result is said beside
/// the contact, since it does not change what was sent.
fn write_secrets(text: &mut String, install: &Section, imports: Option<&Section>) -> std::fmt::Result {
    let count_sent = |s: &Section| s.behaviours.iter().filter(|d| d.new_secret.is_some()).count();
    let total = count_sent(install) + imports.map_or(0, count_sent);
    let noun = match total {
        0 => return Ok(()),
        1 => "1 contact".into(),
        n => format!("{n} contacts"),
    };
    writeln!(
        text,
        "WARNING: fake secrets affected what was sent to {noun}, which the old result did not show"
    )?;
    let both = imports.is_some();
    write_secret_section(text, install, both.then_some("WHEN INSTALLED"))?;
    if let Some(imports) = imports {
        write_secret_section(text, imports, Some("WHEN IMPORTED"))?;
    }
    writeln!(text)
}

fn write_secret_section(text: &mut String, section: &Section, label: Option<&str>) -> std::fmt::Result {
    let sent: Vec<_> = section.behaviours.iter().filter(|d| d.new_secret.is_some()).collect();
    if sent.is_empty() {
        return Ok(());
    }
    if let Some(label) = label {
        writeln!(text, "\n{label}")?;
    }
    for one in sent {
        let (Some(after), Some(secret)) = (one.after, &one.new_secret) else {
            continue;
        };
        let place = match (one.change, one.before) {
            (Change::New, _) => "NEW",
            (Change::Changed, _) => "CHANGED",
            (_, None) => "NEW RESULT ONLY",
            _ => "IN BOTH RESULTS",
        };
        let cause = if secret.cause_proven {
            "CAUSE PROVEN"
        } else {
            "CAUSE NOT PROVEN"
        };
        let (verb, target) = action(one.behaviour);
        writeln!(text)?;
        line(text, &format!("{place}  {verb}  {target}  {cause}"))?;
        if let Some(why) = one.why.filter(|why| *why != NOT_PROVEN) {
            line(text, &format!("  Compared  {why}"))?;
        }
        write_was(text, one, section)?;
        write_evidence(text, after, section.new_packages, section.new_conclusions, section)?;
    }
    Ok(())
}

/// Only what differs, so that the same evidence is not read twice.
fn write_was(text: &mut String, one: &Difference, section: &Section) -> std::fmt::Result {
    let (Some(before), Some(after)) = (one.before, one.after) else {
        return Ok(());
    };
    let now = details(after, section.new_packages, section.new_conclusions);
    for (label, value) in details(before, section.old_packages, section.old_conclusions) {
        if matches!(label.trim(), "Cause" | "or" | "Only when" | "Secret")
            && !now.contains(&(label, value.clone()))
        {
            line(text, &format!("  Was       {value}"))?;
        }
    }
    Ok(())
}

fn write_behaviours(text: &mut String, section: &Section) -> std::fmt::Result {
    // The warning at the top already shows the others in full.
    let behaviours = || section.behaviours.iter().filter(|d| d.new_secret.is_none());
    let what = |entry: &Entry| {
        let (verb, what) = action(&entry.finding.behaviour);
        format!("{verb}  {}", entry.group.as_deref().unwrap_or(what))
    };
    for (change, label) in [(Change::New, "NEW"), (Change::Gone, "GONE")] {
        let (packages, conclusions) = if change == Change::New {
            (section.new_packages, section.new_conclusions)
        } else {
            (section.old_packages, section.old_conclusions)
        };
        let wanted = behaviours().filter(|d| d.change == change);
        for entry in group_findings(wanted.filter_map(|d| d.after.or(d.before)).collect()) {
            writeln!(text)?;
            line(text, &format!("{label}  {}", what(&entry)))?;
            write_evidence(text, entry.finding, packages, conclusions, section)?;
        }
    }
    for one in behaviours().filter(|d| d.change == Change::Changed) {
        let Some(after) = one.after else {
            continue;
        };
        let (verb, target) = action(one.behaviour);
        writeln!(text)?;
        line(text, &format!("CHANGED  {verb}  {target}"))?;
        line(
            text,
            &format!("  Why       {}", one.why.unwrap_or_default()),
        )?;
        write_was(text, one, section)?;
        write_evidence(text, after, section.new_packages, section.new_conclusions, section)?;
    }
    let mut reasons: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for one in behaviours().filter(|d| d.change == Change::Unsure) {
        reasons
            .entry(one.why.unwrap_or_default())
            .or_default()
            .extend(one.after.or(one.before));
    }
    for (why, findings) in reasons {
        writeln!(text, "\nUNSURE: {why}")?;
        for entry in group_findings(findings) {
            let known = |c: &Conclusions| {
                c.findings
                    .iter()
                    .any(|f| f.behaviour == entry.finding.behaviour)
            };
            let place = match (known(section.old_conclusions), known(section.new_conclusions)) {
                (true, false) => "  (old only)",
                (false, true) => "  (new only)",
                _ => "",
            };
            line(text, &format!("  {}{place}", what(&entry)))?;
        }
    }
    let shared = behaviours().filter(|d| d.change == Change::InBoth);
    let shared = group_findings(shared.filter_map(|d| d.after).collect());
    if !shared.is_empty() {
        writeln!(text, "\nIN BOTH")?;
    }
    for entry in shared {
        line(text, &format!("  {}", what(&entry)))?;
    }
    Ok(())
}

fn write_evidence(
    text: &mut String,
    finding: &Finding,
    packages: &[Package],
    conclusions: &Conclusions,
    section: &Section,
) -> std::fmt::Result {
    let mut rows = details(finding, packages, conclusions);
    if let Verdict::Proven { causes } = &finding.verdict {
        let places: BTreeSet<_> = causes.iter().flatten().filter_map(location).collect();
        if let Some(moved) = section.dependencies {
            for place in places {
                let version = moved.iter().find(|m| m.location == place).map_or_else(
                    || format!("{place} is the same in both lockfiles, so look at what else differs"),
                    versions,
                );
                rows.push(("Version", version));
            }
        } else if let Some(pkg_changes) = section.package_changes {
            for place in places {
                let version = pkg_changes.iter().find(|m| m.location == place).map_or_else(
                    || format!("{place} is the same version in both results, so look at what else differs"),
                    format_package_change,
                );
                rows.push(("Version", version));
            }
        }
    }
    for (label, value) in rows {
        line(text, &format!("  {label:<10}{value}"))?;
    }
    Ok(())
}

fn write_processes(text: &mut String, processes: Option<&[ProcessChange]>) -> std::fmt::Result {
    let Some(processes) = processes else {
        return writeln!(
            text,
            "\nProcesses were not compared, because a result does not list any."
        );
    };
    if processes.is_empty() {
        return writeln!(
            text,
            "\nNo difference was shown in which programs were started."
        );
    }
    writeln!(text, "\nPROCESSES (no cause was looked for)")?;
    for one in processes.iter().take(SHOWN) {
        let label = match one.change {
            Change::New => "NEW",
            Change::Gone => "GONE",
            _ => "UNSURE",
        };
        line(text, &format!("  {label:<8}{}", one.program))?;
    }
    write_rest(text, processes.len())
}
