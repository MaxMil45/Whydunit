//! Plain text for the difference between two results.

use super::*;
use crate::{
    baseline::Baseline,
    compare::{Change, Changes, Moved},
};

/// Longer lists are cut short here. The JSON has everything.
const SHOWN: usize = 20;
const SCRIPT_SHOWN: usize = 300;

pub fn render_changes(changes: &Changes) -> String {
    let mut text = String::new();
    write_changes(&mut text, changes).expect("writing to a string cannot fail");
    text
}

/// Every line may hold text from a package, so none is written in any other way.
fn line(text: &mut String, value: &str) -> std::fmt::Result {
    writeln!(text, "{}", printable(value))
}

fn write_changes(text: &mut String, changes: &Changes) -> std::fmt::Result {
    let count = |change| {
        changes
            .behaviours
            .iter()
            .filter(|d| d.change == change)
            .count()
    };
    let counts = [Change::New, Change::Gone, Change::Changed, Change::Unsure].map(count);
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
    let [new, gone, changed, unsure] = counts;
    let shared = count(Change::InBoth);
    writeln!(
        text,
        "Behaviours: {new} new, {gone} gone, {changed} changed, {unsure} unsure, {shared} in both"
    )?;
    let quiet = counts == [0; 4]
        && changes.scripts.as_ref().is_some_and(Vec::is_empty)
        && changes.processes.as_ref().is_some_and(Vec::is_empty);
    if quiet && changes.gaps.is_empty() {
        writeln!(text, "No difference was shown in what the install did.")?;
    }

    write_dependencies(text, changes.dependencies.as_deref())?;
    write_scripts(text, changes)?;
    write_behaviours(text, changes)?;
    write_processes(text, changes)?;
    writeln!(text, "\n{LIMITS}")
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
            "\nNo install script was added, removed or reworded. The files they run are not compared."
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

fn write_behaviours(text: &mut String, changes: &Changes) -> std::fmt::Result {
    let what = |entry: &Entry| {
        let (verb, what) = action(&entry.finding.behaviour);
        format!("{verb}  {}", entry.group.as_deref().unwrap_or(what))
    };
    for (change, label) in [(Change::New, "NEW"), (Change::Gone, "GONE")] {
        let side = if change == Change::New {
            changes.new
        } else {
            changes.old
        };
        let wanted = changes.behaviours.iter().filter(|d| d.change == change);
        for entry in group_findings(wanted.filter_map(|d| d.after.or(d.before)).collect()) {
            writeln!(text)?;
            line(text, &format!("{label}  {}", what(&entry)))?;
            write_evidence(text, entry.finding, side, changes)?;
        }
    }
    for one in changes
        .behaviours
        .iter()
        .filter(|d| d.change == Change::Changed)
    {
        let (Some(before), Some(after)) = (one.before, one.after) else {
            continue;
        };
        let (verb, target) = action(one.behaviour);
        writeln!(text)?;
        line(text, &format!("CHANGED  {verb}  {target}"))?;
        line(
            text,
            &format!("  Why       {}", one.why.unwrap_or_default()),
        )?;
        // Only what differs, so that the same evidence is not read twice.
        let now = details(after, &changes.new.packages, &changes.new.conclusions);
        for (label, value) in details(before, &changes.old.packages, &changes.old.conclusions) {
            if matches!(label.trim(), "Cause" | "or" | "Only when" | "Secret")
                && !now.contains(&(label, value.clone()))
            {
                line(text, &format!("  Was       {value}"))?;
            }
        }
        write_evidence(text, after, changes.new, changes)?;
    }
    let mut reasons: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for one in changes
        .behaviours
        .iter()
        .filter(|d| d.change == Change::Unsure)
    {
        reasons
            .entry(one.why.unwrap_or_default())
            .or_default()
            .extend(one.after.or(one.before));
    }
    for (why, findings) in reasons {
        writeln!(text, "\nUNSURE: {why}")?;
        for entry in group_findings(findings) {
            let known = |side: &Baseline| {
                side.conclusions
                    .findings
                    .iter()
                    .any(|f| f.behaviour == entry.finding.behaviour)
            };
            let place = match (known(changes.old), known(changes.new)) {
                (true, false) => "  (old only)",
                (false, true) => "  (new only)",
                _ => "",
            };
            line(text, &format!("  {}{place}", what(&entry)))?;
        }
    }
    let shared = changes
        .behaviours
        .iter()
        .filter(|d| d.change == Change::InBoth);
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
    side: &Baseline,
    changes: &Changes,
) -> std::fmt::Result {
    let mut rows = details(finding, &side.packages, &side.conclusions);
    if let (Verdict::Proven { causes }, Some(moved)) = (&finding.verdict, &changes.dependencies) {
        for place in causes
            .iter()
            .flatten()
            .filter_map(location)
            .collect::<BTreeSet<_>>()
        {
            let version = moved.iter().find(|m| m.location == place).map_or_else(
                || format!("{place} is the same in both lockfiles, so look at what else differs"),
                versions,
            );
            rows.push(("Version", version));
        }
    }
    for (label, value) in rows {
        line(text, &format!("  {label:<10}{value}"))?;
    }
    Ok(())
}

fn write_processes(text: &mut String, changes: &Changes) -> std::fmt::Result {
    let Some(processes) = &changes.processes else {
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
