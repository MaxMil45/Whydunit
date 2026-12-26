//! GitHub code scanning follows a finding by its identity, not its current line number.

use super::*;
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use std::{fs, path::Path};

/// Borrow just the values under "packages". Their positions in the input let us
/// locate the key even with escaped names, duplicate names elsewhere or compact JSON.
fn lines(contents: &str) -> BTreeMap<String, usize> {
    #[derive(Deserialize)]
    struct Lock<'a> {
        #[serde(borrow)]
        packages: BTreeMap<String, &'a RawValue>,
    }
    let contents = contents.trim_start_matches('\u{feff}');
    let Ok(lock) = serde_json::from_str::<Lock>(contents) else { return BTreeMap::new() };
    let breaks: Vec<_> = contents.match_indices('\n').map(|(i, _)| i).collect();
    let mut lines = BTreeMap::new();
    for (key, value) in lock.packages {
        if let Some(place) = key.strip_prefix("node_modules/") {
            let offset = value.get().as_ptr() as usize - contents.as_ptr() as usize;
            let end = contents[..offset].trim_end_matches([' ', '\t', '\n', '\r', ':']).len();
            lines.insert(place.to_owned(), 1 + breaks.partition_point(|&i| i < end));
        }
    }
    lines
}

fn uri(path: &Path) -> String {
    let absolute = path.canonicalize().ok();
    let cwd = Path::new(".").canonicalize().ok();
    let relative = absolute.as_ref().zip(cwd.as_ref()).and_then(|(p, base)| p.strip_prefix(base).ok());
    let path = relative.unwrap_or_else(|| if path.is_relative() { path } else { Path::new("package-lock.json") });
    let mut uri = String::new();
    for b in path.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/").bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            uri.push(char::from(b));
        } else {
            write!(uri, "%{b:02X}").unwrap();
        }
    }
    uri
}

fn rule(behaviour: &Behaviour) -> (&'static str, &'static str) {
    match behaviour {
        Behaviour::Connect(_) => ("contact", "Network contact during install"),
        Behaviour::Read(_) => ("read", "File read during install"),
        Behaviour::Probe(_) => ("probe", "File lookup during install"),
        Behaviour::Write(_) => ("write", "File written during install"),
        Behaviour::Delete(_) => ("delete", "File deleted during install"),
        Behaviour::Tamper(_) => ("alter", "Project or dependency file altered during install"),
        Behaviour::Exec(_) => ("execute", "Program started during install"),
    }
}

/// A fixed FNV-1a hash of structured fields, independent of lockfile layout and versions.
fn fingerprint(uri: &str, behaviour: &Behaviour, places: &BTreeSet<&str>, importing: bool) -> String {
    let mut bytes = serde_json::to_vec(&(uri, behaviour, places)).unwrap();
    if importing {
        bytes.extend(b"import");
    }
    let hash = bytes.into_iter().fold(0xcbf29ce484222325u64, |hash, byte| (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3));
    format!("{hash:016x}:1")
}

type Rules = BTreeMap<String, Value>;

fn results(uri: &str, lines: &BTreeMap<String, usize>, packages: &[Package], conclusions: &Conclusions, importing: bool, rules: &mut Rules) -> Vec<Value> {
    let mut results = Vec::new();
    for finding in ordered(conclusions) {
        let behaviour = &finding.behaviour;
        let (id, description) = rule(behaviour);
        let id = if importing { format!("import-{id}") } else { id.to_owned() };
        let description = if importing { description.replace("during install", "when a package is imported") } else { description.to_owned() };
        rules.entry(id.clone()).or_insert_with(|| json!({"id": id, "shortDescription": {"text": description}}));
        let mut places = BTreeSet::new();
        let mut level = "note";
        if let Verdict::Proven { causes } = &finding.verdict {
            places.extend(causes.iter().flatten().filter_map(location));
            if matches!(behaviour, Behaviour::Connect(_) | Behaviour::Read(_)) {
                level = "warning";
            }
        }
        // Code scanning sorts by level, so without this an unproven one would come last.
        if secret_contact(finding, conclusions) {
            level = "error";
        }
        let (verb, what) = action(behaviour);
        let when = if importing { " when imported" } else { "" };
        let mut message = format!("{verb} {what}{when} ({})", status(finding));
        for (label, value) in details(finding, packages, conclusions) {
            write!(message, ". {} {value}", label.trim()).unwrap();
        }
        // Plain SARIF text also recognises placeholders and embedded links.
        let text = printable(&message).replace('{', "{{").replace('}', "}}").replace('[', r"\[");
        let mut locations = Vec::new();
        for place in &places {
            if let Some(line) = lines.get(*place) {
                locations.push(json!({"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}));
            }
        }
        if locations.is_empty() {
            locations.push(json!({"physicalLocation": {"artifactLocation": {"uri": uri}}}));
        }
        results.push(json!({
            "ruleId": id, "level": level, "message": {"text": text}, "locations": locations,
            "partialFingerprints": {"primaryLocationLineHash": fingerprint(uri, behaviour, &places, importing)}
        }));
    }
    results
}

pub fn sarif(lock: &Path, packages: &[Package], conclusions: &Conclusions, error: Option<&str>, imports: Option<&Imports>) -> Value {
    let uri = uri(lock);
    let nothing = conclusions.findings.is_empty() && imports.is_none_or(|i| i.conclusions.findings.is_empty());
    let lines = if nothing { BTreeMap::new() } else { lines(&fs::read_to_string(lock).unwrap_or_default()) };
    let mut rules = Rules::new();
    let mut found = results(&uri, &lines, packages, conclusions, false, &mut rules);
    let mut notes = Vec::new();
    if let Some(imports) = imports {
        found.extend(results(&uri, &lines, &imports.packages, &imports.conclusions, true, &mut rules));
        if !imports.not_checked.is_empty() {
            let text = format!("{}. See the Whydunit report for details.", not_checked_words(imports.not_checked.len()));
            notes.push(json!({"level": "warning", "message": {"text": text}}));
        }
    }
    let complete = error.is_none() && !conclusions.is_incomplete() && !imports.is_some_and(|i| i.conclusions.is_incomplete());
    let mut invocation = json!({"executionSuccessful": complete});
    if !complete {
        notes.push(json!({"level": "error", "message": {"text": "Incomplete investigation. See the Whydunit report for details."}}));
    }
    if !notes.is_empty() {
        invocation["toolExecutionNotifications"] = json!(notes);
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Whydunit", "version": env!("CARGO_PKG_VERSION"), "rules": rules.into_values().collect::<Vec<_>>()}},
            "invocations": [invocation],
            "results": found
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_tracks_the_correct_entry_across_edits() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("package-lock.json");
        let place = "a/node_modules/@s/tool";
        let lock = r#"{
  "other": {"node_modules/a/node_modules/@s/tool": {}},
  "packages": {
    "node_modules/@s/tool": {},
    "node_modules/a/node_modules/@s/\u0074ool"
      : {}
  }
}"#;
        let attack = "x\n\u{1b}\u{202e}[click](https://bad)\"{0}";
        let mut c = Conclusions::default();
        for behaviour in [Behaviour::Read("file".into()), Behaviour::Connect("plain".into()), Behaviour::Connect(attack.into()), Behaviour::Exec("cmd".into())] {
            c.findings.push(Finding {
                behaviour, rewritten: BTreeSet::new(), verdict: Verdict::Proven { causes: vec![Factors::from([Factor::Package(place.into())])] },
            });
        }
        c.influence.insert(attack.into(), Influence::Influences { found: BTreeSet::new() });
        fs::write(&file, lock).unwrap();
        let report = sarif(&file, &[], &c, None, None);
        let run = &report["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 3);
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.iter().map(|r| r["level"].as_str().unwrap()).collect::<Vec<_>>(), ["error", "warning", "warning", "note"]);
        let text = results[0]["message"]["text"].as_str().unwrap();
        assert!(text.contains(r"\[click]") && text.contains("{{0}}") && !text.contains(['\n', '\u{1b}', '\u{202e}']));
        assert!(results[0]["message"].get("markdown").is_none());
        assert_ne!(results[0]["partialFingerprints"], results[1]["partialFingerprints"]);
        let line = |r: &Value| r["locations"][0]["physicalLocation"]["region"]["startLine"].as_u64().unwrap();
        assert_eq!(line(&results[0]), 5);
        fs::write(&file, lock.replace("\"packages\": {", "\"packages\": {\n    \"node_modules/other\": {},")).unwrap();
        let after = sarif(&file, &[], &c, None, None);
        let first = &after["runs"][0]["results"][0];
        assert_eq!(line(first), 6);
        assert_eq!(first["partialFingerprints"], results[0]["partialFingerprints"]);
    }

    #[test]
    fn sarif_does_not_invent_a_line_or_hide_a_coverage_gap() {
        let mut c = Conclusions { untested: Some("failed".into()), ..Default::default() };
        c.findings.push(Finding { behaviour: Behaviour::Write("x".into()), rewritten: BTreeSet::new(), verdict: Verdict::Intermittent { seen: 2 } });
        let report = sarif(Path::new("a #?/package-lock.json"), &[], &c, None, None);
        let run = &report["runs"][0];
        assert_eq!(run["invocations"][0]["executionSuccessful"], false);
        let location = &run["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(location["artifactLocation"]["uri"], "a%20%23%3F/package-lock.json");
        assert!(location.get("region").is_none());
    }
}
