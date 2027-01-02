use std::process::Command;

const NO_DOCKER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

fn whydunit(args: &[&str]) -> (Option<i32>, String) {
    // No docker program is there. An empty PATH would mean the current folder on Linux, which holds one named docker.
    let out = Command::new(env!("CARGO_BIN_EXE_whydunit")).args(args).env("PATH", NO_DOCKER).output().unwrap();
    (out.status.code(), String::from_utf8(out.stderr).unwrap())
}

#[test]
fn says_when_docker_is_not_installed() {
    let (code, message) = whydunit(&["gate"]);
    assert_eq!(code, Some(2));
    assert!(message.starts_with("Docker is not installed, or its `docker` command is not on the PATH."), "{message}");
}

/// A folder that passes every check made before Docker is needed.
fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for file in ["package.json", "package-lock.json"] {
        std::fs::write(dir.path().join(file), "{}").unwrap();
    }
    dir
}

#[test]
fn mistakes_with_the_folder_show_before_docker_is_needed() {
    let dir = project();
    let folder = dir.path().to_str().unwrap();
    let missing = dir.path().join("nope");
    let file = dir.path().join("package.json");
    let refused = |folder: &str, words: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_whydunit"))
            .args(["npm", folder])
            .env("PATH", NO_DOCKER)
            .output()
            .unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let message = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(message.contains(words) && !message.contains("Docker"), "{message}");
        assert!(!stdout.contains("INCOMPLETE INVESTIGATION"), "unexpected stdout: {stdout}");
    };
    refused(missing.to_str().unwrap(), "does not exist");
    refused(file.to_str().unwrap(), "is not a folder");
    assert!(whydunit(&["npm", folder]).1.contains("Docker is not installed"));
    let lock = dir.path().join("package-lock.json");
    for (contents, named) in [
        (r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/@me/ui":{"resolved":"packages/ui","link":true},"packages/ui":{}}}"#, "@me/ui. "),
        (r#"{"lockfileVersion":2,"packages":{"node_modules/a":{"resolved":"file:a.tgz"},"node_modules/a/node_modules/b":{"resolved":"file:b.tgz"}}}"#, "a and 1 more. "),
        (r#"{"lockfileVersion":1,"dependencies":{"old":{"version":"file:../old"}}}"#, "old. "),
    ] {
        std::fs::write(&lock, contents).unwrap();
        refused(folder, &format!("on this computer: {named}Whydunit does not support workspaces"));
    }
    for contents in ["", "{", "[]", "null", "<<<<<<< HEAD\n{}", "{}\0", "\u{feff}"] {
        std::fs::write(&lock, contents).unwrap();
        refused(folder, "package-lock.json is empty, damaged or not a JSON object: ");
    }
    std::fs::write(&lock, [0xff, 0xfe, b'{', 0, b'}', 0]).unwrap();
    refused(folder, "package-lock.json is empty, damaged or not a JSON object: ");
    std::fs::write(&lock, "\u{feff}{}").unwrap();
    assert!(whydunit(&["npm", folder]).1.contains("Docker is not installed"));
    std::fs::write(&file, "{").unwrap();
    refused(folder, "package.json is empty, damaged or not a JSON object: ");
    std::fs::write(&file, "{}").unwrap();
    std::fs::remove_file(&lock).unwrap();
    refused(folder, "has no package-lock.json. Run `npm install --package-lock-only` there first.");
    for other in ["bun.lockb", "bun.lock", "yarn.lock", "pnpm-lock.yaml"] {
        std::fs::write(dir.path().join(other), "").unwrap();
        refused(folder, &format!("has no package-lock.json. Whydunit reads only npm lockfiles, not {other}."));
    }
    std::fs::write(dir.path().join("npm-shrinkwrap.json"), "{}").unwrap();
    refused(folder, "has no package-lock.json. Whydunit does not read its npm-shrinkwrap.json.");
    std::fs::create_dir(&lock).unwrap();
    refused(folder, "could not read");
    let missing_out = dir.path().join("should-not-exist.json");
    let out = Command::new(env!("CARGO_BIN_EXE_whydunit"))
        .args(["npm", missing.to_str().unwrap(), "--json", missing_out.to_str().unwrap()])
        .env("PATH", NO_DOCKER)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!missing_out.exists());
    assert!(!String::from_utf8(out.stdout).unwrap().contains("INCOMPLETE INVESTIGATION"));
    std::fs::remove_file(&file).unwrap();
    refused(folder, "has no package.json");
}

#[test]
fn explains_usage() {
    for (args, detail) in [
        (&[][..], "Usage: whydunit npm [folder]"),
        (&["nope"], "Unknown command: nope"),
        (&["gate", "--only"], "Option --only needs a scenario name."),
        (&["runs", "delete"], "runs delete needs at least one folder name."),
        (&["npm", "--json"], "Option --json needs a value."),
        (&["npm", "a", "b"], "Unexpected argument: b"),
        (&["npm", "--nope"], "Unknown option: --nope"),
        (&["npm", "--bad\x1b[31m"], r"Unknown option: --bad\u{1b}[31m"),
        (&["compare", "a"], "compare needs two saved JSON files"),
        (&["compare", "a", "--json"], "Option --json needs a file path."),
        (&["compare", "a", "b", "--json", "--fail-on-findings"], "Option --json needs a file path."),
        (&["compare", "a", "b", "c"], "Unexpected argument: c"),
        (&["compare", "a", "b", "--chck"], "Unknown option: --chck"),
    ] {
        let (code, message) = whydunit(args);
        assert_eq!(code, Some(2));
        assert!(message.contains("Usage: whydunit npm [folder]"), "{message}");
        assert!(message.contains(detail), "{args:?}: expected {detail:?} in {message:?}");
        assert!(!message.contains('\x1b'), "{message}");
    }
}

#[test]
fn runs_lists_and_deletes_without_docker() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("runs/123");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("case.json"), "[]").unwrap();

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_whydunit"))
            .args(args)
            .current_dir(dir.path())
            .env("PATH", "")
            .output()
            .unwrap()
    };
    let listed = run(&["runs"]);
    assert_eq!(listed.status.code(), Some(0));
    let out = String::from_utf8(listed.stdout).unwrap();
    assert!(out.contains("123") && out.contains("1 files"), "{out}");

    let refused = run(&["runs", "delete", "../escape"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(folder.exists());

    let deleted = run(&["runs", "delete", "123"]);
    assert_eq!(deleted.status.code(), Some(0));
    assert!(!folder.exists());
    assert!(String::from_utf8(run(&["runs"]).stdout).unwrap().contains("No saved run folders."));
}

#[test]
fn answers_help_and_version_without_docker() {
    for (args, expected) in [
        (&["--help"][..], "Usage: whydunit npm [folder]"),
        (&["npm", "-h"], "Usage: whydunit npm [folder]"),
        (&["--version"], env!("CARGO_PKG_VERSION")),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_whydunit")).args(args).env("PATH", "").output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(expected), "{text}");
    }
}

#[test]
fn an_aborted_run_saves_an_incomplete_report() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("report.html");
    let sarif = dir.path().join("report.sarif");
    let project = project();
    let folder = project.path().to_str().unwrap();
    let (code, _) = whydunit(&["npm", folder, "--report", file.to_str().unwrap(), "--sarif", sarif.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    let page = std::fs::read_to_string(file).unwrap();
    assert!(page.contains("INCOMPLETE INVESTIGATION") && page.contains("Docker is not installed"));
    assert!(!page.contains("No reportable behaviour"));
    let data: serde_json::Value = serde_json::from_slice(&std::fs::read(sarif).unwrap()).unwrap();
    assert_eq!(data["version"], "2.1.0");
    assert_eq!(data["runs"][0]["invocations"][0]["executionSuccessful"], false);
    assert_eq!(data["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]["level"], "error");
}

#[test]
fn does_not_leave_empty_output_files_when_a_run_fails_early() {
    let dir = tempfile::tempdir().unwrap();
    let project = project();
    let folder = project.path().to_str().unwrap();

    // When Docker is unavailable, --log is never written and must not stay as an empty file.
    let json = dir.path().join("result.json");
    let log = dir.path().join("evidence.json");
    let (code, _) = whydunit(&["npm", folder, "--json", json.to_str().unwrap(), "--log", log.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    assert!(json.exists() && std::fs::metadata(&json).unwrap().len() > 0);
    assert!(!log.exists(), "empty --log file should be removed");

    // A pre-existing --log file must never be deleted.
    std::fs::write(&log, "keep existing log").unwrap();
    let (code, _) = whydunit(&["npm", folder, "--log", log.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "keep existing log");

    // If a later output fails check_writable, earlier newly created files must be cleaned up.
    let first = dir.path().join("first.json");
    let bad = dir.path().join("no-such-dir").join("second.html");
    let (code, message) = whydunit(&["npm", folder, "--json", first.to_str().unwrap(), "--report", bad.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    assert!(message.contains("could not write"), "{message}");
    assert!(!first.exists(), "newly created earlier output file should be removed");

    // A pre-existing earlier output file must be kept when a later output fails check_writable.
    std::fs::write(&first, "keep existing json").unwrap();
    let (code, _) = whydunit(&["npm", folder, "--json", first.to_str().unwrap(), "--report", bad.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    assert_eq!(std::fs::read_to_string(&first).unwrap(), "keep existing json");
}

#[test]
fn baseline_is_checked_before_docker_or_output_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("accepted.json");
    let file = path.to_str().unwrap();
    let output = dir.path().join("report.html");
    let project = project();
    let folder = project.path().to_str().unwrap();
    let check = || whydunit(&["npm", folder, "--baseline", file, "--report", output.to_str().unwrap()]);
    let invalid = || {
        let (code, message) = check();
        assert_eq!(code, Some(2));
        assert!(message.contains("baseline") && !message.contains("Docker"), "{message}");
        assert!(!output.exists());
    };
    invalid();
    std::fs::write(file, "{").unwrap();
    invalid();
    let valid = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"), "error": null, "downloads": [], "packages": [], "findings": [],
        "influence": {}, "by_cause": {}, "untested": null, "depends_on": {}
    });
    for key in valid.as_object().unwrap().keys() {
        let mut value = valid.clone();
        value.as_object_mut().unwrap().remove(key);
        std::fs::write(file, value.to_string()).unwrap();
        invalid();
    }
    for (key, bad) in [("version", "0.0.0"), ("error", "aborted"), ("packages", "wrong type")] {
        let mut value = valid.clone();
        value[key] = bad.into();
        std::fs::write(file, value.to_string()).unwrap();
        invalid();
    }
    std::fs::write(file, valid.to_string()).unwrap();
    let alias = dir.path().join(".").join("accepted.json");
    let (code, message) = whydunit(&["npm", "--baseline", file, "--json", alias.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    assert!(message.contains("separate paths"));
    let (_, message) = whydunit(&["npm", "--baseline", file, "--sarif", alias.to_str().unwrap()]);
    assert!(message.contains("separate paths"));
    assert_eq!(std::fs::read_to_string(file).unwrap(), valid.to_string());
    assert!(check().1.contains("Docker is not installed"));
}

#[test]
fn a_result_never_replaces_the_files_of_the_project() {
    let project = project();
    let folder = project.path().to_str().unwrap();
    let path = |name: &str| project.path().join(name);
    let refused = |option: &str, file: &std::path::Path| {
        let (code, message) = whydunit(&["npm", folder, option, file.to_str().unwrap()]);
        assert_eq!(code, Some(2));
        assert!(message.contains("belongs to the project being checked"), "{message}");
    };
    for option in ["--json", "--report", "--sarif", "--log"] {
        for name in ["package.json", "package-lock.json"] {
            refused(option, &path(".").join(name));
            assert_eq!(std::fs::read_to_string(path(name)).unwrap(), "{}");
        }
    }
    // A missing one is not made either: an empty lockfile would only confuse npm.
    std::fs::remove_file(path("package-lock.json")).unwrap();
    refused("--json", &path("package-lock.json"));
    assert!(!path("package-lock.json").exists());
    // Any other file in the project folder is fine.
    let (_, message) = whydunit(&["npm", folder, "--json", path("result.json").to_str().unwrap()]);
    assert!(!message.contains("belongs to the project"), "{message}");
}

#[test]
fn compares_two_saved_results_without_docker() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let (old, new, out) = (path("old.json"), path("new.json"), path("out.json"));
    let mut value = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"), "error": null, "downloads": [], "packages": [], "findings": [],
        "locked": {"a": {"version": "1.0.0", "contents": null}},
        "influence": {}, "by_cause": {}, "untested": null, "depends_on": {}
    });
    std::fs::write(&old, value.to_string()).unwrap();
    value["locked"]["a"]["version"] = "2.0.0".into();
    std::fs::write(&new, value.to_string()).unwrap();
    assert_eq!(whydunit(&["compare", &old, &new, "--json", &out]).0, Some(0));
    assert_eq!(whydunit(&["compare", &old, &new, "--fail-on-findings"]).0, Some(0));
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(saved["dependencies"][0]["location"], "a");
    assert_eq!(saved["dependencies"][0]["after"]["version"], "2.0.0");

    let (code, message) = whydunit(&["compare", &old, &new, "--json", &new]);
    assert!(code == Some(2) && message.contains("separate path"), "{message}");
    assert_eq!(std::fs::read_to_string(&new).unwrap(), value.to_string());

    value["error"] = "aborted".into();
    std::fs::write(&new, value.to_string()).unwrap();
    let (code, message) = whydunit(&["compare", &old, &new]);
    assert!(code == Some(2) && message.contains("incomplete"), "{message}");
    assert_eq!(whydunit(&["compare", &old, &new, "--fail-on-findings"]).0, Some(2));
}

#[test]
fn compare_can_fail_when_something_new_needs_attention() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let (old, new, out) = (path("old.json"), path("new.json"), path("out.json"));
    let quiet = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"), "error": null, "downloads": [], "findings": [],
        "packages": [{"location": "a", "name": "a", "version": "1"}],
        "influence": {}, "by_cause": {}, "untested": null, "depends_on": {}
    });
    let mut leak = quiet.clone();
    leak["findings"] = serde_json::json!([
        {"behaviour": {"Connect": "evil.test"}, "verdict": {"Inconclusive": {"reason": "it varies"}}, "rewritten": []}
    ]);
    leak["influence"] = serde_json::json!({"evil.test": {"Influences": {"found": ["NPM_TOKEN"]}}});
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_whydunit")).args(args).env("PATH", "").output().unwrap();
        (out.status.code(), String::from_utf8(out.stdout).unwrap())
    };
    std::fs::write(&old, quiet.to_string()).unwrap();
    std::fs::write(&new, leak.to_string()).unwrap();
    let (code, text) = run(&["compare", &old, &new]);
    assert!(code == Some(0) && text.starts_with("WARNING") && !text.contains("NEEDS ATTENTION"), "{text}");
    for args in [&["--fail-on-findings"][..], &["--fail-on-findings", "--json", &out], &["--json", &out, "--fail-on-findings"]] {
        let (code, text) = run(&[&["compare", &old, &new], args].concat());
        assert!(code == Some(1) && text.contains("NEEDS ATTENTION") && text.contains("  CONTACTS  evil.test\n"), "{text}");
    }
    // Neither result looked at imports, so nobody should think that they were compared.
    assert!(run(&["compare", &old, &old]).1.contains("Neither result checked what packages do when imported."));
    // What was there before, or has gone, is not new.
    assert_eq!(run(&["compare", &new, &new, "--fail-on-findings"]).0, Some(0));
    assert_eq!(run(&["compare", &new, &old, "--fail-on-findings"]).0, Some(0));
    let mut untested = quiet.clone();
    untested["untested"] = "it \u{1b}fails".into();
    std::fs::write(&new, untested.to_string()).unwrap();
    let (code, text) = run(&["compare", &old, &new, "--fail-on-findings"]);
    assert!(code == Some(1) && text.contains("NEEDS ATTENTION") && !text.contains('\u{1b}'), "{text}");
}

#[test]
fn compare_handles_import_findings_and_missing_sides() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let (old, new, single) = (path("old.json"), path("new.json"), path("single.json"));
    let base = |imports: serde_json::Value| serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"), "error": null, "downloads": [], "findings": [],
        "packages": [{"location": "a", "name": "a", "version": "1"}],
        "influence": {}, "by_cause": {}, "untested": null, "depends_on": {},
        "imports": imports
    });
    let clean_imp = serde_json::json!({
        "packages": [{"location": "a", "name": "a", "version": "1"}],
        "not_checked": {}, "findings": [], "influence": {}, "by_cause": {}, "untested": null, "depends_on": {}
    });
    let leak_imp = serde_json::json!({
        "packages": [{"location": "a", "name": "a", "version": "1"}],
        "not_checked": {},
        "findings": [{"behaviour": {"Connect": "imp.test"}, "verdict": {"Proven": {"causes": [[{"Package": "a"}]]}}, "rewritten": []}],
        "influence": {"imp.test": {"Influences": {"found": ["NPM_TOKEN"]}}},
        "by_cause": {}, "untested": null, "depends_on": {}
    });
    std::fs::write(&single, base(serde_json::Value::Null).to_string()).unwrap();
    std::fs::write(&old, base(clean_imp).to_string()).unwrap();
    std::fs::write(&new, base(leak_imp).to_string()).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_whydunit")).args(args).env("PATH", "").output().unwrap();
        (out.status.code(), String::from_utf8(out.stdout).unwrap())
    };
    let (code, text) = run(&["compare", &old, &new, "--fail-on-findings"]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("WHEN IMPORTED") && text.contains("imp.test"), "{text}");
    let (code, text) = run(&["compare", &single, &new, "--fail-on-findings"]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("only the new result checked"), "{text}");
}
