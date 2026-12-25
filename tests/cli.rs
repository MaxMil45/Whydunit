use std::process::Command;

fn whydunit(args: &[&str]) -> (Option<i32>, String) {
    // An empty PATH means the docker program cannot be found.
    let out = Command::new(env!("CARGO_BIN_EXE_whydunit")).args(args).env("PATH", "").output().unwrap();
    (out.status.code(), String::from_utf8(out.stderr).unwrap())
}

#[test]
fn says_when_docker_is_not_running() {
    let (code, message) = whydunit(&["gate"]);
    assert_eq!(code, Some(2));
    assert_eq!(message.trim(), "Docker is not running. Start Docker Desktop and try again.");
}

#[test]
fn explains_usage() {
    for args in [&[][..], &["nope"], &["gate", "--only"], &["runs", "delete"], &["npm", "--json"], &["npm", "a", "b"], &["npm", "--nope"], &["compare", "a"], &["compare", "a", "--json"]] {
        let (code, message) = whydunit(args);
        assert_eq!(code, Some(2));
        assert!(message.contains("Usage: whydunit npm [folder]"), "{message}");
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
    let (code, _) = whydunit(&["npm", "--report", file.to_str().unwrap(), "--sarif", sarif.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    let page = std::fs::read_to_string(file).unwrap();
    assert!(page.contains("INCOMPLETE INVESTIGATION") && page.contains("Docker is not running"));
    assert!(!page.contains("No reportable behaviour"));
    let data: serde_json::Value = serde_json::from_slice(&std::fs::read(sarif).unwrap()).unwrap();
    assert_eq!(data["version"], "2.1.0");
    assert_eq!(data["runs"][0]["invocations"][0]["executionSuccessful"], false);
    assert_eq!(data["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]["level"], "error");
}

#[test]
fn baseline_is_checked_before_docker_or_output_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("accepted.json");
    let file = path.to_str().unwrap();
    let output = dir.path().join("report.html");
    let check = || whydunit(&["npm", "--baseline", file, "--report", output.to_str().unwrap()]);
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
    assert!(check().1.contains("Docker is not running"));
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
}
