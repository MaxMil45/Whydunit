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
    for args in [&[][..], &["nope"], &["gate", "--only"], &["npm", "--json"], &["npm", "a", "b"], &["npm", "--nope"]] {
        let (code, message) = whydunit(args);
        assert_eq!(code, Some(2));
        assert!(message.contains("Usage: whydunit npm [folder]"), "{message}");
    }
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
    let (code, _) = whydunit(&["npm", "--report", file.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    let page = std::fs::read_to_string(file).unwrap();
    assert!(page.contains("INCOMPLETE INVESTIGATION") && page.contains("Docker is not running"));
    assert!(!page.contains("No reportable behaviour"));
}
