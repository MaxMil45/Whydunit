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
    for args in [&[][..], &["nope"], &["gate", "--only"]] {
        let (code, message) = whydunit(args);
        assert_eq!(code, Some(2));
        assert!(message.contains("Usage: whydunit gate [--only <id>]"), "{message}");
    }
}
