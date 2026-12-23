//! Checks the container image directly, without the Rust runner.
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{fs, path::Path, process::Command, thread::sleep, time::Duration};

const IMAGE: &str = "whydunit-runner:dev";

fn docker(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker").args(args).output().expect("docker starts");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

struct Sink(String);

impl Sink {
    fn start(name: &str) -> Self {
        let name = format!("whydunit-test-{name}-{}", std::process::id());
        let mount = resolv_mount();
        let (ok, text) = docker(&[
            "run", "-d", "--label", "whydunit-test=1", "--name", &name, "--network", "none",
            "-v", &mount, IMAGE, "node", "/opt/whydunit/sink.js",
        ]);
        let sink = Sink(name);
        assert!(ok, "sink did not start: {text}");
        for _ in 0..100 {
            if sink.log().contains(r#""kind":"ready""#) {
                return sink;
            }
            sleep(Duration::from_millis(100));
        }
        panic!("sink never became ready: {}", sink.log());
    }
    fn log(&self) -> String {
        docker(&["logs", &self.0]).1
    }
    fn events(&self) -> Vec<serde_json::Value> {
        self.log().lines().map(|l| serde_json::from_str(l).expect(l)).collect()
    }
    fn network(&self) -> String {
        format!("container:{}", self.0)
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        docker(&["rm", "-f", &self.0]);
    }
}

fn resolv_mount() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker/resolv.conf");
    format!("{}:/etc/resolv.conf:ro", path.display())
}

fn node(sink: &Sink, script: &str) -> String {
    docker(&[
        "run", "--rm", "--network", &sink.network(), "--cap-drop", "ALL", "--security-opt",
        "no-new-privileges", "--user", "node", "-v", &resolv_mount(), IMAGE, "node", "-e", script,
    ])
    .1
}

#[test]
#[ignore = "needs docker"]
fn sink_records_body() {
    let sink = Sink::start("body");
    let out = node(&sink, "fetch('http://a.test/?q=1',{method:'POST',body:'TOK',headers:{'X-Key':'k'}}).then(r=>r.text()).then(console.log)");
    assert_eq!(out.trim(), "ok");
    let http: Vec<_> = sink.events().into_iter().filter(|e| e["kind"] == "http").collect();
    assert_eq!(http.len(), 1);
    assert_eq!(http[0]["host"], "a.test");
    let request = String::from_utf8(STANDARD.decode(http[0]["request_b64"].as_str().unwrap()).unwrap()).unwrap();
    assert!(request.starts_with("POST /?q=1\n") && request.ends_with("\n\nTOK"), "{request}");
    assert!(request.to_lowercase().contains("\nx-key: k\n"), "{request}");
    assert!(sink.events().iter().any(|e| e["kind"] == "dns" && e["host"] == "a.test"));
}

#[test]
#[ignore = "needs docker"]
fn internet_is_unreachable() {
    let sink = Sink::start("internet");
    let out = node(&sink, "fetch('http://1.1.1.1/').then(()=>console.log('REACHED'),e=>console.log(e.cause.code))");
    assert_eq!(out.trim(), "ENETUNREACH");
}

/// Runs the full entry point on a one-package project and returns the hosts contacted.
fn install(name: &str, disabled: &str) -> Vec<String> {
    let input = std::env::temp_dir().join(format!("whydunit-{name}-{}", std::process::id()));
    let package = input.join("tree/node_modules/p");
    fs::create_dir_all(&package).unwrap();
    fs::write(input.join("tree/package.json"), r#"{"name":"app","version":"1.0.0","dependencies":{"p":"1.0.0"}}"#).unwrap();
    fs::write(package.join("package.json"), r#"{"name":"p","version":"1.0.0","scripts":{"postinstall":"node go.js"}}"#).unwrap();
    fs::write(package.join("go.js"), "fetch('http://p.test/',{method:'POST',body:'hi'})").unwrap();
    fs::write(input.join("run.json"), format!(r#"{{"disabled_packages":[{disabled}],"env":{{}},"token":"T"}}"#)).unwrap();

    let sink = Sink::start(name);
    let target = format!("{}-target", sink.0);
    let created = docker(&[
        "create", "--label", "whydunit-test=1", "--name", &target, "--network", &sink.network(),
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "node", "-v",
        &resolv_mount(), IMAGE, "node", "/opt/whydunit/entry.js",
    ]);
    assert!(created.0, "{}", created.1);
    assert!(docker(&["cp", &format!("{}/.", input.display()), &format!("{target}:/input")]).0);
    let (_, output) = docker(&["start", "-a", &target]);
    let copied = input.join("out");
    let got = docker(&["cp", &format!("{target}:/out"), &copied.display().to_string()]);
    docker(&["rm", "-f", &target]);
    assert!(got.0, "{}", got.1);
    let exit = fs::read_to_string(copied.join("exit.json")).expect(&output);
    assert_eq!(exit.trim(), r#"{"exit_code":0}"#, "{output}");
    assert!(fs::read_dir(&copied).unwrap().any(|f| f.unwrap().file_name().to_string_lossy().starts_with("trace.")));
    fs::remove_dir_all(&input).unwrap();
    sink.events().iter().filter(|e| e["kind"] == "http").map(|e| e["host"].as_str().unwrap().to_owned()).collect()
}

#[test]
#[ignore = "needs docker"]
fn disabled_package_script_does_not_run() {
    assert_eq!(install("enabled", ""), ["p.test"]);
    assert!(install("disabled", r#""p""#).is_empty());
}
