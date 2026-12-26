//! Checks the container image directly, without the Rust runner.
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{path::Path, process::Command, sync::Once, thread::sleep, time::Duration};
use whydunit::docker::DockerRunner;

/// Building it, if needed, is the runner's job.
fn image() -> &'static str {
    static BUILT: Once = Once::new();
    BUILT.call_once(|| drop(DockerRunner::new(Duration::from_secs(1)).expect("the image builds")));
    whydunit::image::tag()
}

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
            "-v", &mount, image(), "node", "/opt/whydunit/sink.js",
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
        "no-new-privileges", "--user", "node", "-v", &resolv_mount(), image(), "node", "-e", script,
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
    // Started without the power to move traffic, it still works and says what it cannot read.
    assert!(sink.events().iter().any(|e| e["kind"] == "ready" && e["every_port"] == false));
}

#[test]
#[ignore = "needs docker"]
fn internet_is_unreachable() {
    let sink = Sink::start("internet");
    let out = node(&sink, "fetch('http://1.1.1.1/').then(()=>console.log('REACHED'),e=>console.log(e.cause.code))");
    assert_eq!(out.trim(), "ENETUNREACH");
}

#[test]
#[ignore = "needs docker"]
fn private_addresses_are_never_downloaded_from() {
    let script = "const {allowed,isPublic}=require('/opt/whydunit/download.js');
         const bad=['http://a.test/','https://a.test:8443/','https://u@a.test/','https://:p@a.test/','https://10.0.0.1/',
           'https://100.64.0.1/','https://169.254.169.254/','https://172.16.0.1/','https://192.168.1.1/','https://0x7f000001/',
           'https://[::1]/','https://[::ffff:10.0.0.1]/'];
         console.log(JSON.stringify([bad.filter(allowed),!!allowed('https://a.test/x?y=1'),isPublic('8.8.8.8'),isPublic('::1')]))";
    let (_, text) = docker(&["run", "--rm", "--network", "none", image(), "node", "-e", script]);
    assert_eq!(text.trim(), "[[],true,true,false]");
}

#[test]
#[ignore = "needs docker"]
fn every_download_is_asked_for_twice() {
    let script = "const {collect,planted}=require('/opt/whydunit/download.js');const fs=require('fs');
         const at=(name)=>'https://a.test/'+name, to=(location)=>({status:302,headers:{location}});
         const servers={[at('same')]:{bodies:['x']},[at('new')]:{bodies:['x','y']},[at('busy')]:{status:503},
           [at('rationed')]:{status:403,headers:{'x-ratelimit-remaining':'0'}},[at('gone')]:{status:404,bodies:['no']},
           [at('signed')]:to('https://b.test/f?s=1'),'https://b.test/f?s=1':{bodies:['z']},
           [at('moves')]:to('new2'),[at('new2')]:{bodies:['1','2']},[at('inside')]:to('https://10.0.0.1/'),[at('loop')]:to('loop')};
         const names=Object.keys(servers);
         collect(names.filter(n=>n.startsWith(at(''))&&!n.endsWith('new2')),['a.test','b.test'],planted(servers)).then(async r=>{
           const only=await collect([at('signed')],['a.test'],planted(servers));
           const kept=Object.keys(r.index).filter(k=>!fs.existsSync('/files/'+r.index[k].file));
           console.log(JSON.stringify([Object.keys(r.index).sort(),r.failed,r.changed.sort(),kept,Object.keys(only.index)]))})";
    let (_, text) = docker(&["run", "--rm", "--network", "none", image(), "node", "-e", script]);
    let got: serde_json::Value = serde_json::from_str(text.trim()).expect(&text);
    let a = |names: &[&str]| names.iter().map(|n| format!("https://a.test/{n}")).collect::<Vec<_>>();
    let mut answered = a(&["gone", "inside", "loop", "moves", "new", "new2", "same", "signed"]);
    answered.push("https://b.test/f?s=1".into());
    assert_eq!(got[0], serde_json::json!(answered));
    assert_eq!(got[1], serde_json::json!({"https://a.test/busy": "the server answered 503", "https://a.test/rationed": "the server answered 403"}));
    assert_eq!(got[2], serde_json::json!(a(&["moves", "new"])));
    assert_eq!(got[3], serde_json::json!([]));
    // A redirect to a host that was not allowed is recorded, but not followed.
    assert_eq!(got[4], serde_json::json!(a(&["signed"])));
}
