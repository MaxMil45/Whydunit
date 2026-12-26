//! Reads `strace -ff -y` output, one process per file.

use crate::{
    model::Behaviour,
    policy::{clean, is_sensitive},
    secrets::NPM_OWN,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

/// Ports that always have a server. Port 0 is only used to look up routes.
const RECORDED_PORTS: [u16; 4] = [0, 53, 80, 443];
/// The fake internet gives names addresses from here to the end of 127.0.0.0/8.
const FIRST_NAMED: Ipv4Addr = Ipv4Addr::new(127, 1, 0, 0);
/// Shared by all packages for scratch files.
const SHARED_CACHE: &str = "/work/node_modules/.cache";

#[derive(Debug, Default)]
pub struct Trace {
    pub behaviours: BTreeSet<Behaviour>,
    /// Something was sent to a local port that the fake internet does not record.
    pub uncaptured: bool,
    /// The same for the address of a name, where the fake internet may record every port.
    pub other_port: bool,
    /// Why the trace cannot be relied on, if it cannot.
    pub problem: Option<&'static str>,
}

/// Whose work a process is doing.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Owner {
    Npm,
    /// The install script of the package in this folder.
    Script(String),
    Unknown,
}

struct Process {
    /// Threads share a working folder, so this points into a common list.
    folder: usize,
    owner: Owner,
}

/// Reads one trace per process. `start` is the folder that processes nothing started began
/// in. The first of them is npm, unless packages were loaded instead of installed.
///
/// Calls are replayed in the order they happened, because one thread can change the
/// folder that a call in another thread is relative to.
pub fn parse_traces(files: &BTreeMap<u32, String>, start: &str, loading: bool) -> Trace {
    let mut trace = Trace::default();
    let mut calls = Vec::new();
    for (pid, text) in files {
        for line in text.lines() {
            let (at, line) = timestamp(line);
            if line.is_empty() || line.starts_with("+++") || line.starts_with("---") {
                continue;
            }
            match Call::parse(line) {
                Some(call) => calls.push((at, *pid, call)),
                // A process killed in the middle of a call leaves it unfinished.
                None if line.ends_with("<unfinished ...>") => {}
                None => trace.problem = Some("part of its trace could not be read"),
            }
        }
    }
    calls.sort_by_key(|(at, ..)| *at);

    let children: BTreeSet<u32> = calls.iter().filter_map(|(_, _, call)| call.started_process()).collect();
    if children.iter().any(|pid| !files.contains_key(pid)) {
        trace.problem = Some("the trace of one of its processes is missing");
    }
    let mut folders = vec![Some(start.to_owned())];
    let mut processes = BTreeMap::new();
    // The install itself is the first process that nothing in the trace started.
    let began = |text: &String| text.lines().next().map_or(0, |line| timestamp(line).0);
    let unstarted = files.iter().filter(|(pid, _)| !children.contains(pid));
    if loading {
        for (pid, _) in unstarted {
            folders.push(folders[0].clone());
            processes.insert(*pid, Process { folder: folders.len() - 1, owner: Owner::Unknown });
        }
    } else if let Some((pid, _)) = unstarted.min_by_key(|(_, text)| began(text)) {
        processes.insert(*pid, Process { folder: 0, owner: Owner::Npm });
    }
    let modules = format!("{start}/node_modules/");
    for (_, pid, call) in &calls {
        let process = processes.entry(*pid).or_insert_with(|| {
            // Nothing links this process to a parent, so its folder is unknown.
            folders.push(None);
            Process { folder: folders.len() - 1, owner: Owner::Unknown }
        });
        let mut reader = Reader { folder: folders[process.folder].clone(), owner: &process.owner, trace: &mut trace };
        // A call whose arguments have an unexpected shape adds nothing.
        let _ = reader.record(call);
        let folder = reader.folder;
        // npm starts each script in the folder of its package.
        if call.name == "execve"
            && call.succeeded()
            && process.owner == Owner::Npm
            && let Some(folder) = folder.as_ref().filter(|folder| folder.starts_with(&modules))
        {
            process.owner = Owner::Script(folder.clone());
        }
        folders[process.folder].clone_from(&folder);
        if let Some(child) = call.started_process() {
            let (shared, owner) = (process.folder, process.owner.clone());
            let folder = if call.args.iter().any(|arg| arg.contains("CLONE_FS")) {
                shared
            } else {
                folders.push(folder);
                folders.len() - 1
            };
            processes.insert(child, Process { folder, owner });
        }
    }
    trace
}

/// Splits off the time in nanoseconds that starts each line.
fn timestamp(line: &str) -> (u128, &str) {
    let parsed = line.split_once(' ').and_then(|(time, rest)| {
        let (seconds, nanos) = time.split_once('.')?;
        Some((seconds.parse::<u128>().ok()? * 1_000_000_000 + nanos.parse::<u128>().ok()?, rest.trim_start()))
    });
    parsed.unwrap_or((0, line))
}

struct Call<'a> {
    name: &'a str,
    args: Vec<&'a str>,
    result: &'a str,
}

impl<'a> Call<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let (name, rest) = line.split_once('(')?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        let (args, tail) = split_args(rest)?;
        Some(Call { name, args, result: tail.trim_start().strip_prefix('=')?.trim() })
    }

    fn succeeded(&self) -> bool {
        self.result.starts_with(|c: char| c.is_ascii_digit())
    }

    /// Whether the file it named does not exist.
    fn missed(&self) -> bool {
        self.result.starts_with("-1 ENOENT")
    }

    fn started_process(&self) -> Option<u32> {
        matches!(self.name, "clone" | "clone3" | "fork" | "vfork").then(|| self.result.parse().ok()).flatten()
    }

    /// The real path that was opened, after following links.
    fn opened_path(&self) -> Option<String> {
        let (_, path) = self.result.split_once('<')?;
        Some(unescape(&path[..path.rfind('>')?]))
    }
}

struct Reader<'a> {
    folder: Option<String>,
    owner: &'a Owner,
    trace: &'a mut Trace,
}

impl Reader<'_> {
    /// Returns `None` when an argument does not have the expected shape.
    fn record(&mut self, call: &Call) -> Option<()> {
        let arg = |i: usize| call.args.get(i).copied();
        if let Some(folder) = call.args.iter().find_map(|a| a.strip_prefix("AT_FDCWD<")?.strip_suffix('>')) {
            self.folder = Some(unescape(folder));
        }
        // Blocked attempts to send still show intent, so failures count here.
        match call.name {
            "connect" => return self.contacted(arg(1)?),
            "sendto" => return self.contacted(arg(4)?),
            "sendmsg" | "sendmmsg" => {
                for message in arg(1)?.split("msg_name=").skip(1) {
                    let _ = self.contacted(message.split("msg_namelen=").next()?);
                }
                return Some(());
            }
            "open" | "access" | "stat" | "lstat" if call.missed() => self.missed(self.resolve(arg(0)?)?),
            "openat" | "openat2" | "faccessat" | "faccessat2" | "newfstatat" | "statx" if call.missed() => {
                self.missed(path_at(arg(0)?, arg(1)?)?);
            }
            _ => {}
        }
        if !call.succeeded() {
            return None;
        }
        match call.name {
            "chdir" => self.folder = Some(self.resolve(arg(0)?)?),
            "fchdir" => self.folder = Some(folder_of(arg(0)?)?),
            "open" => self.opened(call.opened_path().or_else(|| self.resolve(arg(0)?))?, arg(1)?),
            "openat" => self.opened(call.opened_path().or_else(|| path_at(arg(0)?, arg(1)?))?, arg(2)?),
            "openat2" => {
                let flags = arg(2)?.split_once("flags=")?.1.split([',', '}']).next()?;
                self.opened(call.opened_path().or_else(|| path_at(arg(0)?, arg(1)?))?, flags);
            }
            "creat" => self.wrote(call.opened_path().or_else(|| self.resolve(arg(0)?))?),
            "truncate" => self.wrote(self.resolve(arg(0)?)?),
            "mkdir" | "mknod" => self.wrote(self.resolve(arg(0)?)?),
            "mkdirat" | "mknodat" => self.wrote(path_at(arg(0)?, arg(1)?)?),
            // A second name for a file gives access to it without ever opening the first.
            "link" => self.linked(self.resolve(arg(0)?)?, self.resolve(arg(1)?)?),
            "linkat" => self.linked(path_at(arg(0)?, arg(1)?)?, path_at(arg(2)?, arg(3)?)?),
            "symlink" => self.wrote(self.resolve(arg(1)?)?),
            "symlinkat" => self.wrote(path_at(arg(1)?, arg(2)?)?),
            "unlink" | "rmdir" => self.deleted(self.resolve(arg(0)?)?),
            "unlinkat" => self.deleted(path_at(arg(0)?, arg(1)?)?),
            "rename" => {
                self.deleted(self.resolve(arg(0)?)?);
                self.wrote(self.resolve(arg(1)?)?);
            }
            "renameat" | "renameat2" => {
                self.deleted(path_at(arg(0)?, arg(1)?)?);
                self.wrote(path_at(arg(2)?, arg(3)?)?);
            }
            "execve" => {
                self.trace.behaviours.insert(Behaviour::Exec(self.resolve(arg(0)?)?));
            }
            _ => {}
        }
        Some(())
    }

    /// Makes a path absolute, or marks it with `?` if the folder is unknown.
    fn resolve(&self, path: &str) -> Option<String> {
        let path = quoted(path)?;
        if path.starts_with('/') {
            return Some(path);
        }
        Some(format!("{}/{path}", self.folder.as_deref().unwrap_or("?").trim_end_matches('/')))
    }

    fn opened(&mut self, path: String, flags: &str) {
        let mode = flags.split('|').next().unwrap_or_default();
        if matches!(mode, "O_RDONLY" | "O_RDWR") {
            self.read(path.clone());
        }
        // A file can be emptied even when it is opened only for reading.
        if matches!(mode, "O_WRONLY" | "O_RDWR") || flags.split('|').any(|flag| flag == "O_TRUNC") {
            self.wrote(path);
        }
    }

    fn read(&mut self, path: String) {
        if *self.owner != Owner::Npm || path != NPM_OWN {
            self.trace.behaviours.insert(Behaviour::Read(path));
        }
    }

    fn missed(&mut self, path: String) {
        if *self.owner != Owner::Npm && is_sensitive(&path) {
            self.trace.behaviours.insert(Behaviour::Probe(path));
        }
    }

    fn linked(&mut self, from: String, to: String) {
        self.read(from);
        self.wrote(to);
    }

    fn wrote(&mut self, path: String) {
        self.altered(&path);
        self.trace.behaviours.insert(Behaviour::Write(path));
    }

    fn deleted(&mut self, path: String) {
        self.altered(&path);
        self.trace.behaviours.insert(Behaviour::Delete(path));
    }

    /// Notes a change that a script made inside the project but outside its own package.
    fn altered(&mut self, path: &str) {
        let Owner::Script(own) = self.owner else { return };
        let path = clean(path);
        if inside(&path, "/work") && !inside(&path, own) && !inside(&path, SHARED_CACHE) {
            self.trace.behaviours.insert(Behaviour::Tamper(path));
        }
    }

    fn contacted(&mut self, address: &str) -> Option<()> {
        let address = socket_address(address)?;
        if !address.ip().is_loopback() && !address.ip().is_unspecified() {
            self.trace.behaviours.insert(Behaviour::Connect(address.to_string()));
        } else if !RECORDED_PORTS.contains(&address.port()) {
            // Loopback is the fake internet, which records real host names itself.
            match address.ip() {
                IpAddr::V4(ip) if ip >= FIRST_NAMED => self.trace.other_port = true,
                _ => self.trace.uncaptured = true,
            }
        }
        Some(())
    }
}

/// Splits arguments at top-level commas and returns the text after the closing bracket.
fn split_args(text: &str) -> Option<(Vec<&str>, &str)> {
    let mut args = Vec::new();
    let (mut start, mut depth, mut in_string, mut in_path, mut escaped) = (0, 0, false, false, false);
    for (at, c) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' if !in_path => in_string = !in_string,
            _ if in_string => {}
            '<' => in_path = true,
            '>' => in_path = false,
            _ if in_path => {}
            '(' | '[' | '{' => depth += 1,
            ')' if depth == 0 => {
                args.push(text[start..at].trim());
                return Some((args, &text[at + 1..]));
            }
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                args.push(text[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    None
}

fn path_at(directory: &str, path: &str) -> Option<String> {
    let path = quoted(path)?;
    if path.starts_with('/') {
        return Some(path);
    }
    Some(format!("{}/{path}", folder_of(directory).as_deref().unwrap_or("?").trim_end_matches('/')))
}

/// Whether a path is a folder or something in it.
fn inside(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Reads the folder from a descriptor such as `3</tmp>`.
fn folder_of(descriptor: &str) -> Option<String> {
    Some(unescape(descriptor.split_once('<')?.1.strip_suffix('>')?))
}

fn quoted(arg: &str) -> Option<String> {
    Some(unescape(arg.strip_prefix('"')?.strip_suffix('"')?))
}

/// Undoes C-style escapes, including the octal bytes used for non-ASCII names.
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'\\' || at + 1 == bytes.len() {
            out.push(bytes[at]);
            at += 1;
            continue;
        }
        at += 1;
        let octal = bytes[at..].iter().take(3).take_while(|b| (b'0'..=b'7').contains(b)).count();
        if octal > 0 {
            let value = bytes[at..at + octal].iter().fold(0u32, |n, b| n * 8 + u32::from(b - b'0'));
            out.push(value as u8);
            at += octal;
            continue;
        }
        out.push(match bytes[at] {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'v' => 0x0b,
            b'f' => 0x0c,
            other => other,
        });
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn socket_address(arg: &str) -> Option<SocketAddr> {
    let between = |open: &str, close: &str| arg.split_once(open)?.1.split_once(close).map(|p| p.0);
    let port = between("port=htons(", ")")?.parse().ok()?;
    let ip = between("inet_addr(\"", "\"").or_else(|| between("inet_pton(AF_INET6, \"", "\""))?;
    let ip = ip.parse::<IpAddr>().ok()?.to_canonical();
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Behaviour::*;

    fn check(line: &str, expected: &[Behaviour]) {
        assert_eq!(trace(&[(1, line)]).behaviours, expected.iter().cloned().collect(), "{line}");
    }

    #[test]
    fn successful_read() {
        check(
            r#"openat(AT_FDCWD</work>, "/home/node/.aws/credentials", O_RDONLY|O_CLOEXEC) = 17</home/node/.aws/credentials>"#,
            &[Read("/home/node/.aws/credentials".into())],
        );
    }

    #[test]
    fn failed_calls_are_ignored() {
        check(r#"openat(AT_FDCWD</work>, "/x", O_RDONLY) = -1 ENOENT (No such file or directory)"#, &[]);
        check(r#"execve("/bin/x", ["x"], 0x7ff /* 10 vars */) = -1 ENOENT (No such file or directory)"#, &[]);
        check(r#"unlink("/x") = -1 ENOENT (No such file or directory)"#, &[]);
    }

    #[test]
    fn relative_write_uses_directory() {
        check(
            r#"openat(AT_FDCWD</work>, "a b.txt", O_WRONLY|O_CREAT, 0666) = 3</work/a b.txt>"#,
            &[Write("/work/a b.txt".into())],
        );
    }

    #[test]
    fn octal_escapes_are_utf8() {
        check(
            r#"openat(AT_FDCWD</work>, "/tmp/caf\303\251", O_RDONLY) = 3</tmp/caf\303\251>"#,
            &[Read("/tmp/café".into())],
        );
    }

    #[test]
    fn quotes_and_separators_inside_names() {
        check(
            r#"openat(AT_FDCWD</tmp>, "a\", b) = 3 <x>.txt", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</tmp/a\", b) = 3 <x>.txt>"#,
            &[Write(r#"/tmp/a", b) = 3 <x>.txt"#.into())],
        );
    }

    #[test]
    fn read_write_open_is_both() {
        check(
            r#"openat(AT_FDCWD</>, "/x", O_RDWR|O_CLOEXEC) = 3</x>"#,
            &[Read("/x".into()), Write("/x".into())],
        );
    }

    #[test]
    fn folders_count_as_writes_and_deletes() {
        check(r#"mkdir("/x", 0777) = 0"#, &[Write("/x".into())]);
        check(r#"mkdir("/x", 0777) = -1 EEXIST (File exists)"#, &[]);
        check(r#"mkdirat(3</home>, "x", 0777) = 0"#, &[Write("/home/x".into())]);
        check(r#"mknodat(AT_FDCWD</work>, "/x", S_IFIFO|0666) = 0"#, &[Write("/x".into())]);
        check(r#"rmdir("/x") = 0"#, &[Delete("/x".into())]);
    }

    #[test]
    fn linking_to_a_file_counts_as_reading_it() {
        check(r#"link("/secret", "/tmp/x") = 0"#, &[Read("/secret".into()), Write("/tmp/x".into())]);
        check(
            r#"linkat(AT_FDCWD</home>, "secret", AT_FDCWD</home>, "/tmp/x", 0) = 0"#,
            &[Read("/home/secret".into()), Write("/tmp/x".into())],
        );
    }

    #[test]
    fn emptying_a_file_opened_for_reading_is_a_write() {
        check(
            r#"openat(AT_FDCWD</>, "/x", O_RDONLY|O_TRUNC) = 3</x>"#,
            &[Read("/x".into()), Write("/x".into())],
        );
    }

    #[test]
    fn creat_is_a_write() {
        check(r#"creat("/x", 0666) = 3</x>"#, &[Write("/x".into())]);
    }

    #[test]
    fn rename_deletes_old_and_writes_new() {
        let expected = [Delete("/tmp/a".into()), Write("/tmp/z".into())];
        check(r#"renameat2(AT_FDCWD</tmp>, "a", AT_FDCWD</tmp>, "z", RENAME_NOREPLACE) = 0"#, &expected);
        check(r#"rename("/tmp/a", "/tmp/z") = 0"#, &expected);
    }

    #[test]
    fn unlink_is_a_delete() {
        check(r#"unlinkat(AT_FDCWD</tmp>, "z", 0)        = 0"#, &[Delete("/tmp/z".into())]);
        check(r#"unlink("/tmp/z") = 0"#, &[Delete("/tmp/z".into())]);
    }

    #[test]
    fn exec_names_the_program() {
        check(
            r#"execve("/usr/bin/sh", ["sh", "-c", "echo \"hi\""], 0x7fff40e2bdf0 /* 10 vars */) = 0"#,
            &[Exec("/usr/bin/sh".into())],
        );
    }

    #[test]
    fn attempted_connections_count_even_when_blocked() {
        check(
            r#"connect(18<socket:[123]>, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("1.1.1.1")}, 16) = -1 ENETUNREACH (Network is unreachable)"#,
            &[Connect("1.1.1.1:80".into())],
        );
        check(
            r#"connect(18<socket:[123]>, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2606:4700::1111", &sin6_addr), sin6_scope_id=0}, 28) = -1 ENETUNREACH (Network is unreachable)"#,
            &[Connect("[2606:4700::1111]:443".into())],
        );
    }

    #[test]
    fn local_connections_are_ignored() {
        for line in [
            r#"connect(18<socket:[1]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.1")}, 16) = 0"#,
            r#"connect(18<socket:[1]>, {sa_family=AF_INET6, sin6_port=htons(80), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = 0"#,
            r#"connect(18<socket:[1]>, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT (No such file or directory)"#,
            r#"connect(18<socket:[1]>, {sa_family=AF_UNSPEC, sa_data="\0\0"}, 16) = 0"#,
        ] {
            check(line, &[]);
        }
    }

    fn trace(files: &[(u32, &str)]) -> Trace {
        parse_traces(&files.iter().map(|(pid, text)| (*pid, (*text).to_owned())).collect(), "/work", false)
    }

    #[test]
    fn relative_single_path_calls_use_the_working_folder() {
        let text = "rename(\"a.o\", \"lib.o\") = 0\nchdir(\"sub\") = 0\nunlink(\"b.o\") = 0\nfchdir(3</tmp>) = 0\nunlink(\"c\") = 0";
        let expected = [
            Delete("/work/a.o".into()),
            Write("/work/lib.o".into()),
            Delete("/work/sub/b.o".into()),
            Delete("/tmp/c".into()),
        ];
        assert_eq!(trace(&[(7, text)]).behaviours, BTreeSet::from(expected));
    }

    #[test]
    fn children_inherit_the_working_folder() {
        let parent = "1.1 chdir(\"/home/node\") = 0\n1.2 vfork() = 8\n1.3 chdir(\"/tmp\") = 0";
        let found = trace(&[(20, parent), (8, "1.4 unlink(\"x\") = 0")]);
        assert_eq!(found.behaviours, BTreeSet::from([Delete("/home/node/x".into())]));
        assert_eq!(found.problem, None);
    }

    #[test]
    fn threads_share_the_working_folder() {
        let parent = "1.1 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS, parent_tid=[9]) = 9\n1.2 chdir(\"/home/node\") = 0";
        let found = trace(&[(20, parent), (9, "1.3 unlink(\".bashrc\") = 0\n1.4 chdir(\"/tmp\") = 0")]);
        assert_eq!(found.behaviours, BTreeSet::from([Delete("/home/node/.bashrc".into())]));
    }

    #[test]
    fn a_child_without_a_trace_is_noticed() {
        assert!(trace(&[(7, "vfork() = 8")]).problem.is_some());
    }

    /// npm (process 1) starts the script of `own`, which runs `script` as process 2.
    fn as_script(script: &str) -> BTreeSet<Behaviour> {
        let script = format!("1.2 chdir(\"/work/node_modules/own\") = 0\n1.3 execve(\"/bin/sh\", [\"sh\"], 0x1 /* 9 vars */) = 0\n1.4 {script}");
        let mut found = trace(&[(1, "1.1 vfork() = 2"), (2, &script)]);
        assert_eq!(found.problem, None);
        found.behaviours.remove(&Exec("/bin/sh".into()));
        found.behaviours
    }

    #[test]
    fn changing_someone_elses_files_is_tampering() {
        let other = "/work/node_modules/other/index.js";
        for call in [format!("unlink(\"{other}\") = 0"), "unlink(\"../other/index.js\") = 0".into()] {
            assert!(as_script(&call).contains(&Tamper(other.into())), "{call}");
        }
        assert!(as_script("mkdir(\"/work/src\", 0777) = 0").contains(&Tamper("/work/src".into())));
        for call in ["mkdir(\"build\", 0777) = 0", "mkdir(\"/work/node_modules/.cache/x\", 0777) = 0", "mkdir(\"/tmp/x\", 0777) = 0"] {
            assert!(!as_script(call).iter().any(|b| matches!(b, Tamper(_))), "{call}");
        }
        // npm itself arranges files between packages.
        assert_eq!(trace(&[(1, "mkdir(\"/work/node_modules/x\", 0777) = 0")]).behaviours, BTreeSet::from([Write("/work/node_modules/x".into())]));
    }

    #[test]
    fn only_scripts_are_reported_for_reading_npm_settings() {
        let read = "openat(AT_FDCWD</work>, \"/home/node/.npmrc\", O_RDONLY) = 3</home/node/.npmrc>";
        assert!(trace(&[(1, read)]).behaviours.is_empty());
        assert_eq!(as_script(read), BTreeSet::from([Read(NPM_OWN.into())]));
    }

    #[test]
    fn looking_for_a_missing_secret_is_noticed() {
        let missing = |path: &str| format!("openat(AT_FDCWD</work>, \"{path}\", O_RDONLY) = -1 ENOENT (No such file or directory)");
        assert_eq!(as_script(&missing("/home/node/.kube/config")), BTreeSet::from([Probe("/home/node/.kube/config".into())]));
        for asked in [
            r#"access("/home/node/.netrc", F_OK) = -1 ENOENT (No such file or directory)"#,
            r#"statx(AT_FDCWD</work>, "/home/node/.netrc", AT_STATX_SYNC_AS_STAT, STATX_ALL, 0x7ffd) = -1 ENOENT (No such file or directory)"#,
        ] {
            assert_eq!(as_script(asked), BTreeSet::from([Probe("/home/node/.netrc".into())]), "{asked}");
        }
        assert!(as_script(&missing("/home/node/other")).is_empty());
        assert!(trace(&[(1, &missing("/home/node/.kube/config"))]).behaviours.is_empty());
    }

    #[test]
    fn a_line_that_cannot_be_read_spoils_the_trace() {
        assert!(trace(&[(7, "unlink(\"/x")]).problem.is_some());
        assert_eq!(trace(&[(7, "1.5 unlink(\"/x\" <unfinished ...>\n1.6 +++ killed by SIGKILL +++")]).problem, None);
    }

    #[test]
    fn strange_folder_names_do_not_hide_a_call() {
        // strace escapes the bracket that would otherwise end the folder name early.
        let line = r#"openat(AT_FDCWD</tmp/a\76b)x>, "/home/node/.bashrc", O_WRONLY|O_APPEND) = 3</home/node/.bashrc>"#;
        assert!(trace(&[(1, line)]).behaviours.contains(&Write("/home/node/.bashrc".into())));
    }

    #[test]
    fn an_unknown_folder_is_never_guessed() {
        // Nothing links process 9 to a parent, so its folder is unknown.
        let found = trace(&[(7, ""), (9, "unlink(\"b.o\") = 0")]);
        assert_eq!(found.behaviours, BTreeSet::from([Delete("?/b.o".into())]));
    }

    #[test]
    fn links_are_followed_to_the_real_file() {
        check(
            r#"openat(AT_FDCWD</work>, "/tmp/c", O_RDONLY) = 17</home/node/.aws/credentials>"#,
            &[Read("/home/node/.aws/credentials".into())],
        );
        check(r#"open("c", O_WRONLY) = 17</home/node/.bashrc>"#, &[Write("/home/node/.bashrc".into())]);
    }

    #[test]
    fn less_common_writes_are_seen() {
        check(r#"openat2(AT_FDCWD</work>, "x", {flags=O_WRONLY|O_CREAT, mode=0666, resolve=0}, 24) = 3</work/x>"#, &[Write("/work/x".into())]);
        check(r#"openat2(AT_FDCWD</>, "/x", {flags=O_RDONLY|O_TRUNC, mode=0, resolve=0}, 24) = 3</x>"#, &[Read("/x".into()), Write("/x".into())]);
        // The folder was deleted, so strace does not name it.
        check(r#"unlinkat(5, "x", 0) = 0"#, &[Delete("?/x".into())]);
        check(r#"truncate("/etc/x", 0) = 0"#, &[Write("/etc/x".into())]);
        check(r#"symlink("/etc/hosts", "/tmp/l") = 0"#, &[Write("/tmp/l".into())]);
        check(r#"symlinkat("/etc/hosts", AT_FDCWD</tmp>, "l") = 0"#, &[Write("/tmp/l".into())]);
    }

    #[test]
    fn datagrams_without_connect_are_seen() {
        let address = r#"{sa_family=AF_INET, sin_port=htons(99), sin_addr=inet_addr("8.8.8.8")}"#;
        let expected = [Connect("8.8.8.8:99".into())];
        check(&format!(r#"sendto(3<socket:[1]>, "inet_addr(\"1.1.1.1\")", 9, 0, {address}, 16) = -1 ENETUNREACH (Network is unreachable)"#), &expected);
        check(&format!("sendmsg(3<socket:[1]>, {{msg_name={address}, msg_namelen=16, msg_iov=[{{iov_base=\"hi\", iov_len=2}}], msg_iovlen=1}}, 0) = 2"), &expected);
        check(&format!("sendmmsg(3<socket:[1]>, [{{msg_hdr={{msg_name=NULL, msg_namelen=0}}}}, {{msg_hdr={{msg_name={address}, msg_namelen=16}}}}], 2, 0) = 2"), &expected);
        check(r#"sendto(3<socket:[1]>, "hi", 2, 0, NULL, 0) = 2"#, &[]);
    }

    #[test]
    fn local_ports_the_fake_internet_does_not_record_are_noticed() {
        let to = |ip, port| format!(r#"connect(18<socket:[1]>, {{sa_family=AF_INET, sin_port=htons({port}), sin_addr=inet_addr("{ip}")}}, 16) = -1 ECONNREFUSED (Connection refused)"#);
        for (ip, port, expected) in [
            ("127.0.0.1", 8443, (true, false)),
            ("127.0.255.255", 8443, (true, false)),
            ("127.1.0.0", 8443, (false, true)),
            ("127.255.0.9", 8443, (false, true)),
        ] {
            let found = trace(&[(7, &to(ip, port))]);
            assert_eq!((found.uncaptured, found.other_port), expected, "{ip}:{port}");
        }
        let mapped = r#"connect(18<socket:[1]>, {sa_family=AF_INET6, sin6_port=htons(8000), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::ffff:127.1.0.0", &sin6_addr), sin6_scope_id=0}, 28) = 0"#;
        assert!(trace(&[(7, mapped)]).other_port);
        for port in [0, 53, 80, 443] {
            let found = trace(&[(7, &to("127.0.0.1", port)), (8, &to("127.1.0.0", port))]);
            assert!(!found.uncaptured && !found.other_port, "{port}");
        }
    }

    #[test]
    fn noise_is_skipped() {
        let found = trace(&[(7, "+++ exited with 0 +++\n1.2 --- SIGCHLD {si_signo=SIGCHLD} ---\n")]);
        assert!(found.behaviours.is_empty() && found.problem.is_none());
    }
}
