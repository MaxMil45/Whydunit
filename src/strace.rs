//! Reads `strace -ff -y` output, one process per file.

use crate::model::Behaviour;
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};

/// Lines that are not a recognised, complete system call are skipped.
pub fn parse_trace(text: &str) -> BTreeSet<Behaviour> {
    let mut found = BTreeSet::new();
    for line in text.lines() {
        if let Some(call) = Call::parse(line) {
            // A call whose arguments have an unexpected shape adds nothing.
            let _ = call.behaviours(&mut found);
        }
    }
    found
}

struct Call<'a> {
    name: &'a str,
    args: Vec<&'a str>,
    succeeded: bool,
}

impl<'a> Call<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let (name, rest) = line.split_once('(')?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        let (args, tail) = split_args(rest)?;
        let result = tail.trim_start().strip_prefix('=')?.trim_start();
        Some(Call { name, args, succeeded: result.starts_with(|c: char| c.is_ascii_digit()) })
    }

    /// Returns `None` when an argument does not have the expected shape.
    fn behaviours(&self, found: &mut BTreeSet<Behaviour>) -> Option<()> {
        let arg = |i: usize| self.args.get(i).copied();
        if self.name == "connect" {
            // A blocked attempt still shows intent, so failures count here.
            let address = remote_address(arg(1)?)?;
            found.insert(Behaviour::Connect(address.to_string()));
            return Some(());
        }
        if !self.succeeded {
            return None;
        }
        match self.name {
            "open" => opened(quoted(arg(0)?)?, arg(1)?, found),
            "openat" => opened(path_at(arg(0)?, arg(1)?)?, arg(2)?, found),
            "creat" => {
                found.insert(Behaviour::Write(quoted(arg(0)?)?));
            }
            "unlink" => {
                found.insert(Behaviour::Delete(quoted(arg(0)?)?));
            }
            "unlinkat" => {
                found.insert(Behaviour::Delete(path_at(arg(0)?, arg(1)?)?));
            }
            "rename" => {
                found.insert(Behaviour::Delete(quoted(arg(0)?)?));
                found.insert(Behaviour::Write(quoted(arg(1)?)?));
            }
            "renameat" | "renameat2" => {
                found.insert(Behaviour::Delete(path_at(arg(0)?, arg(1)?)?));
                found.insert(Behaviour::Write(path_at(arg(2)?, arg(3)?)?));
            }
            "execve" => {
                found.insert(Behaviour::Exec(quoted(arg(0)?)?));
            }
            _ => {}
        }
        Some(())
    }
}

fn opened(path: String, flags: &str, found: &mut BTreeSet<Behaviour>) {
    let mode = flags.split('|').next().unwrap_or_default();
    if matches!(mode, "O_RDONLY" | "O_RDWR") {
        found.insert(Behaviour::Read(path.clone()));
    }
    if matches!(mode, "O_WRONLY" | "O_RDWR") {
        found.insert(Behaviour::Write(path));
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
    let base = directory.split_once('<')?.1.strip_suffix('>')?;
    Some(format!("{}/{path}", unescape(base).trim_end_matches('/')))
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

fn remote_address(arg: &str) -> Option<SocketAddr> {
    let between = |open: &str, close: &str| arg.split_once(open)?.1.split_once(close).map(|p| p.0);
    let port = between("port=htons(", ")")?.parse().ok()?;
    let ip = between("inet_addr(\"", "\"").or_else(|| between("inet_pton(AF_INET6, \"", "\""))?;
    let ip = ip.parse::<IpAddr>().ok()?.to_canonical();
    // Loopback is the fake internet, which records the real host name itself.
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Behaviour::*;

    fn check(line: &str, expected: &[Behaviour]) {
        assert_eq!(parse_trace(line), expected.iter().cloned().collect(), "{line}");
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

    #[test]
    fn noise_and_truncated_lines_are_skipped() {
        check("+++ exited with 0 +++\n--- SIGCHLD {si_signo=SIGCHLD} ---\nopenat(AT_FDCWD</work>, \"/x\nopenat(", &[]);
    }
}
