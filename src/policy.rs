//! Decides which behaviours are the same, and which are worth reporting.

use crate::{model::Behaviour, secrets::FILES};

/// Folders where writing is a normal part of an install.
const EXPECTED_WRITES: [&str; 6] = ["/work", "/tmp", "/out", "/dev", "/proc", "/home/node/.npm"];
/// Places below the home folder where real secrets are kept, but no fake one is.
const SENSITIVE: [&str; 16] = [
    ".azure", ".bash_history", ".cargo/credentials", ".cargo/credentials.toml", ".config/gcloud", ".config/gh",
    ".config/google-chrome", ".docker/config.json", ".gnupg", ".kube", ".mozilla", ".netrc", ".pypirc", ".ssh",
    ".yarnrc.yml", ".zsh_history",
];

pub fn normalise(behaviour: Behaviour) -> Behaviour {
    use Behaviour::*;
    match behaviour {
        Read(path) => Read(clean(&path)),
        Write(path) => Write(clean(&path)),
        Delete(path) => Delete(clean(&path)),
        Probe(path) => Probe(clean(&path)),
        Tamper(path) => Tamper(clean(&path)),
        Exec(path) => Exec(clean(&path)),
        Connect(host) => Connect(host.to_lowercase()),
    }
}

/// Everything is recorded, but only these behaviours are worth explaining.
pub fn is_reportable(behaviour: &Behaviour) -> bool {
    match behaviour {
        Behaviour::Connect(_) | Behaviour::Probe(_) | Behaviour::Tamper(_) => true,
        Behaviour::Read(path) => FILES.contains(&path.as_str()),
        Behaviour::Write(path) | Behaviour::Delete(path) => {
            !EXPECTED_WRITES.iter().any(|folder| {
                path.strip_prefix(folder).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
        }
        Behaviour::Exec(_) => false,
    }
}

/// Whether looking for this file is worth reporting even when it does not exist.
pub fn is_sensitive(path: &str) -> bool {
    let path = clean(path);
    path.strip_prefix("/home/node/").is_some_and(|rest| {
        SENSITIVE.iter().any(|place| rest.strip_prefix(place).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')))
    })
}

/// A leading `?` marks a path whose folder is unknown, and is kept.
pub fn clean(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("?/") {
        return format!("?{}", clean(rest));
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            name => parts.push(name),
        }
        // Every process can also reach the whole disk through this link.
        if matches!(parts[..], ["proc", _, "root"]) {
            parts.clear();
        }
    }
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Behaviour::*;

    #[test]
    fn normalises_paths_and_hosts() {
        assert_eq!(normalise(Write("/work/./a/../b".into())), Write("/work/b".into()));
        assert_eq!(normalise(Delete("/../x".into())), Delete("/x".into()));
        assert_eq!(normalise(Write("/proc/self/root/home/node/.bashrc".into())), Write("/home/node/.bashrc".into()));
        assert_eq!(normalise(Connect("Stats.TEST".into())), Connect("stats.test".into()));
    }

    #[test]
    fn unknown_folders_stay_unknown_and_are_reported() {
        let unknown = normalise(Delete("?/a/../b.o".into()));
        assert_eq!(unknown, Delete("?/b.o".into()));
        assert!(is_reportable(&unknown));
    }

    #[test]
    fn reports_connections_secrets_and_escapes() {
        for behaviour in [
            Connect("x.test".into()),
            Read("/home/node/.aws/credentials".into()),
            Write("/home/node/.bashrc".into()),
            Delete("/etc/hosts".into()),
            Write("/workspace".into()),
            Read("/home/node/.npmrc".into()),
            Tamper("/work/node_modules/other/index.js".into()),
        ] {
            assert!(is_reportable(&behaviour), "{behaviour:?}");
        }
    }

    #[test]
    fn knows_where_secrets_are_usually_kept() {
        for path in ["/home/node/.ssh/id_rsa", "/home/node/.kube/config", "/home/node/x/../.netrc"] {
            assert!(is_sensitive(path), "{path}");
        }
        for path in ["/home/node/.sshx", "/home/node/.config/puppeteer", "/etc/hosts", "/work/.netrc"] {
            assert!(!is_sensitive(path), "{path}");
        }
    }

    #[test]
    fn ignores_ordinary_activity() {
        for behaviour in [
            Read("/etc/passwd".into()),
            Exec("/usr/bin/sh".into()),
            Write("/work/a".into()),
            Write("/tmp/a".into()),
            Write("/out/a".into()),
            Write("/dev/null".into()),
            Write("/proc/self/x".into()),
            Delete("/home/node/.npm/_logs/a".into()),
        ] {
            assert!(!is_reportable(&behaviour), "{behaviour:?}");
        }
    }
}
