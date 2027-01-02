//! Explain installed copies using the lockfile's dependency edges, including hoisted packages.

use crate::docker::Package;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chain {
    pub names: Vec<String>,
    pub other_direct_dependencies: usize,
}

/// An npm alias is installed under the dependency key, regardless of the manifest name.
/// Try the requesting package's own node_modules first, then its ancestors.
fn resolve<'a>(entries: &'a Map<String, Value>, mut from: &str, name: &str) -> Option<&'a str> {
    let valid = |s: &str| !matches!(s, "" | "." | "..") && !s.contains(['/', '\\']);
    let valid_name = match name.split_once('/') {
        Some((scope, part)) => scope.starts_with('@') && scope.len() > 1 && valid(scope) && valid(part),
        None => !name.starts_with('@') && valid(name),
    };
    if !valid_name {
        return None;
    }
    loop {
        let slash = if from.is_empty() { "" } else { "/" };
        let key = format!("{from}{slash}node_modules/{name}");
        if let Some((path, entry)) = entries.get_key_value(&key) {
            return (entry.is_object() && entry.get("link") != Some(&Value::Bool(true))).then_some(path);
        }
        if from.is_empty() {
            return None;
        }
        from = from.rsplit_once("/node_modules/").map_or("", |(parent, _)| parent);
    }
}

/// One installed copy as the lockfile describes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Locked {
    pub version: String,
    /// The checksum, or the commit for a git dependency.
    pub contents: Option<String>,
}

/// True when a lockfile `resolved` value (or version 1 `version`) names a git repository.
pub fn is_git_resolved(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if ["github:", "gitlab:", "bitbucket:", "gist:", "git://"].iter().any(|prefix| lower.starts_with(prefix)) {
        return true;
    }
    lower.strip_prefix("git+").and_then(|rest| rest.split_once("://")).is_some_and(|(scheme, _)| {
        let mut chars = scheme.bytes();
        chars.next().is_some_and(|b| b.is_ascii_alphabetic())
            && chars.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
    })
}

/// Dependencies that live on this computer (workspaces, linked folders and `file:` packages), by name.
pub fn local_packages(contents: &str) -> BTreeSet<String> {
    let Ok(lock) = serde_json::from_str::<Value>(contents.trim_start_matches('\u{feff}')) else {
        return BTreeSet::new();
    };
    local_packages_in(&lock)
}

/// Same as [`local_packages`], for a lockfile that has already been parsed.
pub fn local_packages_in(lock: &Value) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let is_file = |value: &Value| value.as_str().is_some_and(|value| value.starts_with("file:"));
    // Version 2 lockfiles have both lists. Version 3 has only `packages`, version 1 only `dependencies`.
    if let Some(entries) = lock["packages"].as_object() {
        for (path, entry) in entries {
            if let Some((_, name)) = path.rsplit_once("node_modules/")
                && (entry["link"] == Value::Bool(true) || is_file(&entry["resolved"]))
            {
                found.insert(name.to_owned());
            }
        }
    } else if let Some(entries) = lock["dependencies"].as_object() {
        found.extend(entries.iter().filter(|(_, entry)| is_file(&entry["version"])).map(|(name, _)| name.clone()));
    }
    found
}

/// Install paths below `node_modules` for git dependencies in the lockfile.
pub fn git_locations(contents: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let Ok(lock) = serde_json::from_str::<Value>(contents.trim_start_matches('\u{feff}')) else { return found };
    match lock["lockfileVersion"].as_u64() {
        Some(1) => {
            fn nested(entries: &Map<String, Value>, prefix: &str, found: &mut BTreeSet<String>) {
                for (name, entry) in entries {
                    let location = format!("{prefix}{name}");
                    if entry["version"].as_str().is_some_and(is_git_resolved) {
                        found.insert(location.clone());
                    }
                    if let Some(inner) = entry["dependencies"].as_object() {
                        nested(inner, &format!("{location}/node_modules/"), found);
                    }
                }
            }
            if let Some(deps) = lock["dependencies"].as_object() {
                nested(deps, "", &mut found);
            }
        }
        Some(2 | 3) => {
            if let Some(entries) = lock["packages"].as_object() {
                for (path, entry) in entries {
                    if let Some(location) = path.strip_prefix("node_modules/")
                        && entry["resolved"].as_str().is_some_and(is_git_resolved)
                    {
                        found.insert(location.to_owned());
                    }
                }
            }
        }
        _ => {}
    }
    found
}

/// Every copy in the lockfile by install path, including those with no install script.
pub fn locked(contents: &str) -> Option<BTreeMap<String, Locked>> {
    let lock: Value = serde_json::from_str(contents.trim_start_matches('\u{feff}')).ok()?;
    locked_in(&lock)
}

/// Same as [`locked`], for a lockfile that has already been parsed.
pub fn locked_in(lock: &Value) -> Option<BTreeMap<String, Locked>> {
    fn describe(entry: &Value) -> Locked {
        let text = |key: &str| entry[key].as_str();
        // The rest of a git address is left out, since it can hold a password.
        let commit = || text("resolved").or(text("version")).and_then(|url| url.rsplit_once('#')).map(|(_, commit)| commit);
        let version = text("version").unwrap_or("?");
        Locked {
            version: if version.contains(':') && !version.starts_with("npm:") { "?".into() } else { version.into() },
            contents: text("integrity").or_else(commit).map(Into::into),
        }
    }
    fn nested(entries: &Map<String, Value>, prefix: &str, found: &mut BTreeMap<String, Locked>) {
        for (name, entry) in entries {
            let location = format!("{prefix}{name}");
            if let Some(inner) = entry["dependencies"].as_object() {
                nested(inner, &format!("{location}/node_modules/"), found);
            }
            found.insert(location, describe(entry));
        }
    }
    let mut found = BTreeMap::new();
    match lock["lockfileVersion"].as_u64()? {
        1 => nested(lock["dependencies"].as_object().unwrap_or(&Map::new()), "", &mut found),
        2 | 3 => {
            for (path, entry) in lock["packages"].as_object()? {
                if let Some(location) = path.strip_prefix("node_modules/") {
                    found.insert(location.into(), describe(entry));
                }
            }
        }
        _ => return None,
    }
    Some(found)
}

type Parents<'a> = BTreeMap<&'a str, Vec<&'a str>>;

pub fn explain(contents: &str, packages: &mut [Package]) {
    let Ok(lock) = serde_json::from_str::<Value>(contents.trim_start_matches('\u{feff}')) else { return };
    explain_in(&lock, packages);
}

/// Same as [`explain`], for a lockfile that has already been parsed.
pub fn explain_in(lock: &Value, packages: &mut [Package]) {
    if !matches!(lock["lockfileVersion"].as_u64(), Some(2 | 3)) {
        return;
    }
    let Some(entries) = lock["packages"].as_object() else { return };
    let mut parents = Parents::new();
    for (path, entry) in entries {
        for kind in ["dependencies", "optionalDependencies", "peerDependencies", "devDependencies"] {
            if kind == "devDependencies" && !path.is_empty() {
                continue;
            }
            let Some(deps) = entry.get(kind).and_then(Value::as_object) else { continue };
            for name in deps.keys() {
                if let Some(child) = resolve(entries, path, name) {
                    parents.entry(child).or_default().push(path);
                }
            }
        }
    }
    for package in packages {
        package.chain = shortest(&parents, &format!("node_modules/{}", package.location));
    }
}

/// Walk backwards breadth first. Visit each copy once, even when several paths
/// lead to it. Keep walking after the first direct dependency to count the rest.
fn shortest(parents: &Parents<'_>, target: &str) -> Option<Chain> {
    let mut queue = VecDeque::from([target]);
    let mut next = BTreeMap::from([(target, None)]);
    let mut direct = Vec::new();
    while let Some(path) = queue.pop_front() {
        let Some(incoming) = parents.get(path) else { continue };
        if incoming.contains(&"") {
            direct.push(path);
        }
        for &parent in incoming {
            if !parent.is_empty() && let Entry::Vacant(slot) = next.entry(parent) {
                slot.insert(Some(path));
                queue.push_back(parent);
            }
        }
    }
    let names = std::iter::successors(Some(*direct.first()?), |path| next[path])
        .map(|path| path.rsplit_once("/node_modules/").map_or(&path["node_modules/".len()..], |(_, name)| name).to_owned())
        .collect();
    Some(Chain { names, other_direct_dependencies: direct.len() - 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn chain(lock: &Value, location: &str) -> Option<Chain> {
        let mut package: Package = serde_json::from_value(json!({"location": location, "name": "lie", "version": "1"})).unwrap();
        explain(&lock.to_string(), std::slice::from_mut(&mut package));
        package.chain
    }

    #[test]
    fn finds_git_locations_across_lockfile_versions() {
        for url in [
            "git+file:///tmp/repo.git#abc",
            "git+https://example.test/repo.git#abc",
            "git+ssh://git@example.test/repo.git#abc",
            "git://example.test/repo.git#abc",
            "github:org/repo#abc",
            "GITLAB:org/repo#abc",
            "bitbucket:org/repo#abc",
            "gist:12345",
        ] {
            assert!(is_git_resolved(url), "{url}");
        }
        for url in [
            "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
            "file:../local",
            "1.0.0",
            "npm:other@1.0.0",
            "git+://bad",
        ] {
            assert!(!is_git_resolved(url), "{url}");
        }
        let v3 = json!({"lockfileVersion": 3, "packages": {
            "": {},
            "node_modules/reg": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/reg/-/reg-1.0.0.tgz"},
            "node_modules/g": {"version": "1.0.0", "resolved": "git+file:///tmp/g.git#111"},
            "node_modules/p/node_modules/nested": {"version": "1.0.0", "resolved": "git+https://example.test/n.git#222"},
        }});
        assert_eq!(git_locations(&format!("\u{feff}{v3}")), BTreeSet::from(["g".into(), "p/node_modules/nested".into()]));
        let v1 = json!({"lockfileVersion": 1, "dependencies": {
            "reg": {"version": "1.0.0"},
            "p": {"version": "1.0.0", "dependencies": {
                "nested": {"version": "git+file:///tmp/n.git#333"},
            }},
        }});
        assert_eq!(git_locations(&v1.to_string()), BTreeSet::from(["p/node_modules/nested".into()]));
        assert!(git_locations("{").is_empty());
    }

    #[test]
    fn every_locked_copy_is_listed_without_addresses() {
        let new = json!({"lockfileVersion": 3, "packages": {
            "": {"version": "9"},
            "node_modules/a": {"version": "1.0.0", "integrity": "sha512-x"},
            "node_modules/a/node_modules/g": {"version": "2.0.0", "resolved": "git+https://user:pass@x.test/g.git#abc"},
        }});
        let old = json!({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "integrity": "sha512-x", "dependencies": {
            "g": {"version": "git+https://user:pass@x.test/g.git#abc"}}}}});
        let (new, old) = (locked(&new.to_string()).unwrap(), locked(&old.to_string()).unwrap());
        assert_eq!(new.keys().collect::<Vec<_>>(), ["a", "a/node_modules/g"]);
        assert_eq!(new["a"], old["a"]);
        assert_eq!(new["a/node_modules/g"].contents.as_deref(), Some("abc"));
        assert_eq!((old["a/node_modules/g"].version.as_str(), &old["a/node_modules/g"].contents), ("?", &Some("abc".into())));
        assert_eq!(locked("{"), None);
    }

    #[test]
    fn chains_count_distinct_roots_through_cycles_and_aliases() {
        for version in [2, 3] {
            let lock = json!({"lockfileVersion": version, "packages": {
                "": {"dependencies": {"a":"1", "b":"1"}, "devDependencies": {"@scope/tool":"npm:real@1"}},
                "node_modules/a": {"dependencies": {"b":"1", "via":"1"}},
                "node_modules/b": {"dependencies": {"via":"1"}},
                "node_modules/via": {"peerDependencies": {"x":"1"}},
                "node_modules/x": {"dependencies": {"a":"1"}},
                "node_modules/@scope/tool": {"name":"real", "optionalDependencies": {"x":"1"}},
            }});
            let result = chain(&lock, "x").unwrap();
            assert_eq!(result.names, ["@scope/tool", "x"]);
            assert_eq!(result.other_direct_dependencies, 2);
            assert_eq!(chain(&lock, "a").unwrap().names, ["a"]);
        }
    }

    #[test]
    fn chains_resolve_the_nearest_copy_and_never_infer_a_root_from_hoisting() {
        let lock = json!({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"a":"1"}},
            "node_modules/a": {"dependencies": {"@s/b":"1"}, "devDependencies": {"x":"1"}},
            "node_modules/a/node_modules/@s/b": {"dependencies": {"x":"1"}},
            "node_modules/a/node_modules/x": {},
            "node_modules/x": {}
        }});
        assert_eq!(chain(&lock, "a/node_modules/x").unwrap().names, ["a", "@s/b", "x"]);
        assert_eq!(chain(&lock, "x"), None);
        assert_eq!(chain(&json!({"lockfileVersion": 1, "dependencies": {"x": {}}}), "x"), None);
    }
}
