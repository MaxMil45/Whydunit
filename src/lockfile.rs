//! Explain installed copies using the lockfile's dependency edges, including hoisted packages.

use crate::docker::Package;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, VecDeque, btree_map::Entry};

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

type Parents<'a> = BTreeMap<&'a str, Vec<&'a str>>;

pub fn explain(contents: &str, packages: &mut [Package]) {
    let Ok(lock) = serde_json::from_str::<Value>(contents.trim_start_matches('\u{feff}')) else { return };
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
