//! Lists and safely deletes saved run folders inside `runs`.

use anyhow::{Context, bail};
use std::{
    collections::BTreeSet,
    fs::{self, Metadata},
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunFolder {
    pub name: String,
    pub bytes: u64,
    pub files: usize,
    pub has_link: bool,
}

/// Lists direct child folders of `root` with their sizes without following links.
pub fn list(root: &Path) -> anyhow::Result<Vec<RunFolder>> {
    if !root.exists() && fs::symlink_metadata(root).is_err() {
        return Ok(Vec::new());
    }
    check_real_dir(root, "runs folder")?;
    let mut folders = Vec::new();
    for entry in fs::read_dir(root).with_context(|| format!("could not read {}", root.display()))? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if !meta.is_dir() || is_link(&meta) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let (bytes, files, has_link) = measure(&path)?;
        folders.push(RunFolder { name, bytes, files, has_link });
    }
    folders.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(folders)
}

/// Deletes only the explicitly named direct child folders of `root`. Every target is
/// checked before anything is deleted, and links or paths leaving `root` are refused.
pub fn delete(root: &Path, names: &[&str]) -> anyhow::Result<(usize, u64)> {
    if names.is_empty() {
        bail!("name at least one run folder to delete");
    }
    check_real_dir(root, "runs folder")?;
    let root_canon = fs::canonicalize(root).with_context(|| format!("could not resolve {}", root.display()))?;
    let unique: BTreeSet<&str> = names.iter().copied().collect();
    let mut targets: Vec<(PathBuf, u64)> = Vec::with_capacity(unique.len());
    for name in unique {
        validate_name(name)?;
        let target = root.join(name);
        let meta = fs::symlink_metadata(&target).with_context(|| format!("no run folder called {name}"))?;
        if is_link(&meta) {
            bail!("refusing to follow link {name}");
        }
        if !meta.is_dir() {
            bail!("{name} is not a run folder");
        }
        let canon = fs::canonicalize(&target).with_context(|| format!("could not resolve {name}"))?;
        if canon.parent() != Some(root_canon.as_path()) {
            bail!("refusing path outside the runs folder: {name}");
        }
        let (bytes, _, has_link) = measure(&target)?;
        if has_link {
            bail!("refusing to delete {name} because it contains a link");
        }
        targets.push((target, bytes));
    }
    let mut removed = 0u64;
    for (target, bytes) in &targets {
        fs::remove_dir_all(target).with_context(|| format!("could not delete {}", target.display()))?;
        removed += bytes;
    }
    Ok((targets.len(), removed))
}

fn validate_name(name: &str) -> anyhow::Result<()> {
    let mut parts = Path::new(name).components();
    let valid = matches!(parts.next(), Some(Component::Normal(part)) if part == name)
        && parts.next().is_none()
        && !name.contains(['/', '\\', '\0']);
    if !valid {
        bail!("invalid run folder name: {name}");
    }
    Ok(())
}

fn check_real_dir(path: &Path, label: &str) -> anyhow::Result<()> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("could not inspect {label}"))?;
    if is_link(&meta) {
        bail!("refusing to follow link at {label}");
    }
    if !meta.is_dir() {
        bail!("{label} is not a directory");
    }
    Ok(())
}

#[cfg(windows)]
fn is_link(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    // Junctions are reparse points, but do not count as symbolic links.
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link(meta: &Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn measure(dir: &Path) -> anyhow::Result<(u64, usize, bool)> {
    let (mut bytes, mut files, mut has_link) = (0u64, 0usize, false);
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if is_link(&meta) {
            has_link = true;
        } else if meta.is_dir() {
            let (b, f, l) = measure(&path)?;
            bytes += b;
            files += f;
            has_link |= l;
        } else if meta.is_file() {
            bytes += meta.len();
            files += 1;
        }
    }
    Ok((bytes, files, has_link))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    fn make_dir_link(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "could not create junction");
    }

    #[cfg(unix)]
    fn make_dir_link(link: &Path, target: &Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    #[test]
    fn lists_and_deletes_only_named_folders() {
        let root = tempfile::tempdir().unwrap();
        assert!(list(&root.path().join("missing")).unwrap().is_empty());
        let runs = root.path().join("runs");
        fs::create_dir_all(runs.join("100/sub")).unwrap();
        fs::create_dir_all(runs.join("200")).unwrap();
        fs::write(runs.join("100/a.json"), "abcd").unwrap();
        fs::write(runs.join("100/sub/b.json"), "ef").unwrap();
        fs::write(runs.join("200/c.json"), "12345").unwrap();
        fs::write(runs.join("stray.txt"), "x").unwrap();

        let listed = list(&runs).unwrap();
        assert_eq!(
            listed,
            vec![
                RunFolder { name: "100".into(), bytes: 6, files: 2, has_link: false },
                RunFolder { name: "200".into(), bytes: 5, files: 1, has_link: false },
            ]
        );
        assert_eq!(delete(&runs, &["100", "100"]).unwrap(), (1, 6));
        assert!(!runs.join("100").exists());
        assert!(runs.join("200/c.json").exists());
        assert!(runs.join("stray.txt").exists());
    }

    #[test]
    fn refuses_traversal_invalid_names_and_links() {
        let root = tempfile::tempdir().unwrap();
        let outside = root.path().join("outside");
        let runs = root.path().join("runs");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), "safe").unwrap();
        fs::create_dir_all(runs.join("good")).unwrap();
        fs::write(runs.join("good/data.json"), "ok").unwrap();
        fs::create_dir_all(runs.join("nested")).unwrap();
        fs::write(runs.join("stray.txt"), "no").unwrap();

        for bad in ["", ".", "..", "../outside", "a/b", "a\\b", "missing", "stray.txt"] {
            assert!(delete(&runs, &[bad]).is_err(), "{bad:?}");
        }
        assert!(delete(&runs, &[]).is_err());
        // A bad second name prevents deleting the first.
        assert!(delete(&runs, &["good", "../outside"]).is_err());
        assert!(runs.join("good/data.json").exists());

        make_dir_link(&runs.join("escape"), &outside);
        assert!(list(&runs).unwrap().iter().all(|f| f.name != "escape"));
        assert!(delete(&runs, &["escape"]).is_err());
        assert!(outside.join("keep.txt").exists());

        make_dir_link(&runs.join("nested").join("inside"), &outside);
        assert!(list(&runs).unwrap().iter().any(|f| f.name == "nested" && f.has_link));
        assert!(delete(&runs, &["nested"]).is_err());
        assert!(outside.join("keep.txt").exists());

        let linked_runs = root.path().join("linked-runs");
        make_dir_link(&linked_runs, &outside);
        assert!(list(&linked_runs).is_err());
        assert!(delete(&linked_runs, &["good"]).is_err());
        assert!(outside.join("keep.txt").exists());
    }
}
