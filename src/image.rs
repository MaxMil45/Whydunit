//! The container image, built from files carried inside this program. Its tag comes from
//! their contents, so a changed script can never run in an image that was built before it.

use std::{fs, io, path::Path, sync::OnceLock};

const FILES: [(&str, &str); 12] = [
    ("Dockerfile", include_str!("../docker/Dockerfile")),
    ("sink.js", include_str!("../docker/sink.js")),
    ("entry.js", include_str!("../docker/entry.js")),
    ("switch.js", include_str!("../docker/switch.js")),
    ("fetch.js", include_str!("../docker/fetch.js")),
    ("download.js", include_str!("../docker/download.js")),
    ("prepare.js", include_str!("../docker/prepare.js")),
    ("named.js", include_str!("../docker/named.js")),
    ("no-git-prepare.js", include_str!("../docker/no-git-prepare.js")),
    ("run.js", include_str!("../docker/run.js")),
    ("load.js", include_str!("../docker/load.js")),
    ("clock.c", include_str!("../docker/clock.c")),
];

/// The image name, such as `whydunit-runner:5f0c…`.
pub fn tag() -> &'static str {
    static TAG: OnceLock<String> = OnceLock::new();
    TAG.get_or_init(|| {
        // FNV-1a. This tells versions apart, and does not protect against anyone.
        let bytes = FILES.iter().flat_map(|(name, text)| [*name, "\0", *text, "\0"]).flat_map(str::bytes);
        let hash = bytes.filter(|b| *b != b'\r').fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3));
        format!("whydunit-runner:{hash:016x}")
    })
}

/// Writes the build files, with the line endings that Linux expects.
pub fn write_to(folder: &Path) -> io::Result<()> {
    FILES.iter().try_for_each(|(name, text)| fs::write(folder.join(name), text.replace("\r\n", "\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_file_the_image_copies_is_included() {
        let dockerfile = FILES[0].1;
        let copied = dockerfile.lines().find_map(|line| line.strip_prefix("COPY ")).unwrap();
        for name in copied.split(' ').filter(|name| name.contains('.')) {
            assert!(FILES.iter().any(|(file, _)| *file == name), "{name}");
        }
        let folder = tempfile::tempdir().unwrap();
        write_to(folder.path()).unwrap();
        assert!(!fs::read_to_string(folder.path().join("entry.js")).unwrap().contains('\r'));
        assert!(tag().starts_with("whydunit-runner:"));
    }
}
