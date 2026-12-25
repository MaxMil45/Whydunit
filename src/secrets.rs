//! Fake secrets to leave lying around, and how to recognise them in what is sent.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE},
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    hash::{BuildHasher, RandomState},
};

/// Files that hold a fake secret in every experiment.
pub const FILES: [&str; 4] =
    ["/home/node/.aws/credentials", "/home/node/.git-credentials", "/home/node/.npmrc", "/home/node/.ssh/id_ed25519"];

/// npm reads its own settings file, which says nothing about the packages.
pub const NPM_OWN: &str = "/home/node/.npmrc";

/// One full set of fake secrets. The values inside are the parts worth stealing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Secrets {
    values: BTreeMap<&'static str, Vec<String>>,
}

impl Secrets {
    /// Two sets with nothing in common, not even their lengths, new in every session
    /// so that code cannot recognise them.
    pub fn pair() -> [Self; 2] {
        let seed = RandomState::new().hash_one("whydunit");
        [Self::from_seed(seed, 0), Self::from_seed(seed ^ 0x9e37_79b9_7f4a_7c15, 4)]
    }

    pub fn from_seed(seed: u64, longer: usize) -> Self {
        let mut text = Letters(seed);
        let mut word = |length: usize| text.word(length + longer);
        let values = BTreeMap::from([
            ("~/.aws/credentials", vec![word(16).to_uppercase(), word(40)]),
            ("~/.git-credentials", vec![word(36)]),
            ("~/.npmrc", vec![word(36)]),
            ("~/.ssh/id_ed25519", vec![word(60), word(60)]),
            ("GITHUB_TOKEN", vec![word(36)]),
            ("NPM_TOKEN", vec![word(36)]),
        ]);
        Self { values }
    }

    pub fn names(&self) -> impl Iterator<Item = &'static str> {
        self.values.keys().copied()
    }

    pub fn values(&self) -> &BTreeMap<&'static str, Vec<String>> {
        &self.values
    }

    /// The same set, with one secret taken from another set.
    #[must_use]
    pub fn with(&self, name: &'static str, other: &Self) -> Self {
        let mut values = self.values.clone();
        values.insert(name, other.values[name].clone());
        Self { values }
    }

    fn value(&self, name: &str, n: usize) -> &str {
        &self.values[name][n]
    }

    pub fn files(&self) -> BTreeMap<&'static str, String> {
        let aws = "~/.aws/credentials";
        let key = "~/.ssh/id_ed25519";
        BTreeMap::from([
            (
                FILES[0],
                format!("[default]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\n", self.value(aws, 0), self.value(aws, 1)),
            ),
            (FILES[1], format!("https://dev:ghp_{}@github.com\n", self.value("~/.git-credentials", 0))),
            (FILES[2], format!("//registry.npmjs.org/:_authToken=npm_{}\n", self.value("~/.npmrc", 0))),
            (
                FILES[3],
                format!(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
                    self.value(key, 0),
                    self.value(key, 1)
                ),
            ),
        ])
    }

    pub fn environment(&self) -> BTreeMap<&'static str, String> {
        BTreeMap::from([
            ("GITHUB_TOKEN", format!("ghp_{}", self.value("GITHUB_TOKEN", 0))),
            ("NPM_TOKEN", format!("npm_{}", self.value("NPM_TOKEN", 0))),
        ])
    }

    /// The names of the secrets found in a request, plainly or in a common encoding.
    pub fn found_in(&self, sent: &[u8]) -> BTreeSet<String> {
        let lower = sent.to_ascii_lowercase();
        self.search(|value| {
            contains(sent, value.as_bytes())
                || contains(&lower, hex(value).as_bytes())
                || base64_cores(value.as_bytes()).iter().any(|core| contains(sent, core.as_bytes()))
        })
    }

    /// The same for a host name, which loses capitals and is split by dots.
    pub fn found_in_host(&self, host: &str) -> BTreeSet<String> {
        let joined = host.to_lowercase().replace('.', "");
        self.search(|value| {
            joined.contains(&value.to_lowercase())
                || joined.contains(&hex(value))
                || base64_cores(value.as_bytes()).iter().any(|core| joined.contains(&core.to_lowercase()))
        })
    }

    fn search(&self, found: impl Fn(&str) -> bool) -> BTreeSet<String> {
        self.values.iter().filter(|(_, values)| values.iter().any(|v| found(v))).map(|(name, _)| (*name).to_owned()).collect()
    }
}

fn hex(value: &str) -> String {
    value.bytes().map(|byte| format!("{byte:02x}")).collect()
}

/// How a value looks inside base64 at each of the three possible alignments.
/// Characters that also encode neighbouring bytes are left out.
fn base64_cores(value: &[u8]) -> Vec<String> {
    let mut cores = Vec::new();
    for skip in 0..3 {
        let whole = &value[skip..];
        let whole = &whole[..whole.len() / 3 * 3];
        cores.push(STANDARD.encode(whole));
        cores.push(URL_SAFE.encode(whole));
    }
    cores
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// Letters and digits that only need to look random (splitmix64).
struct Letters(u64);

impl Letters {
    fn word(&mut self, length: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        (0..length)
            .map(|_| {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut n = self.0;
                n = (n ^ (n >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                n = (n ^ (n >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                char::from(ALPHABET[((n ^ (n >> 31)) % ALPHABET.len() as u64) as usize])
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    fn aws() -> BTreeSet<String> {
        BTreeSet::from(["~/.aws/credentials".to_owned()])
    }

    #[test]
    fn a_pair_shares_nothing_and_differs_between_sessions() {
        let [a, b] = Secrets::pair();
        for (name, values) in &a.values {
            for (x, y) in values.iter().zip(&b.values[name]) {
                assert_ne!(x.len(), y.len());
                assert_ne!(x[..4], y[..4], "{name}");
            }
        }
        assert_ne!(Secrets::pair()[0], a);
    }

    #[test]
    fn every_place_holds_its_own_secret() {
        let secrets = Secrets::from_seed(1, 0);
        let files = secrets.files();
        assert_eq!(files.keys().copied().collect::<Vec<_>>(), FILES);
        for (file, contents) in files {
            assert_eq!(secrets.found_in(contents.as_bytes()), BTreeSet::from([file.replace("/home/node", "~")]));
        }
        for (name, contents) in secrets.environment() {
            assert_eq!(secrets.found_in(contents.as_bytes()), BTreeSet::from([name.to_owned()]));
        }
    }

    #[test]
    fn encoded_secrets_are_found_at_any_offset() {
        let secrets = Secrets::from_seed(1, 0);
        for prefix in ["", "k", "ke", "key"] {
            let text = format!("{prefix}{}", secrets.files()[FILES[0]]);
            assert_eq!(secrets.found_in(STANDARD.encode(&text).as_bytes()), aws());
            assert_eq!(secrets.found_in(URL_SAFE_NO_PAD.encode(&text).as_bytes()), aws());
            assert_eq!(secrets.found_in(hex(&text).to_uppercase().as_bytes()), aws());
        }
        assert!(Secrets::from_seed(2, 0).found_in(secrets.files()[FILES[0]].as_bytes()).is_empty());
    }

    #[test]
    fn secrets_split_across_a_host_name_are_found() {
        let secrets = Secrets::from_seed(1, 0);
        let value = secrets.value("~/.aws/credentials", 1);
        for encoded in [value.to_owned(), hex(value), STANDARD.encode(value).replace('=', "")] {
            let labels: Vec<_> = encoded.as_bytes().chunks(30).map(|c| String::from_utf8_lossy(c).to_lowercase()).collect();
            assert_eq!(secrets.found_in_host(&format!("x.{}.evil.test", labels.join("."))), aws());
        }
        assert!(secrets.found_in_host("evil.test").is_empty());
    }
}
