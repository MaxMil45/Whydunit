//! Types shared by every stage of an investigation.

use crate::secrets::Secrets;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

/// Something a program did that is visible from outside it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Behaviour {
    Read(String),
    /// Looked for a sensitive file that was not there.
    Probe(String),
    Write(String),
    Delete(String),
    /// An install script changed a file that belongs to another package or the project.
    Tamper(String),
    Exec(String),
    Connect(String),
}

/// Something an experiment can switch on or off.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Factor {
    /// The install path below `node_modules`. A package's own name can lie.
    Package(String),
    Env(String),
    /// An environment variable that must be unset for the behaviour to appear.
    EnvUnset(String),
    /// The clock reads five years later than it is.
    Later,
    /// The clock must be right for the behaviour to appear.
    NotLater,
    /// The install runs as this user, instead of as `node`.
    User(String),
    /// The install must run as `node`, and not as this user, for the behaviour to appear.
    UserNot(String),
}

pub type Factors = BTreeSet<Factor>;

/// Where the project under test comes from.
#[derive(Clone, Debug)]
pub enum Project {
    /// A folder copied into each container.
    Folder(PathBuf),
    /// A Docker image that already holds the fetched project.
    Image(String),
    /// A Docker image where the install is done, so its packages are loaded instead.
    Installed(String),
}

impl Project {
    /// What each experiment on it does, for messages.
    pub fn doing(&self) -> &'static str {
        match self {
            Self::Installed(_) => "loading the packages",
            _ => "the install",
        }
    }
}

/// What an experiment was for, so that a saved log can be followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    Download,
    Baseline,
    Search,
    Confirm,
    Secret,
}

#[derive(Clone, Debug)]
pub struct RunSpec {
    pub stage: Stage,
    pub project: Project,
    pub all: Factors,
    pub enabled: Factors,
    pub secrets: Secrets,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunResult {
    /// False when the run timed out, or its evidence is missing or damaged.
    pub completed: bool,
    /// Why the run did not complete.
    #[serde(default)]
    pub problem: Option<String>,
    pub exit_code: Option<i32>,
    /// Sanitised tail of the install's output, kept only when a run fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    /// True when the install failed and its container output could not be read.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub output_unreadable: bool,
    pub behaviours: BTreeSet<Behaviour>,
    /// True when something was sent that the fake internet could not record.
    #[serde(default)]
    pub uncaptured: bool,
    /// Whole requests received by the fake internet, by host.
    pub payloads: BTreeMap<String, Vec<Vec<u8>>>,
    /// Addresses the code tried to download from.
    #[serde(default)]
    pub downloads: BTreeSet<String>,
    /// Hosts that were sent a request and gave only a stand-in reply.
    #[serde(default)]
    pub unanswered: BTreeSet<String>,
    /// Packages that did not load normally, and why, when they were loaded.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub not_loaded: BTreeMap<String, String>,
}

pub trait Runner: Sync {
    fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult>;
}
