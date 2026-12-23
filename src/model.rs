//! Types shared by every stage of an investigation.

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

/// Something a program did that is visible from outside it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Behaviour {
    Read(String),
    Write(String),
    Delete(String),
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
}

pub type Factors = BTreeSet<Factor>;

/// Where the project under test comes from.
#[derive(Clone, Debug)]
pub enum Project {
    /// A folder copied into each container.
    Folder(PathBuf),
    /// A Docker image that already holds the fetched project.
    Image(String),
}

#[derive(Clone, Debug)]
pub struct RunSpec {
    pub project: Project,
    pub all: Factors,
    pub enabled: Factors,
    pub token: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunResult {
    /// False when the run timed out or never reported an exit code.
    pub completed: bool,
    pub exit_code: Option<i32>,
    pub behaviours: BTreeSet<Behaviour>,
    /// True when something was sent that the fake internet could not record.
    pub uncaptured: bool,
    /// Whole requests received by the fake internet, by host.
    pub payloads: BTreeMap<String, Vec<Vec<u8>>>,
    /// Addresses the code tried to download from.
    pub downloads: BTreeSet<String>,
}

pub trait Runner: Sync {
    fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult>;
}
