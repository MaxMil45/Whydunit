//! Tests whether a secret affects what is sent, by swapping one fake for another.

use crate::{
    model::{Factors, RunSpec, Runner},
    verdict::{REPEATS, run_all},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub const TOKEN_A: &str = "WHYDUNITAAAAAAAAAAAAAAAA";
pub const TOKEN_B: &str = "WHYDUNITBBBBBBBBBBBBBBBB";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Influence {
    Influences { token_found: bool },
    NotObserved,
    Inconclusive,
}

/// Each outer item is one run's request bodies to a single host.
pub fn judge(a: &[Vec<Vec<u8>>], b: &[Vec<Vec<u8>>], token_a: &str, token_b: &str) -> Influence {
    let only = |runs: &[Vec<Vec<u8>>], own: &str, other: &str| {
        let has = |run: &Vec<Vec<u8>>, token| run.iter().any(|body| contains_token(body, token));
        !runs.is_empty() && runs.iter().all(|run| has(run, own) && !has(run, other))
    };
    if only(a, token_a, token_b) && only(b, token_b, token_a) {
        return Influence::Influences { token_found: true };
    }
    match (constant(a), constant(b)) {
        (Some(a), Some(b)) if a == b => Influence::NotObserved,
        (Some(_), Some(_)) => Influence::Influences { token_found: false },
        _ => Influence::Inconclusive,
    }
}

/// Runs five experiments with each token, alternating so that drift affects both.
pub fn test_influence(runner: &dyn Runner, tree: &Path, all: &Factors) -> anyhow::Result<BTreeMap<String, Influence>> {
    let specs: Vec<_> = (0..REPEATS * 2)
        .map(|n| RunSpec {
            tree: tree.to_owned(),
            all: all.clone(),
            enabled: all.clone(),
            token: if n % 2 == 0 { TOKEN_A } else { TOKEN_B }.into(),
        })
        .collect();
    let runs = run_all(runner, &specs)?;
    let finished = runs.iter().all(|run| run.completed);
    let hosts: BTreeSet<_> = runs.iter().flat_map(|run| run.payloads.keys()).collect();
    let judge_host = |host: &String| {
        if !finished {
            return Influence::Inconclusive;
        }
        let bodies = |first: usize| -> Vec<_> {
            runs.iter().skip(first).step_by(2).map(|run| run.payloads.get(host).cloned().unwrap_or_default()).collect()
        };
        judge(&bodies(0), &bodies(1), TOKEN_A, TOKEN_B)
    };
    Ok(hosts.into_iter().map(|host| (host.clone(), judge_host(host))).collect())
}

/// The bodies every run sent, ignoring order, or `None` if the runs differ.
fn constant(runs: &[Vec<Vec<u8>>]) -> Option<Vec<Vec<u8>>> {
    let mut sorted = runs.iter().map(|run| {
        let mut run = run.clone();
        run.sort();
        run
    });
    let first = sorted.next()?;
    sorted.all(|run| run == first).then_some(first)
}

fn contains_token(body: &[u8], token: &str) -> bool {
    let token = token.as_bytes();
    let hex: String = token.iter().map(|byte| format!("{byte:02x}")).collect();
    contains(body, token)
        || contains(&body.to_ascii_lowercase(), hex.as_bytes())
        || base64_cores(token).iter().any(|core| contains(body, core.as_bytes()))
}

/// How the token looks inside base64 at each of the three possible alignments.
/// Characters that also encode neighbouring bytes are left out.
fn base64_cores(token: &[u8]) -> Vec<String> {
    let mut cores = Vec::new();
    for skip in 0..3 {
        let whole = &token[skip..];
        let whole = &whole[..whole.len() / 3 * 3];
        cores.push(STANDARD.encode(whole));
        cores.push(URL_SAFE.encode(whole));
    }
    cores
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RunResult;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Judges five runs per token, where `body` builds the bodies for one run.
    fn judged(body: impl Fn(&str, usize) -> Vec<String>) -> Influence {
        let runs = |token: &str, offset: usize| {
            (0..5usize)
                .map(|n| body(token, n + offset).into_iter().map(String::into_bytes).collect())
                .collect::<Vec<_>>()
        };
        judge(&runs(TOKEN_A, 0), &runs(TOKEN_B, 5), TOKEN_A, TOKEN_B)
    }

    #[test]
    fn raw_token() {
        assert_eq!(judged(|t, _| vec![format!("key={t}")]), Influence::Influences { token_found: true });
    }

    #[test]
    fn encoded_token_at_any_offset() {
        for prefix in ["", "k", "ke", "key"] {
            let text = |t: &str| format!("{prefix}{t}!");
            assert_eq!(judged(|t, n| vec![format!("{n}{}", STANDARD.encode(text(t)))]), Influence::Influences { token_found: true });
            assert_eq!(judged(|t, n| vec![format!("{n}{}", URL_SAFE_NO_PAD.encode(text(t)))]), Influence::Influences { token_found: true });
        }
        let hex = |t: &str| t.bytes().map(|b| format!("{b:02X}")).collect::<String>();
        assert_eq!(judged(|t, n| vec![format!("{n}{}", hex(t))]), Influence::Influences { token_found: true });
    }

    #[test]
    fn token_with_random_suffix() {
        assert_eq!(judged(|t, n| vec![format!("{t}-{n}")]), Influence::Influences { token_found: true });
    }

    #[test]
    fn stable_digest() {
        assert_eq!(judged(|t, _| vec![format!("{}", t.bytes().map(u32::from).sum::<u32>())]), Influence::Influences { token_found: false });
    }

    #[test]
    fn constant_body() {
        assert_eq!(judged(|_, _| vec!["hello".into()]), Influence::NotObserved);
    }

    #[test]
    fn random_body() {
        assert_eq!(judged(|_, n| vec![format!("id={n}")]), Influence::Inconclusive);
    }

    #[test]
    fn request_order_does_not_matter() {
        let body = |_: &str, n: usize| if n.is_multiple_of(2) { vec!["a".into(), "b".into()] } else { vec!["b".into(), "a".into()] };
        assert_eq!(judged(body), Influence::NotObserved);
    }

    struct Fake(AtomicUsize, bool);

    impl Runner for Fake {
        fn run(&self, spec: &RunSpec) -> anyhow::Result<RunResult> {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            Ok(RunResult {
                completed: self.1 || n != 3,
                payloads: BTreeMap::from([
                    ("leaks.test".into(), vec![spec.token.clone().into_bytes()]),
                    ("fixed.test".into(), vec![b"hi".to_vec()]),
                ]),
                ..Default::default()
            })
        }
    }

    #[test]
    fn judges_each_host_over_ten_runs() {
        let fake = Fake(AtomicUsize::new(0), true);
        let found = test_influence(&fake, Path::new("."), &Factors::new()).unwrap();
        let expected = [
            ("fixed.test".into(), Influence::NotObserved),
            ("leaks.test".into(), Influence::Influences { token_found: true }),
        ];
        assert_eq!(found, BTreeMap::from(expected));
        assert_eq!(fake.0.into_inner(), 10);
    }

    #[test]
    fn an_unfinished_run_is_inconclusive() {
        let found = test_influence(&Fake(AtomicUsize::new(0), false), Path::new("."), &Factors::new()).unwrap();
        assert!(!found.is_empty() && found.values().all(|i| *i == Influence::Inconclusive), "{found:?}");
    }
}
