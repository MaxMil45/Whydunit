//! Shrinks a set of factors to the smallest one that still shows a behaviour.

use crate::model::{Factor, Factors};
use std::collections::BTreeMap;

const MAX_ALTERNATIVES: usize = 8;

/// Runs an experiment and says whether it completed and showed the behaviour.
pub type Oracle<'a> = dyn FnMut(&Factors) -> anyhow::Result<bool> + 'a;

/// Delta debugging (`ddmin`). `start` must itself show the behaviour. In the
/// result, removing any single factor makes the behaviour disappear.
pub fn minimise(start: &Factors, present: &mut Oracle) -> anyhow::Result<Factors> {
    let mut current: Vec<Factor> = start.iter().cloned().collect();
    let mut pieces = 2;
    while current.len() >= 2 {
        let chunks: Vec<Factors> =
            current.chunks(current.len().div_ceil(pieces)).map(|chunk| chunk.iter().cloned().collect()).collect();
        let whole: Factors = current.iter().cloned().collect();

        let mut smaller = None;
        for chunk in &chunks {
            if present(chunk)? {
                smaller = Some((chunk.clone(), 2));
                break;
            }
        }
        // With two chunks, each complement is the other chunk.
        if smaller.is_none() && chunks.len() > 2 {
            for chunk in &chunks {
                let rest: Factors = whole.difference(chunk).cloned().collect();
                if present(&rest)? {
                    smaller = Some((rest, (chunks.len() - 1).max(2)));
                    break;
                }
            }
        }
        match smaller {
            Some((set, next)) => {
                current = set.into_iter().collect();
                pieces = next;
            }
            None if chunks.len() == current.len() => break,
            None => pieces = (chunks.len() * 2).min(current.len()),
        }
    }
    Ok(current.into_iter().collect())
}

/// Finds a minimal cause, removes all of it, and repeats while the behaviour
/// persists. Causes that share a factor with an earlier one can be missed.
pub fn cause_sets(all: &Factors, present: &mut Oracle) -> anyhow::Result<Vec<Factors>> {
    let mut known = BTreeMap::new();
    let mut present = |set: &Factors| -> anyhow::Result<bool> {
        if let Some(&answer) = known.get(set) {
            return Ok(answer);
        }
        let answer = present(set)?;
        known.insert(set.clone(), answer);
        Ok(answer)
    };
    let mut remaining = all.clone();
    let mut causes = Vec::new();
    while causes.len() < MAX_ALTERNATIVES && !remaining.is_empty() && present(&remaining)? {
        let cause = minimise(&remaining, &mut present)?;
        remaining.retain(|factor| !cause.contains(factor));
        causes.push(cause);
    }
    Ok(causes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Factor;

    fn p(n: usize) -> Factor {
        Factor::Package(format!("p{n}"))
    }

    fn packages() -> Factors {
        (0..40).map(p).collect()
    }

    #[test]
    fn single() {
        let mut calls = 0;
        let found = cause_sets(&packages(), &mut |set| {
            calls += 1;
            Ok(set.contains(&p(17)))
        });
        assert_eq!(found.unwrap(), [Factors::from([p(17)])]);
        assert!(calls < 40, "{calls} experiments");
    }

    #[test]
    fn cooperating() {
        let found = cause_sets(&packages(), &mut |set| Ok(set.contains(&p(3)) && set.contains(&p(31))));
        assert_eq!(found.unwrap(), [Factors::from([p(3), p(31)])]);
    }

    #[test]
    fn redundant() {
        let mut found = cause_sets(&packages(), &mut |set| Ok(set.contains(&p(5)) || set.contains(&p(6)))).unwrap();
        found.sort();
        assert_eq!(found, [Factors::from([p(5)]), Factors::from([p(6)])]);
    }

    #[test]
    fn mixed_kinds() {
        let ci = Factor::Env("CI".into());
        let mut all = packages();
        all.insert(ci.clone());
        let found = cause_sets(&all, &mut |set| Ok(set.contains(&p(2)) && set.contains(&ci)));
        assert_eq!(found.unwrap(), [Factors::from([p(2), ci.clone()])]);
    }

    #[test]
    fn absent_behaviour_has_no_causes() {
        assert!(cause_sets(&packages(), &mut |_| Ok(false)).unwrap().is_empty());
    }

    #[test]
    fn same_experiment_is_not_repeated() {
        let mut seen = std::collections::BTreeSet::new();
        cause_sets(&packages(), &mut |set| {
            assert!(seen.insert(set.clone()), "repeated {set:?}");
            Ok(set.contains(&p(3)) && set.contains(&p(31)))
        })
        .unwrap();
    }

    #[test]
    fn stops_after_eight_alternatives() {
        assert_eq!(cause_sets(&packages(), &mut |set| Ok(!set.is_empty())).unwrap().len(), 8);
    }

    #[test]
    fn result_is_minimal() {
        let mut seed = 7usize;
        let mut random = |below: usize| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345) & 0x7fff_ffff;
            (seed >> 8) % below
        };
        for _ in 0..200 {
            let size = 1 + random(4);
            let mut required = Factors::new();
            while required.len() < size {
                required.insert(p(random(40)));
            }
            let found = minimise(&packages(), &mut |set| Ok(required.is_subset(set))).unwrap();
            assert_eq!(found, required);
        }
    }
}
