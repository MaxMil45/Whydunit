//! Shrinks a set of factors to the smallest one that still shows a behaviour.

use crate::model::{Factor, Factors};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_ALTERNATIVES: usize = 8;
/// Each set visited costs at least one experiment, and their number can double at every step.
const MAX_VISITS: usize = 64;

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

/// Finds every minimal cause within each of the `starts`, by asking of each cause
/// found: with any one member gone, does the behaviour still happen some other way?
/// Returns `None` if there are too many to list, so that nobody is left out silently.
/// The `likely` causes, if they turn out to be right, are found with fewer experiments.
pub fn cause_sets(starts: &[&Factors], likely: &[Factors], present: &mut Oracle) -> anyhow::Result<Option<Vec<Factors>>> {
    let mut known = BTreeMap::new();
    let mut present = |set: &Factors| -> anyhow::Result<bool> {
        if let Some(&answer) = known.get(set) {
            return Ok(answer);
        }
        let answer = present(set)?;
        known.insert(set.clone(), answer);
        Ok(answer)
    };
    let mut waiting: VecDeque<Factors> = starts.iter().map(|start| (*start).clone()).collect();
    let mut visited = BTreeSet::new();
    let mut causes: Vec<Factors> = Vec::new();
    while let Some(set) = waiting.pop_front() {
        if set.is_empty() || !visited.insert(set.clone()) {
            continue;
        }
        if visited.len() > MAX_VISITS {
            return Ok(None);
        }
        if !present(&set)? {
            continue;
        }
        let cause = match causes.iter().find(|cause| cause.is_subset(&set)) {
            Some(cause) => cause.clone(),
            None if causes.len() == MAX_ALTERNATIVES => return Ok(None),
            None => {
                let mut cause = None;
                for guess in likely.iter().filter(|guess| guess.is_subset(&set)) {
                    if is_minimal(guess, &mut present)? {
                        cause = Some(guess.clone());
                        break;
                    }
                }
                let cause = cause.map_or_else(|| minimise(&set, &mut present), Ok)?;
                causes.push(cause.clone());
                cause
            }
        };
        for member in &cause {
            let mut rest = set.clone();
            rest.remove(member);
            waiting.push_back(rest);
        }
    }
    Ok(Some(causes))
}

/// Whether a set shows the behaviour, and stops when any one member is removed.
fn is_minimal(set: &Factors, present: &mut Oracle) -> anyhow::Result<bool> {
    if !present(set)? {
        return Ok(false);
    }
    for member in set.iter().filter(|_| set.len() > 1) {
        let mut rest = set.clone();
        rest.remove(member);
        if present(&rest)? {
            return Ok(false);
        }
    }
    Ok(true)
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

    fn found(all: &Factors, present: &mut Oracle) -> anyhow::Result<Vec<Factors>> {
        Ok(cause_sets(&[all], &[], present)?.expect("few enough causes to list"))
    }

    #[test]
    fn single() {
        let mut calls = 0;
        let sets = found(&packages(), &mut |set| {
            calls += 1;
            Ok(set.contains(&p(17)))
        });
        assert_eq!(sets.unwrap(), [Factors::from([p(17)])]);
        assert!(calls < 40, "{calls} experiments");
    }

    #[test]
    fn cooperating() {
        let sets = found(&packages(), &mut |set| Ok(set.contains(&p(3)) && set.contains(&p(31))));
        assert_eq!(sets.unwrap(), [Factors::from([p(3), p(31)])]);
    }

    #[test]
    fn redundant() {
        let mut sets = found(&packages(), &mut |set| Ok(set.contains(&p(5)) || set.contains(&p(6)))).unwrap();
        sets.sort();
        assert_eq!(sets, [Factors::from([p(5)]), Factors::from([p(6)])]);
    }

    #[test]
    fn mixed_kinds() {
        let ci = Factor::Env("CI".into());
        let mut all = packages();
        all.insert(ci.clone());
        let sets = found(&all, &mut |set| Ok(set.contains(&p(2)) && set.contains(&ci)));
        assert_eq!(sets.unwrap(), [Factors::from([p(2), ci.clone()])]);
    }

    #[test]
    fn absent_behaviour_has_no_causes() {
        assert!(found(&packages(), &mut |_| Ok(false)).unwrap().is_empty());
    }

    #[test]
    fn a_right_guess_is_quick_and_a_wrong_one_does_no_harm() {
        for (guess, limit) in [(Factors::from([p(3), p(31)]), 6), (Factors::from([p(3)]), 80), (Factors::from([p(3), p(9), p(31)]), 80)] {
            let mut calls = 0;
            let sets = cause_sets(&[&packages()], &[guess], &mut |set| {
                calls += 1;
                Ok(set.contains(&p(3)) && set.contains(&p(31)))
            });
            assert_eq!(sets.unwrap().unwrap(), [Factors::from([p(3), p(31)])]);
            assert!(calls <= limit, "{calls} experiments");
        }
    }

    #[test]
    fn same_experiment_is_not_repeated() {
        let mut seen = std::collections::BTreeSet::new();
        found(&packages(), &mut |set| {
            assert!(seen.insert(set.clone()), "repeated {set:?}");
            Ok(set.contains(&p(3)) && set.contains(&p(31)))
        })
        .unwrap();
    }

    #[test]
    fn alternatives_that_share_a_member() {
        let mut sets = found(&packages(), &mut |set| Ok(set.contains(&p(3)) && (set.contains(&p(9)) || set.contains(&p(31))))).unwrap();
        sets.sort();
        assert_eq!(sets, [Factors::from([p(3), p(31)]), Factors::from([p(3), p(9)])]);
    }

    #[test]
    fn a_second_start_can_add_causes() {
        let ci = Factor::Env("CI".into());
        let packages = packages();
        let all: Factors = packages.iter().cloned().chain([ci.clone()]).collect();
        let mut present = |set: &Factors| Ok(set.contains(&p(1)) || (set.contains(&p(2)) && !set.contains(&ci)));
        let mut sets = cause_sets(&[&all, &packages], &[], &mut present).unwrap().unwrap();
        sets.sort();
        assert_eq!(sets, [Factors::from([p(1)]), Factors::from([p(2)])]);
    }

    #[test]
    fn too_many_alternatives_are_not_cut_short_silently() {
        assert_eq!(cause_sets(&[&packages()], &[], &mut |set| Ok(!set.is_empty())).unwrap(), None);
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
