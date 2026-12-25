# Half the runs for quiet projects (2026-12-25)

A project where nothing happens used to need 30 runs: five with every package on and five with
every package off, in each of [three settings](date-and-username.md). It now needs 15.

## What is skipped

The runs with every package off answer one question: is npm itself, and not a package, behind
something that was seen? If nothing reportable was seen in any of the 15 runs with everything on,
there is nothing to ask about. So those 15 come first, and the other 15 are skipped if all of them
finished normally and showed nothing.

One sighting, one failure or one unfinished run is enough to bring back all 30. Most projects that do
something show it in the first three runs, and then the rest take turns as before.

## Why this changes no verdict

- A verdict needs something to have been seen with the packages on, or with them off. The 15 runs that
  show the first are all still done.
- The only thing lost is something npm does when no package may run a script, and never in 15 runs
  when they may. It would have been shown as inconclusive, blaming nobody.
- In the [study](ordinary-installs.md), 39 of the 50 completed projects had no finding. A finding is made
  from anything reportable in any run, so none of their 585 runs with everything off showed anything.
  Skipping them gives the same 39 answers. The other 11 saw something, so they still get all 30.

- The saved runs of 58 planted cases, 52 from here and [six for replayed downloads](https://github.com/MaxMil45/Whydunit/tree/feature/replay-downloads/fixtures),
  were fed to the old and the new logic. All 58 verdicts were the same. The six silent cases went from
  30 runs to 15, and the other 52 used exactly as many as before.

That check reuses recorded runs, so it does not start containers. The planted cases were not run again
from the beginning with this change.

## What it saves

| | Runs before | Runs now |
|---|---:|---:|
| A quiet project | 30 | 15 |
| The 39 quiet projects in the study | 1,170 | 585 |
| All 50 completed projects in the study | 2,002 | 1,417 |

The study figures are worked out from its records. It was not run again.

## What was not done

Stopping even sooner, after three or nine quiet runs, would save more. It could not be shown safe. Every
planted behaviour happens each time, and no project in the study had one that comes and goes, so neither
can show what would be missed. Arithmetic can:

| Happens in | Seen at least once in 15 runs | in 9 | in 3 |
|---|---:|---:|---:|
| 1 run in 2 | 100% | 100% | 88% |
| 1 run in 5 | 96% | 87% | 49% |
| 1 run in 10 | 79% | 61% | 27% |
| 1 run in 20 | 54% | 37% | 14% |

So the 15 runs with everything on all stay.
