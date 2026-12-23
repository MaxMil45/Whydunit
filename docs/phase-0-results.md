# Phase 0 results (2026-12-23)

**Passed on the second attempt**, after the one round of engine fixes the plan allows.

| Attempt | Planted correct | Clean correct | False accusations | Experiments | Time |
|---|---|---|---|---|---|
| 1 (13 scenarios) | 10/10 | 2/3 | **3** | 464 | 666 s |
| 2, run A (17 scenarios) | 14/14 | 3/3 | 0 | 634 | 1293 s |
| 2, run B (17 scenarios) | 14/14 | 3/3 | 0 | 634 | 1077 s |

## Why attempt 1 failed

`11-clean-build` renames and deletes files by relative path. `strace` does not print the
folder for those calls, and the parser wrongly treated them as being in `/`. The engine
then "proved" that an innocent package wrote outside its folder. The parser now follows each
process's working folder, and marks a path `?` if it is unknown.

An independent review also found that secrets sent in a URL or header were missed, that
projects which always fail were accepted, and that a package could pose as another by name.
All were fixed with a test that failed first.

## What changed in the gate

Four harder scenarios were added, and their answers were committed before they were first run.
The pass mark is 13 of 14 planted. The planted answer in `02-deep` is now written as an
install path; it names the same package. `01`, `04` now require the token itself to be found.

## What this does not show

These are small planted cases written by the same author as the engine. They do not show how
it does on real projects. No scenario covers behaviour that appears only sometimes, which is
tested only with a simulated runner.
