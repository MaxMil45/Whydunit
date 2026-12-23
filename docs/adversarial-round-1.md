# Adversarial round 1 (2026-12-23)

Six scenarios were written to break the engine and run on it **before** any fix. Four did.

| Scenario | Before | Fix |
|---|---|---|
| `20-shared-partner`: A works with B, and also with C | Proved A+B, missed C, and would have listed C as having no behaviour linked to it | After finding a cause, remove one member at a time and search again |
| `21-second-outside-ci`: one package always contacts a server, another does so only outside CI | Named both, but left out the condition on the second | Search each environment separately, then test the condition on every cause |
| `22-no-script`: a package with only a `binding.gyp`, which npm builds and which can run commands | Reported nothing | The gate now treats it as switchable, as `whydunit npm` already did |
| `25-quiet-links`: hard-links the secret file and creates folders | Reported nothing | Links count as access to the file, and new folders count as writes |
| `23-rewrites-neighbour`: edits another package so that one makes the call | Correct, but it read as if both were at fault | The receipt says the neighbour's files were changed by its partner |
| `24-detached`: a process left behind acts after the script ends | Correct | None needed |

`22-no-script` also exposed a wider problem. Behaviour that still happened with every package
switched off was dropped without a word. It is now shown as inconclusive, and no package is
cleared while it is unexplained.

If there are more than eight separate causes, or the search grows too large, the result is
inconclusive. Nobody is left out silently.

## Full gate after the fixes

| Metric | Result |
|---|---|
| Planted scenarios | **22/22** |
| Clean scenarios | **3/3** |
| False accusations | **0** |
| Experiments / time | 1,471 experiments, 3,355 s |
| Unit, CLI and Docker tests | All passed |

The real projects in the phase 1 results were not run again after these changes.
