# Whydunit roadmap

## Readiness review · 30 December 2026

**8.5/10** across core usefulness (3/3), reliability evidence (2.5/3), ease of use (1.5/2) and release readiness (1.5/2).

Repeated comparisons support package attribution. A reader still needs to distinguish an uneventful run from a script or import that never ran.

- [ ] Give each version in the comparison a coverage summary for attempted, completed, skipped and failed checks. Explain offline prepare failures and whether optional import checking ran.
- [ ] Use benign fixtures with a missing build dependency, a skipped import and a completed quiet run. Verify that CLI, JSON and Action summaries agree and never describe a coverage drop as a resolved finding.

## What would earn 10/10

A reviewer can distinguish an attributed change from a difference in what actually ran.

- [ ] **Core usefulness (3 points)** — Define a shared record for each check with package, version, phase, outcome and a short reason. Derive both comparison counts and human summaries from those records.
- [ ] **Reliability evidence (3 points)** — Build a matrix of completed, omitted and failed benign fixture runs on both sides. Verify swapping versions reverses the comparison and a missing check never increases confidence.
- [ ] **Ease of use (2 points)** — Put the first incomplete phase beside the verdict. Link to the relevant limitation and give one concrete next step, such as repeating both versions with matching import settings.
- [ ] **Release readiness (2 points)** — Run the documented example and Action on a clean supported Linux runner with pinned fixtures. Compare the exported report to a versioned example and test older reports with missing coverage fields.

Reassess from 8.5/10 against the four categories above. Keep credit for existing evidence. For each completed check, record the build, environment, expected and observed result, and a link to the test or anonymised notes. Reserve full marks for demonstrated results with no unresolved critical failures in the supported workflow.

## Critical review · 30 December 2026

"Gone" already requires a complete result (README, "Compare two versions"), and legacy report compatibility plus benign-fixture false-accusation guards are intentionally kept.

- **ADD (`partial`):** Unify one shared per-check record (`package, version, phase, outcome, reason`) across CLI, JSON, and Action summaries, with the first incomplete phase beside the verdict; any copy-pasteable PR badge must never say "safe".
- **CUT:** Freeze new attribution heuristics until coverage accounting is unified across all entry points.
- **Real-world run:** Run the documented example and composite Action on a clean supported Linux runner with pinned fixtures.
