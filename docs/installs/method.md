# How many ordinary installs would raise an alarm?

## Fixed before the run

In [How Effective Are NPM Malicious Package Detectors?](https://arxiv.org/html/2603.27549)
(§§3.1.2, 3.5 and 4.1), the authors took the latest versions of 7,288 popular packages
by monthly downloads, checked against OSV and Snyk. A positive classification of one
of these benign packages counts as a false positive. They report 4,656 for Packj
trace with default settings. Precision uses **both** benign and malicious cases.
The paper does not give a complete trace-to-alarm rule.

The public Figshare record from §8 (31869370, v6) lists four files all named
`NPMStudy.zip`, no separate benign list and null licence fields in the API.
The [DataCite record for v6](https://api.datacite.org/dois/10.6084/m9.figshare.31869370.v6)
does specify CC BY 4.0. The obstacle is the mixed collection. We didn't download
any archives or use packages from a malware dataset.

Take the first 64 names in [npm-high-impact download order](https://github.com/wooorm/npm-high-impact/blob/caacc114e0b10c566f458bd34812f8a45da8d5db/lib/top-download.js)
also in [Bun 1.2.4's default trusted dependencies](https://github.com/oven-sh/bun/blob/fd9a5ea668e9ffce5fd5f25a7cfd2d45f0eaa85b/src/install/default-trusted-dependencies.txt).
This favours established installers. Use the most recently **published** numeric
x.y.z release before 2025-03-01 UTC in npm's time map, including maintenance releases.
This gives an aged cohort near that Bun release. Freeze [the order and versions](packages.txt).
No substitution, even if there's no script, it won't build on Linux, or a test times out.
Some names and versions overlap earlier project demonstrations. This is a convenience
sample of third-party code, neither a random draw nor independently verified ground truth.

Each unit is a fresh project with that one direct dependency, including its whole
resolved tree. Resolve up to the same cutoff with scripts off. Require registry
tarballs with integrity metadata and check locked versions for OSV `MAL-` IDs
before fetching them for the experiment.
Stop on suspect packages. Popularity, age and this screen cannot guarantee safety.
Only run dependency scripts in Whydunit's offline containers. No real download replay.
(The 11 failures were [measured again with it](../replayed-downloads.md) later, as a separate step.)

## Four decisions per project

1. **Trace**. One extra all-on install as node today without CI. Count any contact
   (including attempted contact), read of a planted credential file, sensitive probe,
   cross-package/project tampering or unexpected write/delete. Use the engine's
   [reportable events](../../src/policy.rs) throughout. Ordinary file access,
   npm's own config read and process launches alone don't count. This is a plain
   trace proxy using the same sensors, not a Packj run.
2. **Seen**. Any Whydunit finding, including intermittent and inconclusive. This
   includes five repetitions each with scripts on and off in [three settings](../date-and-username.md).
3. **Proven**. At least one finding with a proven cause, using the engine's fresh
   confirmations. Count a project only once, even if several dependencies act.
4. **Secret**. A proven contact with `Influences` for that same destination
   (recognisable fake secret or repeatable dependence). Report missing or
   inconclusive tests separately. A file change alone cannot meet this narrower rule.

Compare on **paired** completed projects. Report losses and gains relative to trace,
and losses between successive rules. An alarm means a hypothetical decision to
flag a presumed harmless project. A true observation or attribution isn't an engine
error. No finding is a safety guarantee.

Retain trace evidence even on nonzero exits. Exclude failed traces, engine errors,
untested settings, timeouts and projects without runnable scripts from paired rates.
Show all 64 outcomes and unknowns separately. Use two-sided 95% Wilson intervals
for proportions, descriptive only given shared dependencies and selection.
Measure the standalone trace and full conclusion separately on the same fetched
image. Record wall seconds, counts by stage and setup separately. Limit each project
to 60 seconds for resolution/screening and 270 seconds for fetch and experiments,
plus shutdown. Costs include unsuccessful attempts where measurable.

## Repeating the measurement

The [sample and rules](https://github.com/MaxMil45/Whydunit/commit/77e075774c62ab10e78563adf22c04b23d89c8a3)
precede the [measurement code](https://github.com/MaxMil45/Whydunit/commit/f6745f20b7d06ad5b6f71597c2d57719fd42f403).
In GitHub Actions choose **Test → Run workflow**, select this revision's branch
and check **Measure the fixed npm sample**. Alternatively, from a checkout with
GitHub CLI access, specify a branch containing this study. After merge, run the following commands.

```sh
gh workflow run test.yml --ref main -f installs=true
# After all eight jobs have finished, substitute the new run ID.
gh run download RUN_ID --pattern 'installs-*' --dir runs/installs
python3 docs/installs/summarize.py runs/installs/*/part-*.jsonl
```

Run `python3 docs/installs/summarize.py` without arguments to check the published
data without installing packages. The workflow uses eight Linux x64 runners.
Each builds the Rust example and warms the container image once. [run.py](run.py)
then processes every eighth project in order, making a fresh lock with the runner's
npm (11.21.3 on the measured run). Only the [Rust example](../../examples/installs.rs) calls the container engine.
The extra trace runs first and may warm caches. Whydunit runs up to four experiments
at once. An experiment is one runner call, including any internal Docker retries.

Each line records the project, zero-based index, outcome and wall times in milliseconds.
The lock digest detects resolution drift. `scripts` lists installed script locations
and versions. The registry, OSV, npm resolver and runner can change, so a repeat
need not resolve the same tree or take the same time. The data omits payloads,
secrets and full paths of events. `trace` counts distinct reportable events by type.
`findings` counts the engine's findings by type and verdict. `contacts` pairs each
contact's verdict with its secret result before counting. A project can have several
different outcomes. `runs` gives the experiment counts by stage for the investigation
alone. Missing fields mean the step didn't produce a record. `total_ms` includes
setup, fetch, both arms and teardown, excluding the shared build and warmup.
