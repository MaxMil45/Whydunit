# Whydunit

**Other tools show what your software did. Whydunit tests which package made it do it.**

[![The demo: 40 packages, one marked as the cause. It sent the fake secret in 5 of 5 runs with it alone and 0 of 5 without it.](web/preview.png)](https://maxmil45.github.io/Whydunit/)

**[Watch the demo](https://maxmil45.github.io/Whydunit/)** in your browser, with nothing to install: 40 packages
narrow to the one that sent a secret away. It replays a real recording with invented packages.

Whydunit watches the install. With `--check-imports` it also watches what each direct dependency does
when it is loaded. It does not see what a package does later, when your code calls it.

Some npm packages run code on your computer when you install them. Whydunit reinstalls your
project many times in sealed containers, switching packages on and off, until it can show which
one causes each behaviour. It then swaps one set of fake secrets for another to see whether what
gets sent changes.

This is real output from a project with six packages that run install scripts:

```text
CONTACTS  opencollective.com                            PROVEN
  Cause     @nestjs/core 11.0.10
  Only when CI is not set
  Chain     your project > @nestjs/core
  Review    Start with @nestjs/core.
  Evidence  present 5/5 runs with this alone, 0/5 without it
  Secret    changing the fake secrets changed nothing that was sent
```

That one is a harmless funding message, but it only runs away from build servers, so a check
made only in CI would miss it.

For each proven cause, the chain shows a shortest route through the lockfile to that
installed copy. Start your review at the first dependency. Other direct dependencies
may also bring it in, so the report counts them too. The chain uses installed names
(including npm aliases) and is unavailable for version 1 lockfiles or missing paths.
A change to the chain alone does not fail a baseline check.

## Try it

You need [Docker](https://www.docker.com/), running, and [Rust](https://rustup.rs/). Install the `whydunit`
command, then point it at a project:

```sh
cargo install --git https://github.com/MaxMil45/Whydunit
whydunit npm path/to/your/project
```

The first run builds a container image, which takes a few minutes. Your folder is checked before
Docker is contacted, so a wrong path shows at once. If Docker cannot be used, the message says
whether it is missing, stopped or refusing access, when that is certain. Long steps show the
current stage and the time so far.

The project needs a `package-lock.json`. Only that file and `package.json` are copied into the
container. Your source code, `.env` and `.npmrc` are not. Lockfiles from pnpm, Yarn and Bun are not read.

| Option | Effect |
|---|---|
| `--allow-downloads` | Records the public files an install asks for, then replays them offline |
| `--allow-downloads-from <hosts>` | The same, but only from these hosts, such as `github.com,cdn.example.com` |
| `--check-imports` | Also loads the main file of each direct dependency after the install and watches its code. [Off by default](docs/import-check.md), as it adds at least 15 runs |
| `--baseline <file>` | Compares this run with an accepted JSON result |
| `--fail-on-findings` | Exits with 1 for findings, untested cases or doubts, only new ones with a baseline |
| `--report <file.html>` | Saves a self-contained report you can share or print |
| `--sarif <file>` | Saves SARIF 2.1.0 for code scanning |
| `--json <file>` | Saves the full result |
| `--log <file>` | Saves the raw evidence of every experiment (compact deduplicated JSON) |

**Downloads reach real servers.** With `--allow-downloads`, a package chooses the addresses, and a
web address can carry information. Whydunit refuses private networks and any address that contains a
fake secret or changes with one, and prints each address before it is fetched. Package code never gets
a network itself. Nothing is downloaded unless you ask.

A replay is not the real thing. If a server sends something different the second time, an address is
new every time, or something stops happening once downloads work, the report says `UNRESOLVED` and
why, and `--fail-on-findings` fails. [How it works, and how to fool it](docs/replayed-downloads.md).

If the install itself fails, no cause can be tested. The end of npm's own output is shown under
`Output from the install (not a Whydunit verdict)`, with a `|` before each line. A package can write
anything there.

If an offline install fails, check the suggested hosts before retrying. The suggested command keeps
the options you gave. If the command shows
`<hosts>`, fill in only hosts you have verified. An incomplete report keeps whatever evidence was
available. Review package names, file paths and download URLs before sharing it.

## Compare two versions

To see how an upgrade changes what happens on install, save a result before and after it:

```sh
whydunit npm . --json old.json
npm install tool@2 --package-lock-only
whydunit npm . --json new.json
whydunit compare old.json new.json
```

An example of what it prints, shortened, with made-up packages:

```text
Behaviours: 1 new, 0 gone, 0 changed, 1 unsure, 1 in both

DEPENDENCIES THAT DIFFER
  helper  1.0.0 -> 1.1.0
  tool  1.0.0 -> 2.0.0
2 dependencies differ, and a difference below may come from any of them. Only a proven cause names a package.

INSTALL SCRIPTS
  ADDED    helper  postinstall: node setup.js

NEW  CONTACTS  stats.test
  Cause     helper 1.1.0
  Evidence  present 5/5 runs with this alone, 0/5 without it
  Version   helper  1.0.0 -> 1.1.0

UNSURE: seen in only one result, with no proven cause, so it may just vary between runs
  CONTACTS  mirror7.test  (new only)
```

If fake secrets affected what was sent to a contact, and the old result did not show that, it comes
first under a warning. It says `CAUSE NOT PROVEN` when no package could be shown to be behind it.
Reports list such contacts first too.

When both saved results were run with `--check-imports`, `compare` also compares what happened on import
and shows `WHEN INSTALLED` and `WHEN IMPORTED` apart, including direct dependencies that were added,
removed or changed version and packages that did not load normally. When only one result or neither has
import results, it says plainly that import behaviour was not compared.
It only reads the two files, so it needs no Docker and runs no package code. Add
`--json <file>` for the full comparison. Add `--fail-on-findings` to exit with 1 when something new
needs attention (including new import findings when both results checked imports), by the same rules
as with `--baseline`. Without it, differences alone exit with 0.
The comparison lists contacts, files, install scripts, changes to the files those scripts name
(such as `install.js` in `node install.js`, but not what it loads), programs
started in every run of some setup, and every dependency that differs in the lockfile. No cause
is looked for when a program is started.

Something missing from one result is called **new** or **gone** only if that result was complete.
If an investigation stopped early, left something untested or replayed downloads, the comparison
says `INCOMPLETE COMPARISON` and marks such differences **unsure**. It exits with 2 if either
investigation stopped early. Gone means not seen in the tested runs, not that it can never happen.
Results saved before this command existed do not hold the lockfile, script text or programs, and
older ones do not hold checksums of the files that scripts name. The comparison says so. Use the same options for both results.

This differs from `--baseline`, which checks a new run against findings you have already accepted
while it runs. `compare` works on two results you already have.

## Use in CI

Run `whydunit npm . --json whydunit-baseline.json`, review the findings and commit the file
if you accept them. Then run `whydunit npm . --baseline whydunit-baseline.json --fail-on-findings`.
Use a separate file for the new result. A missing, invalid, aborted or different-version baseline
exits with 2 before Docker starts. A finished run can explicitly record an untested date and
username, or a doubt about a replayed download. Only a new or different gap fails the comparison.

The reports mark findings **new**, **unchanged** or **gone**. A different cause, condition,
verdict or secret result counts as new, including a change for just one cause of a shared contact.
A secret test that now shows no effect and intermittent activity seen less often do not fail
the check. Version changes are shown separately. The same behaviour at the same install
path stays accepted across updates so routine version bumps don't need new approvals.

On GitHub, save this as `.github/workflows/whydunit.yml`. The action builds the CLI on Linux,
writes a job summary and returns HTML, JSON and SARIF paths. With a baseline, the summary
lists new, changed and gone findings first. When a cause changed version at the same
install path, the summary shows both versions. The timing alone cannot explain the change.
Omit `baseline` to check everything.
Downloads during install stay offline unless you set `allow-downloads-from` to approved hosts.
Set `check-imports: 'true'` to also load the main file of each direct dependency after the install
(off by default, as it adds at least 15 runs). When enabled, the import results appear in the job
summary and in the HTML, JSON and SARIF outputs. If an investigation fails or stops early, the job
summary shows the known reason when available.
Review changes to the baseline as carefully as changes to the workflow. Pin the action to a
reviewed commit for production use.

```yaml
name: Whydunit
on: pull_request
concurrency:
  group: whydunit-${{ github.event.pull_request.number }}
permissions:
  contents: read
jobs:
  install:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: MaxMil45/Whydunit@main
        id: check
        with:
          folder: .
          baseline: whydunit-baseline.json
          fail-on-findings: 'true'
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: whydunit
          path: |
            ${{ steps.check.outputs.html }}
            ${{ steps.check.outputs.json }}
```

### Optional pull request comment

Set `comment: 'true'` under `with` and add `pull-requests: write` alongside `contents: read`
in the job or workflow permissions. Keep the concurrency group above so two runs cannot
create the first comment at the same time. Use one commenting job per pull request.
The action updates its own comment with the job summary, including when findings go away.
It only starts a comment for new or changed findings or a new gap in testing.

Comments are off by default. Only the comment step receives the GitHub token.
[Fork pull requests get a read-only token](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflows-in-forked-repositories).
A refused comment gives a warning and leaves the investigation result alone.

### Optional code scanning

The action writes SARIF locally. To [upload it to GitHub code scanning](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file),
add `security-events: write` to the permissions and this step after `check` in a repository
with code scanning enabled.

```yaml
- uses: github/codeql-action/upload-sarif@v4
  if: ${{ !cancelled() && steps.check.outputs.sarif != '' }}
  with:
    sarif_file: ${{ steps.check.outputs.sarif }}
    category: whydunit
```

The report includes all current findings. Alerts point to the cause in `package-lock.json`
when the entry is known. A contact affected by fake secrets gets the highest
priority, whether or not its cause is proven. Levels guide review and do not establish intent.
An aborted investigation or
untested conditions or doubts mark the SARIF invocation unsuccessful.

## How it works

1. **Fetch** the packages with scripts disabled, so none of their code runs.
2. **Run** the install scripts in a container with no internet. A fake internet answers every
   name and records each request, including HTTPS and [other ports](docs/unusual-ports.md).
3. **Watch** files, processes and connections with `strace`, and compare the disk before and after.
   The evidence is kept where the install scripts cannot reach it.
4. **Search** for the smallest set of packages and conditions that still shows a behaviour,
   using delta debugging.
   The conditions are `CI`, the date and the username. Every project is run as a build server, as it is,
   and as another person (`alex`) five years from now. If that last one differs, the date and the
   username are tried apart to see which one matters.
5. **Confirm** with fresh runs: present 5 out of 5 times with the cause, and 0 out of 5 without.
   Anything less is reported as inconclusive, with no package named.

Fake secrets are left in `~/.aws/credentials`, `~/.git-credentials`, `~/.npmrc`, `~/.ssh/id_ed25519`,
`GITHUB_TOKEN` and `NPM_TOKEN`. They are new in every session.
If what gets sent changes with them but none can be recognised in it, such as when one is hashed, they
are swapped one at a time to show which it depends on. Looking for other well-known secret
files, such as `~/.netrc`, is reported too.

## Does it get the right answer?

`cargo run --release -- gate` runs small projects with known, harmless planted behaviours and
scores the answers. It covers packages that only act together, packages that each do the same
thing, innocent bystanders, and installs that break when a package is removed. Each run writes
its logs under `runs/<timestamp>/` (ignored by git). List saved folders with `whydunit runs`,
and remove specific ones with `whydunit runs delete <name>...`. Nothing is deleted automatically,
and deleting refuses links or paths outside `runs`.

The [first attempt failed](docs/phase-0-results.md) with three false accusations. Later,
[six scenarios written to break it](docs/adversarial-round-1.md) found four more faults, and a
[full audit](docs/adversarial-round-2.md) found many more, until all 47 scenarios got the right answer.
[Five more](docs/date-and-username.md) cover the date and username, and
[six](docs/replayed-downloads.md) cover replayed downloads.
[Six more](docs/unusual-ports.md) cover unusual ports and [another six](docs/prepare-scripts.md) cover
`prepare` scripts. The
[results on real projects](docs/phase-1-results.md) are recorded too. The author wrote both the
engine and the planted cases, so treat the scores as a regression test, not independent proof.

In [64 ordinary npm projects](docs/ordinary-installs.md), requiring a proven cause removed one of 11 trace alarms on the 50 completed comparisons.
It names who did it, and does not cut false alarms. Eleven installs failed without a network;
[replaying downloads](docs/replayed-downloads.md) explained nine of them.

## Limits

- **It never says a package is safe.** It reports what happened under the conditions it tested.
- Linux behaviour only. A package may act differently on Windows or macOS.
- It tries only two dates, today and five years ahead, and two usernames, `node` and `alex`. Code that
  waits for one particular day, for a later date, or for someone else's name is still missed. So is
  code that needs a mix that was not tried, such as `CI` set and a later date.
  [What else is missed](docs/date-and-username.md#what-is-still-missed).
- Contacts over UDP or straight to an IP address are shown, but [what was sent is not read](docs/unusual-ports.md#what-is-still-missed).
- Code can detect that it is being watched and behave itself.
- The project's own scripts are not run. Code that runs when a package is imported is checked only with
  `--check-imports`, and only for the main file of each direct dependency.
  [What is still missed](docs/import-check.md#what-is-still-missed).
- A git dependency's `prepare` script runs offline without its own `devDependencies`. If any are missing, a failing `prepare` script does not stop the check, and the result is marked incomplete so it never looks clean. [What was tested](docs/prepare-scripts.md).
- "Only together" can mean that one package reacts to another, not that both are at fault. Check what
  each one does.
- Containers are not a safe place for live malware. Do not use it for that.
- Private registries, workspaces and local `file:` packages are not supported. Whydunit stops at once when
  the lockfile has a workspace or a `file:` package.
- Large installs are slow. Cypress took about 41 minutes.

## What came before

The ideas are not new. Delta debugging is decades old, and
[LDX](https://www.cs.purdue.edu/homes/dxu/pubs/ASPLOS16.pdf) (2016) inferred causes by changing an
input and comparing executions.
[Agrigento](https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/obfuscation-resilient-privacy-leak-detection-mobile-apps-through-differential-analysis/)
(2017) changed one private value at a time to find disguised leaks in Android apps. Whydunit applies them to package installs. The
[design document](docs/design.md) explains the choices.

## Licence

[MIT](LICENSE)

[Project roadmap](ROADMAP.md)
