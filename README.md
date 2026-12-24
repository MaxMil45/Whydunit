# Whydunit

**Other tools show what your software did. Whydunit proves what made it do it.**

**[Watch the demo](https://maxmil45.github.io/Whydunit/)**: 40 packages narrow to the one that sent a secret away.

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

You need [Docker](https://www.docker.com/) and [Rust](https://rustup.rs/).

```sh
cargo run --release -- npm path/to/your/project
```

The first run builds a container image, which takes a few minutes.

The project needs a `package-lock.json`. Only that file and `package.json` are copied into the
container. Your source code, `.env` and `.npmrc` are not.

| Option | Effect |
|---|---|
| `--allow-downloads` | Fetches the public files an install asks for once, then replays them offline |
| `--allow-downloads-from <hosts>` | The same, but only from these hosts, such as `github.com,cdn.example.com` |
| `--baseline <file>` | Compares this run with an accepted JSON result |
| `--fail-on-findings` | Exits with 1 for findings or untested cases, only new ones with a baseline |
| `--report <file.html>` | Saves a self-contained report you can share or print |
| `--json <file>` | Saves the full result |
| `--log <file>` | Saves the raw evidence of every experiment |

**Downloads reach real servers.** With `--allow-downloads`, a package chooses the addresses, and a
web address can carry information. Whydunit refuses private networks and any address containing a
fake secret, and prints each address before it is fetched. Nothing is downloaded unless you ask.

If an offline install fails, check the suggested hosts before retrying. If the command shows
`<hosts>`, fill in only hosts you have verified. An incomplete report keeps whatever evidence was
available. Review package names, file paths and download URLs before sharing it.

## Use in CI

Run `whydunit npm . --json whydunit-baseline.json`, review the findings and commit the file
if you accept them. Then run `whydunit npm . --baseline whydunit-baseline.json --fail-on-findings`.
Use a separate file for the new result. A missing, invalid, aborted or different-version baseline
exits with 2 before Docker starts. A finished run can explicitly record an untested date and
username. Only a new or different gap fails the comparison.

The reports mark findings **new**, **unchanged** or **gone**. A different cause, condition,
verdict or secret result counts as new, including a change for just one cause of a shared contact.
A secret test that now shows no effect and intermittent activity seen less often do not fail
the check. Version changes are shown separately. The same behaviour at the same install
path stays accepted across updates so routine version bumps don't need new approvals.

On GitHub, save this as `.github/workflows/whydunit.yml`. The action builds the CLI on Linux,
writes a job summary and returns paths to both reports. Omit `baseline` to check everything.
Downloads during install stay offline unless you set `allow-downloads-from` to approved hosts.
Review changes to the baseline as carefully as changes to the workflow. Pin the action to a
reviewed commit for production use.

```yaml
name: Whydunit
on: pull_request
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

## How it works

1. **Fetch** the packages with scripts disabled, so none of their code runs.
2. **Run** the install scripts in a container with no internet. A fake internet answers every
   name and records each request, including HTTPS.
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
thing, innocent bystanders, and installs that break when a package is removed.

The [first attempt failed](docs/phase-0-results.md) with three false accusations. Later,
[six scenarios written to break it](docs/adversarial-round-1.md) found four more faults, and a
[full audit](docs/adversarial-round-2.md) found many more, until all 47 scenarios got the right answer.
[Five more](docs/date-and-username.md) cover the date and username. The
[results on real projects](docs/phase-1-results.md) are recorded too. The author wrote both the
engine and the planted cases, so treat the scores as a regression test, not independent proof.

In [64 ordinary npm projects](docs/ordinary-installs.md), requiring a proven cause removed one of 11 trace alarms on the 50 completed comparisons.

## Limits

- **It never says a package is safe.** It reports what happened under the conditions it tested.
- Linux behaviour only. A package may act differently on Windows or macOS.
- It tries only two dates, today and five years ahead, and two usernames, `node` and `alex`. Code that
  waits for one particular day, for a later date, or for someone else's name is still missed. So is
  code that needs a mix that was not tried, such as `CI` set and a later date.
  [What else is missed](docs/date-and-username.md#what-is-still-missed).
- Code can detect that it is being watched and behave itself.
- Only the install scripts of dependencies are run. The project's own scripts, and code that runs when
  a package is imported, are not.
- "Only together" can mean that one package reacts to another, not that both are at fault. Check what
  each one does.
- Containers are not a safe place for live malware. Do not use it for that.
- Private registries, workspaces and local `file:` packages are not supported.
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
