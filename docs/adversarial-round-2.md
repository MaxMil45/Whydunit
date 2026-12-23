# Adversarial round 2: full audit (2026-12-23)

The whole project was audited from the point of view of an attacker, a user and a maintainer. Each
suspicion was tested against the engine **before** any fix. Most of the holes were real.

## Things a package could hide or fake

| Scenario | Before | Fix |
|---|---|---|
| `26`, `27`: renames a file into place through a linked folder or `/proc` | Reported nothing | Compare the disk before and after, as well as the trace |
| `28`: writes through a second name of the same file | Reported nothing | The same |
| `29`: one thread changes folder, another deletes a file | Reported nothing | Replay calls in time order, and share the folder between threads |
| `30`: changes a library without scripts, or the project itself | Reported nothing | New finding: `ALTERS` |
| `31`: blanks its own trace | Reported nothing | The tracer is root and the install is not, so it cannot touch the evidence |
| `32`, `33`: steals SSH, git and npm secrets, or a token from the environment | Contact only, "changed nothing" | Six fake secrets instead of one |
| `34`, `35`: two packages use one server, and only one leaks | Said the server got the secret, not from whom | Test each cause on its own |
| `36`: puts the secret in a host name that is new every time | Ten separate unreliable findings | Group them as `*.whisper.test`, and look inside host names |
| `37`: makes an innocent package run its code through a shared library | Accused both equally | Notes that the innocent one ran changed files |
| `38`: acts only if its neighbour still has a script | Accused both | Scripts are switched off inside npm, so no file shows it |
| `39`: claims in a header to be talking to `github.com` | Reported `github.com` | Name the server by the address that was looked up |
| `40`: stays quiet unless the command is `npm install` | Reported nothing | Scripts now see an ordinary install |
| `42`: needs a partner only on a build server | Missed the partner | Search with `CI` set and unset separately |
| `43`: sends only part of the secret | "Changed nothing", because the two fake secrets began alike | New random secrets in every session, with nothing in common |
| `44`: looks for secrets that are not there | Reported nothing | New finding: `LOOKS FOR` |
| `46`: the project's own install script | Its behaviour made every result inconclusive | Not run, and the report says so |

`41` (a folder name made to look like the end of a line of evidence), `45` (a leak in a header) and
`47` (a busy but harmless package) already worked. They are there to keep it that way. An outside
reviewer had rated `41` as the worst hole in the project. Testing it showed that it was not one.

## Mistakes in the verdicts

- A token found in 4 of 5 runs was called inconclusive. The secrets are random, so finding one once is enough.
- Something seen only sometimes, but only with `CI` set, could be called proven. Confirmation now keeps the same surroundings throughout.
- The gate passed with one planted case wrong. It now needs every case right.

## Problems for users

- The image had to be built by hand, and an old one was used without warning. It is now built when needed, and named after its contents.
- A Docker hiccup, or Ctrl+C, late in a long run lost everything. Steps are retried, containers are cleaned up, and finished findings are kept and marked incomplete.
- A package with `"scripts": null` stopped the whole run.
- Downloads could use passwords or ports in an address, and were not limited in number.

## Mistakes made while fixing

- The first version of the new download step left real projects refusing the fake internet's HTTPS
  certificates. Every planted case still passed. Only running `nest` again showed it: its answer about
  secrets had changed to "could not tell". A test now covers it.
- Tracing only the calls that matter (`--seccomp-bpf`) cut one file-heavy benchmark from 7.6 to 1.9 seconds.
  Part of that was then spent on also noticing programs that only ask whether a file exists.

## Full gate after the fixes

| Metric | Run 1 | Run 2 |
|---|---|---|
| Planted scenarios | 41/42 | **42/42** |
| Clean scenarios | 5/5 | **5/5** |
| False accusations | 1 | **0** |
| Experiments / time | 3,723 experiments, 4,850 s | 3,723 experiments, 4,023 s |

The engine did not change between the runs. The one miss was `23-rewrites-neighbour`, where one
package overwrites another's install script. The new `ALTERS` finding reported that, correctly, but
the expected answer was older than the finding and did not list it. The answer was corrected, not
the engine.

## Real projects on the new engine

| Project | Result |
|---|---|
| `esbuild`, `core-js`, `sharp`, `vite`, `swc` | Nothing reportable |
| `nest` | Contacts `opencollective.com`, only when `CI` is not set |
| `bcrypt` | Contacts `github.com` and `release-assets.githubusercontent.com` |
| `sqlite3` | Contacts `github.com`; there is no ready-made build for this Node version, so it then compiles |
| `puppeteer` | Contacts `storage.googleapis.com`; fills `~/.cache/puppeteer` |
| `multi-script` | The same contacts from `bcrypt` and `nest`; nothing linked to the other four packages |

These match the phase 1 results. No secret was seen to affect anything sent. `esbuild` and `core-js`
ran before the HTTPS mistake above was fixed, but neither made any contact. `cypress` was not run again.
