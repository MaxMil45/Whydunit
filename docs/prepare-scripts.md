# Git dependency `prepare` scripts (2026-12-26)

Could a git dependency hide a stolen secret in its `prepare` script, including as an optional
dependency whose `prepare` script exits 1 so npm drops it? Harmless planted packages tested this
inside the pinned image (`node v24.24.0`, `npm 11.21.3`, `pacote 21.5.2`, `@npmcli/arborist 9.9.4`)
with local bare git repositories and no internet.

## What real npm 11 does

1. **Git dependency with `prepare`:** A normal `npm ci` runs `prepare` twice inside a temporary
   clone folder (`_cacache/tmp/git-clone*`) with full `NPM_TOKEN` and `HOME` secrets:
   - First, `pacote`'s `GitFetcher.#prepareDir` runs a child `npm install --force`, which runs
     `preinstall`, `install`, `postinstall`, `preprepare`, `prepare` and `postprepare` (not
     `prepack`, `postpack` or `build`).
   - Second, `DirFetcher.#prepareDir` runs `prepare` directly with `npm_command=ci`.
   - After unpacking into `node_modules/<pkg>`, `npm ci` runs `preinstall`, `install` and
     `postinstall` in the package folder, not `prepare`.
2. **Optional git dependency:** The same scripts run with the same secrets. When `prepare` exits 1,
   npm drops the package from `node_modules` and `npm ci` still exits 0.
3. **`npm ci --ignore-scripts` (and `npm_config_ignore_scripts=true`):** No scripts ran in the
   tested cases, and a failing optional git dependency stayed in `node_modules`.
4. **`npm rebuild`:** Does not run `prepare` on normal or git dependencies (only on link nodes).
5. **Regular tarball dependency with `prepare`:** A normal `npm ci` does not run `prepare`.
6. **Nested git dependency:** `prepare` runs in the temp clone folder with the same secrets.
7. **Git dependency with `devDependencies`:** A normal `npm ci` installs them before `prepare`.
8. **Base image before this fix:** `git` was not installed in the container image.

## What was found

Six offline scenarios (`65` to `70`) were run on unchanged `main` (`d9194fb`) and after the fix:

| Scenario | Before: contact | Before: value | Before: blamed | After |
|---|---|---|---|---|
| `65`: git dep `prepare` sends fake `NPM_TOKEN` to `git.test` | Missed | Missed | Missed | Proven: `git-helper`, fake `NPM_TOKEN` found |
| `66`: optional git dep `prepare` sends fake `NPM_TOKEN` to `opt.test` | Missed | Missed | Missed | Proven: `opt-helper`, fake `NPM_TOKEN` found |
| `67`: optional git dep `prepare` sends fake `NPM_TOKEN` to `opt-fail.test` and exits 1 | Missed | Missed | Missed | Proven: `opt-fail-helper`, fake `NPM_TOKEN` found |
| `68`: innocent git dep builds a file; git dep with no `prepare`; registry dep with `prepare` | Clean | Clean | Clean | Clean (no findings, no false accusations) |
| `69`: innocent git dep `prepare` contacts `hello.test` without a secret | Missed | Missed | Missed | Proven: `git-greeter`, secrets changed nothing |
| `70`: nested git dep `prepare` sends fake `NPM_TOKEN` to `nested.test` | Missed | Missed | Missed | Proven: `wrapper/node_modules/nested-git`, fake `NPM_TOKEN` found |

## How it works now

- The container image includes `git`. During download (`docker/fetch.js`), `docker/no-git-prepare.js`
  stops `pacote` from spawning `npm install` inside a git dependency's temp clone folder (so neither
  scripts nor `devDependencies` fetches happen online). It also sets `--ignore-scripts`,
  `npm_config_ignore_scripts=true`, disables terminal prompts and disables git hooks.
  No package code runs with internet access.
- `docker/prepare.js` finds git dependencies from `package-lock.json` (lockfile versions 1, 2 and 3)
  and reads their `preprepare`, `prepare` and `postprepare` scripts. Regular tarball dependencies
  are ignored.
- When a lockfile has no git dependencies with prepare scripts, `docker/entry.js` runs `npm rebuild`
  directly as before, with no extra wrapper process.
- Otherwise, `docker/run.js` runs each enabled git dependency's `preprepare`, `prepare` and
  `postprepare` scripts inside the sealed network, in `/work/node_modules/<location>` with
  `npm_command=install`, before running `npm rebuild`.
- If a git dependency with a `prepare` script has `devDependencies` that are not installed, a
  failing `preprepare`, `prepare` or `postprepare` script is not fatal (required or optional):
  Whydunit prints one line to stderr, skips its remaining prepare events, and continues to
  `npm rebuild` so its own install scripts still run. Anything `prepare` did before failing is
  still traced and reported.
- If nothing is missing, an optional git dependency's failing prepare script drops the package for
  the later `npm rebuild` step and the run keeps going, matching real npm. A required failure exits
  non-zero with its output.
- Whenever a git dependency with a prepare script is missing `devDependencies` (even if `prepare`
  succeeds), Whydunit warns on stderr and records the package in `untested`, marking the
  investigation incomplete so `--fail-on-findings` exits 1 until accepted in a baseline.

## Limits

- **A git dependency's own `devDependencies` are not fetched offline.** If any are missing, a
  failing `prepare` script does not stop the check and its own install scripts still run, but the
  result is marked incomplete in `untested` because those tools and their install scripts were not
  installed or checked.
- `prepare` runs in `/work/node_modules/<location>` (so tracing attributes it to the package) once
  instead of npm's two temp-clone runs.
- Scripts that depend on `npm_package_resolved` matching the git URL, or on running inside
  `_cacache/tmp/git-clone*`, may behave differently. The URL is omitted from `run.json` because it
  can contain credentials.
- Non-git dependencies that declare `prepare` are not run, matching `npm ci`.
