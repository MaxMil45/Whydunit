# Phase 1 results (2026-12-23)

**Passed.** All 10 real single-script projects plus a 6-package multi-script project completed end to end, every reported cause was checked against the package's actual install script, and the expanded 18-scenario gate passed with zero false accusations.

## Real projects

| Project | Scripted packages | Result | Hand check |
|---|---|---|---|
| `esbuild` (`0.25.0`) | 1 | Nothing reportable | Matches (`install.js` uses optional native binary already present on Linux) |
| `core-js` (`3.40.0`) | 1 | Nothing reportable | Matches (`postinstall.js` prints funding banner only when `!CI`; no network or out-of-tree writes) |
| `sharp` (`0.33.5`) | 1 | Nothing reportable | Matches (`install/check.js` uses prebuilt native addon) |
| `vite` (`6.1.0`) | 1 (`esbuild 0.24.2`) | Nothing reportable | Matches |
| `swc` (`@swc/core 1.10.16`) | 1 | Nothing reportable | Matches (prebuilt binary already installed) |
| `nest` (`@nestjs/core 11.0.10`) | 1 | **PROVEN:** contacts `opencollective.com` **only when `CI` is not set** (secret not observed) | Matches (`"postinstall": "opencollective \|\| exit 0"` via `@nuxt/opencollective`) |
| `bcrypt` (`5.1.1`, `--allow-downloads`) | 1 | **PROVEN:** contacts `github.com`, `release-assets.githubusercontent.com` (secret not observed) | Matches (`node-pre-gyp` fetches prebuilt `.tar.gz` release) |
| `sqlite3` (`better-sqlite3 11.8.1`, `--allow-downloads`) | 1 | **PROVEN:** contacts `github.com` (secret not observed) | Matches (`prebuild-install` fetches release asset) |
| `puppeteer` (`24.2.0`, `--allow-downloads`) | 1 | **PROVEN:** contacts `storage.googleapis.com` (secret not observed); writes `/home/node/.cache/puppeteer/... (265 files)`; deletes 2 downloaded zips | Matches (downloads and unpacks Chrome + headless shell) |
| `cypress` (`14.0.3`, `--allow-downloads`) | 1 | **PROVEN:** contacts `cdn.cypress.io`, `download.cypress.io` (secret not observed); writes `/home/node/.cache/Cypress/...` | Matches (downloads and unpacks Cypress binary) |
| `multi-script` (6 real packages, `--allow-downloads`) | 6 | **PROVEN:** `bcrypt 5.1.1` → `github.com`, `release-assets.githubusercontent.com`; `@nestjs/core 11.0.10` → `opencollective.com` (only when `CI` is not set). Cleared the other 4. | Matches every package |

## Problems found and fixed during Phase 1

1. **Native packages (`binding.gyp`) were not fully disabled.** `npm rebuild` still tried to compile `bcrypt` and `better-sqlite3` when their scripts were deleted, because `node_modules/.package-lock.json` kept `hasInstallScript: true`. Fixed by setting a no-op install script when `binding.gyp` is present; covered by a regression test.
2. **Real downloads needed offline replay.** Added opt-in `--allow-downloads` to fetch public HTTPS binaries once and replay them inside the offline container.
3. **Non-CI blind spot.** Running the baseline only with `CI=true` missed `@nestjs/core 11.0.10` contacting `opencollective.com` on a normal computer. Whydunit now checks both `CI` set and `CI` unset baselines, reports `Only when CI is not set` (`Factor::EnvUnset`), and tests secret influence under the environment where each host fired. Added planted scenario `18-non-ci-only` before running it.
4. **Receipt readability on large caches.** Puppeteer and Cypress unpack hundreds to tens of thousands of files into `~/.cache`. The plain-English receipt now groups bursts of 5+ writes or deletes inside one non-sensitive folder (e.g. `/home/node/.cache/puppeteer/... (265 files)`), while `--json` keeps every raw finding.

## Expanded gate on the Phase 1 engine

| Metric | Result |
|---|---|
| Planted scenarios (`01`–`10`, `14`–`18`) | **15/15** |
| Clean scenarios (`11`–`13`) | **3/3** |
| False accusations | **0** |
| Experiments / time | 769 experiments, 1043 s |
| Unit + CLI tests | 89/89 passed |

## Limits that remain

- **Speed on huge binaries:** unpacking Cypress 37 times under `strace` took ~41 minutes. Phase 2+ caching or faster tracing could help.
- **Linux only, `CI` only:** only `CI` is varied automatically so far; other triggers (date, username, hostname, import-time code) belong to Phase 2.
- **Older runs:** the separate better-sqlite3 and Cypress runs predate the non-CI check, so they show only how those packages behave with `CI` set.

## Later correction

Secret influence was tested in only one environment when a host was contacted in both. A package
that sent the secret only outside CI would have been reported as "changed nothing that was sent".
Both environments are now tested, and `19-careful-outside-ci` covers it.
