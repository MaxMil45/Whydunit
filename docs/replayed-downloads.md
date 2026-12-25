# Installs that need a download (2026-12-25)

In the [study of 64 ordinary projects](ordinary-installs.md), 11 installs failed because there was
no network, so nothing could be said about them. With downloads replayed, **nine of the 11 finish
and every behaviour seen in them has a named cause**. Two of those nine carry a doubt that the
report spells out. The last two still fail.

This does not cut false alarms. These packages really do contact those servers. What is new is
knowing which package did it, on what it depends, and whether a secret went along.

## The 11, by cause

Causes come from a fresh offline run of each, reading npm's own error. None of them was missing
the header files that native code is compiled against, because the image already has those.

| Why it failed offline | Project | Before | Now |
|---|---|---|---|
| Ready-made program not downloaded | `electron` | No answer | Contacts and writes explained |
| | `supabase` | No answer | Contacts and altered file explained |
| | `cypress` | No answer | Contacts and writes explained |
| | `ffmpeg-static` | No answer | Contacts and writes explained |
| | `puppeteer` | No answer | Contacts, writes and deletes explained, **one doubt**: it contacts `googlechromelabs.github.io` only when the download fails |
| The same, then compiling instead also failed | `canvas` | No answer | Contacts explained |
| | `keytar` | No answer | Contacts explained, **one doubt**: `~/.npmrc` is read only when the download fails |
| Looks the file up on GitHub first | `@vscode/ripgrep` | No answer | Contacts explained. **The fake `GITHUB_TOKEN` was sent** to `api.github.com` |
| Looks up and installs another npm package | `node` | No answer | Contact and read explained. **The fake `~/.npmrc` token was sent** to `registry.npmjs.org` |
| No ready-made program for this Node: the real server answers 404 or 403 | `isolated-vm` | No answer | Still fails. This version cannot be compiled for Node 24, with or without a network |
| | `libpg-query` | No answer | Still fails. It then needs `git clone`. There is no `git` in the image, and its traffic could not be replayed |

Sending a token to the service it belongs to is what those two programs are meant to do. The report
says that it happens, not that it is wrong. [All 11 records](installs/replay.jsonl).

All 11 were measured twice, with the same outcome, except `cypress`. Its second measurement ran out of
time, so its record is from the first. The only checks added in between were for traffic that cannot be
read, so that one doubt was not tested on `cypress`.

`--allow-downloads` existed before, but the study did not use it. On two of these it was compared
with the new version. It failed on `@vscode/ripgrep`. It explained `keytar`, but left out the read
of `~/.npmrc` without a word.

## How it works

The install is never given a network, not even the first time.

1. It runs offline. The fake internet writes down each address and answers `ok`.
2. A separate container, with no package code and no secrets in it, fetches those addresses.
3. The install runs again and is given the same bytes. Steps 1 and 2 repeat until it asks for nothing new.
4. Every later run is served from that copy.

Letting the first run through to the real internet and recording it would be simpler, and would catch
installs that send something before they download. It would also let package code send the fake
secrets, and anything else it can read, to a real server. So only an address is ever sent.

### What must be true of an address before it is fetched

An address can carry a secret in a form that nobody would recognise, such as a hash. So the install
is run with both sets of fake secrets, and an address is fetched only if both ask for it. If they
differ, both are run once more:

- **It follows the secrets:** nothing more is fetched, from anywhere. Something spelling out a secret
  one address at a time would look harmless wherever the two sets happen to agree.
- **It is new every time:** that address is not fetched. The others are.

The rules from before still apply: public HTTPS only, no private networks, no passwords or ports, only
the hosts you allow, and nothing with a recognisable secret. Redirects are now followed at once under
the same rules. One request header can be passed on, and only with the value
`application/octet-stream`, because GitHub does not send the file without it.

### When the answer stays open

A replay can hide things. Each of these is listed under `UNRESOLVED`, marks the investigation
incomplete, clears no package, and counts as a failure with `--fail-on-findings`:

| What happened | What it could hide |
|---|---|
| The server sent something different when asked again | Another install may get other code |
| An address is new every time, follows the secrets, or could not be fetched | Whatever the real reply would have led to |
| Something was sent with `POST`, or in a way that could not be read | The same |
| Something was seen while a download was missing, and not once it was replayed | A script that noticed, or only a fallback. The two look the same from outside |

With a baseline, only a doubt that was not there before fails the check.

## Planted cases

Their servers are planted as well, so no real address is contacted.

| Scenario | Right answer |
|---|---|
| `53`: downloads a tool through a redirect and runs it | Explained, no doubts |
| `54`: the tool it downloads sends a fake secret away | The leak is found and named |
| `55`: contacts somebody else, but only until its download is replayed | Unresolved |
| `56`: the server sends something different the second time | Unresolved |
| `57`: puts a new number in the address every time | Not fetched, unresolved |
| `58`: puts a hash of a secret in the address | Not fetched, nor is anything else, unresolved |

`54` could not have been found before without a real server: the package looks harmless, and only the
code it downloads leaks.

## What it costs

Recording takes 12 to 18 more runs. The nine took between 2 and 22 minutes each, on a laptop that was
sometimes measuring two at once. Every file is downloaded twice, about 400 MB for Cypress.

## Ways to fool it

- **Notice the replay without showing it.** The certificate, the 127.x address and the missing reply
  headers all give it away. A script that sees them and simply does nothing looks harmless.
- **Send the downloader something else.** It asks twice within one session, from the same address, as
  `node`. A server can tell it from a real install, or change its answer tomorrow.
- **Give away very little.** Choosing between two addresses by one bit of a secret passes if both sets of
  fake secrets happen to agree on it. Each further bit halves the chance, and the secrets are fake.
- **Send what is not secret.** The address may include the project's name or its list of packages,
  since the install can read those.
- **Wait for a reply to a `POST`.** The report says that there was no real reply, but not what one
  would have caused.

## Repeating it

```sh
npm install --package-lock-only --ignore-scripts --before=2025-03-01T00:00:00Z
cargo run --release --example installs -- path/to/project --replay
```

Versions are in [packages.txt](installs/packages.txt). The servers may change what they send.
