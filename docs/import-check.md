# Code that runs on import (2026-12-26)

Some stolen npm packages have no install script. Their code runs when a project loads them. Could Whydunit
see that? Small planted packages asked this inside the sealed network, with a made-up secret and made-up
names. Nothing left the container.

## What was found

| Planted package | Before | With `--check-imports` |
|---|---|---|
| Sends the fake `NPM_TOKEN` when loaded with `require` | **Not seen** | Contact, right package and fake `NPM_TOKEN` found |
| The same, from a scoped package with only an ES module | **Not seen** | Contact, right package and fake `NPM_TOKEN` found |
| The same, two seconds after it is loaded | **Not seen** | Contact, right package and fake `NPM_TOKEN` found |
| Sends it both during the install and when loaded | Only the install seen | Both found, each in its own part of the report |
| Harmless itself, but brings in a package that sends it | **Not seen** | Contact and token found. The direct dependency is named |
| Two innocent packages, one with an install script | Not blamed | Not blamed |

These are cases written by the author. They show that the check works, not how many real attacks it would catch.

## How it works

After the install has been checked, the project is installed once more and kept. Each run then starts from
that copy with the same fake secrets and fake internet, and loads the direct dependencies one at a time,
first with `require()` and then with `import()`. The packages they need come with them. Causes are found the
same way as for an install: 15 quiet runs, then a search, repeats, and a swap of the fake secrets.

The report has one part for the install and one for importing, so it is always clear which of the two
showed something.

Each package gets 10 seconds. One that fails to load, ends the program, hangs or keeps running is listed as
not checked, with the reason. It is never called clean for that, and never blamed for it. If it made contact
before it failed, that is still reported.

```text
NOT CHECKED: 2 packages did not load normally, so finding nothing in them means nothing.
  browser-only 1.0.0: loading it with require failed: window is not defined
  hanger 1.0.0: it was still loading after 10 seconds
```

## What it costs

Measured once each on a laptop, after the first build of the image:

| Project | Install check | Added by `--check-imports` |
|---|---|---|
| 2 innocent planted packages | 9 s | 8 s |
| 11 well-known packages, nothing reported | 11 s | 18 s |
| 61 planted packages, one of them sends | No install scripts | 2 min 16 s |
| 7 planted packages, five of them send | 1 min 27 s | 5 min |
| 8 planted packages, seven do not load normally | No install scripts | 2 min 10 s |

Installing once more, to have a copy to load from, comes on top and took a few seconds. A package that hangs
adds 10 to 20 seconds to every run in which it is loaded. A project of 14 packages with all five senders and one
that hangs was stopped, unfinished, after 25 minutes. The same packages were then checked as two projects.

This is why it is off by default. A normal check says in one line that importing was not checked.

## What is still missed

- **Only the main file of each direct dependency is loaded.** Other files, such as `package/extra`, are not,
  and no function is called. Code that waits for your program to call it is not seen.
- Code that waits longer than 10 seconds, or that only acts in a browser, is not seen. Nor is a timer that
  lets the program end before it fires.
- Code can detect that it is being watched and behave itself, or claim that it loaded normally.
- The package named is the direct dependency. The code may be in a package that it brings in.
- A dependency with the same name as a module in Node, such as `punycode`, is listed as not checked.
- A secret that an install script saved for later is not swapped, so the report can miss that it was sent.
- Files that `--allow-downloads` replays during the install are not offered while packages are loaded.
- Loading stops after 8 minutes in one run. Packages that were not reached are listed as not checked.
- `whydunit compare` compares import results when both saved files hold them, and says plainly when only
  one or neither does. The GitHub Action enables this check with `check-imports: 'true'` (off by default).
- `--fail-on-findings` does not fail only because a package did not load.
