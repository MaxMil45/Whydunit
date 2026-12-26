# Whydunit: product design

**Pitch:** Other tools show what your software did. Whydunit tests which package made it do it.

"Whydunit" is a working name. It was unregistered on crates.io and npm on 2026-12-23. Trademarks and domains are unchecked.

## 1. The problem

npm 12 stopped running dependency install scripts by default. Developers now have to approve each package that wants one, usually with no evidence about what the script does. The same question applies to any code you run: *it contacted a strange server, so which of my dependencies did that, and did it take my token?*

Existing tools record events and leave you to guess the cause. "Read a secret, then connected" is suspicious, but it is not proof.

## 2. What the user sees

```text
$ whydunit npm

CONTACTS  stats.example.test                              PROVEN
  Cause     tiny-colours 2.1.1   (app > ui-kit > tiny-colours)
  And only when   CI is set
  Evidence  on its own: 5/5 runs    without it: 0/5 runs
  Secret    the fake ~/.aws/credentials was found in what was sent

WRITES    ~/.bashrc                                       PROVEN
  Cause     either shell-helper or term-setup   (each does it alone)

CONTACTS  cdn.example.test                                INCONCLUSIVE
  Why       with only image-tool enabled, the install did not finish normally

Review:   tiny-colours, shell-helper, term-setup
1 behaviour has no proven cause, so no package is cleared of it.
```

This is an illustration. The README shows real output.

Three features make this different from a trace viewer:

1. **Cause sets, not suspects.** Finds one package, several that must cooperate, or several that each do it independently.
2. **Trigger discovery.** Finds conditions such as "only when CI is set".
3. **Secret influence.** Swaps one fake secret for another and checks whether the outgoing data changes.

## 3. How it works

1. **Fetch** packages with internet access and scripts disabled. No package code runs.
2. **Run** in a disposable container with no internet. A fake internet answers every DNS name and records requests.
3. **Observe** files, processes and connections with `strace`, and compare the disk before and after. The tracer runs as root and the install does not, so the evidence is out of its reach.
4. **Set aside the noise floor**, meaning whatever happens with every factor turned off. Anything reportable in it is shown as inconclusive, never hidden. If nothing reportable happened with everything on, this step [is skipped](fewer-runs.md).
5. **Search** by turning factors off and on until a minimal cause remains (delta debugging). Then, for each member of that cause, remove only that member and search again if the behaviour is still there. This finds alternatives that share a member.
6. **Confirm** using fresh runs that were not used in the search.
7. **Report**, with every claim linked to its runs.

A *factor* is anything we can switch: a package's scripts, an environment variable, the date, the username, or later a module.

### Checked with a prototype (2026-12-23)

Tested with Docker 29.9.3 and `node:24-bookworm-slim` (npm 11.21.3):

| Question | Result |
|---|---|
| Does `strace` work as a non-root user with all capabilities dropped? | Yes, but the traced code could then edit its own trace, so the tracer is now a separate user |
| Can a container with only loopback networking reach the fake server? | Yes; hostname and request body were recorded |
| Is direct internet access blocked? | Yes, `ENETUNREACH` |
| Does Docker's default DNS file work here? | **No.** `/etc/resolv.conf` must be overridden with `nameserver 127.0.0.1` |

HTTPS interception now works. Tracing is slow on very large installs; see the phase 1 results.

## 4. Rules for honest verdicts

| Verdict | Requirement |
|---|---|
| `PROVEN` | With `CI` set, with nothing changed, and with the date and username changed, separately: cause set alone: present 5/5. Each member removed from it: absent 5/5. All found causes removed from the full project: absent 5/5. Every absent run completed normally. |
| `INTERMITTENT` | Seen in some but not all of 5 baseline runs. No cause is named. |
| `INCONCLUSIVE` | Anything else, including when removing a package breaks the run. |

- 5/5 against 0/5 has a one-sided Fisher exact probability of 1/252, about 0.4%, for a single comparison. It supports the claim; it is not certainty.
- "PROVEN" means proven *under the tested conditions*. The report states those conditions.
- Whydunit never says "malicious" or "safe". It reports behaviour and cause.
- Secret influence is `INFLUENCES`, `NOT OBSERVED` or `INCONCLUSIVE`. Random payloads are inconclusive unless a fake secret itself is found, once being enough because the secrets are random. If several causes contact one host, each is tested on its own.
- If the data changes but holds no recognisable secret, such as when it is hashed or cut short, each secret is swapped alone, 5 runs each beside 5 unchanged runs. The report names those that are enough by themselves. This is tried in the first surroundings and set of packages where a change was seen, so there may be others.

## 5. Known limits

- Programs can detect tracing or a fake network and behave differently.
- A second-stage download is only supplied with `--allow-downloads`, and [a replay can hide things](replayed-downloads.md). The report lists each doubt.
- Programs that pin certificates reveal their destination but not their content.
- Containers share a kernel, so this is not a safe place for live malware. Demos use harmless planted examples.
- There may be more causes than the search finds. The report says "at least these causes".
- npm itself reads `~/.npmrc`. That is left out, and only reads by an install script are reported.
- A package can make another look like its partner by acting only when it sees the other's effects. The experiments cannot tell that from real cooperation, so the report says so.
- Linux behaviour only. A package may act differently on Windows.
- Only two dates and two usernames are tried. See [what is still missed](date-and-username.md#what-is-still-missed).

## 6. What is and isn't new

The underlying ideas are established. LDX (ASPLOS 2016) changed an input and compared executions to infer causality. Delta debugging is decades old. Runprint already describes a runtime-behaviour lockfile. We cite them openly.

What I did not find is a developer tool that applies controlled experiments to package installs and reports cooperating causes, triggers and secret influence together. The lasting advantage is the **public benchmark**: cases with known answers, and published accuracy including failures.

## 7. Technology

| Part | Choice | Why |
|---|---|---|
| Engine and CLI | Rust | Strong types for verdict logic; one binary |
| Isolation | Docker CLI | Already installed; easy reset |
| Observation | `strace -ff` | Works without admin; no kernel code. eBPF only if speed demands it |
| Fake internet | Small Node server | Already in the image |
| Evidence | JSON files | Diffable and readable by the web viewer |
| Viewer | Plain JavaScript, static site | Zero-install demo with no build step |

No AI is needed to produce any verdict. No accounts, telemetry or cloud service.

## 8. Roadmap and gates

Each phase gets its own detailed plan once the previous gate passes.

| Phase | Build | Gate to continue |
|---|---|---|
| **0. Proof** | Engine and 13 planted scenarios | At least 9/10 planted correct, 0 false accusations, 3/3 clean cases silent |
| **1. Real projects** | `whydunit npm`, fetch step, HTTPS, native builds, receipt, run cache | Completes on 10 popular real projects; every reported cause checked by hand |
| **2. Depth** | Automatic triggers (date, username, hostname), module replacement to test code at import and test time, more fake secrets | Finds 8/10 hidden triggers with 0 false accusations |
| **3. Demo** | Static evidence viewer: watch 40 packages shrink to 1, with each experiment replayable | A developer new to the project can explain a finding without help |
| **4. Benchmark** | 50+ public cases, reproducible scores, PyPI and MCP server adapters | A fresh clone reproduces the published score |
| **5. Launch** | Windows binary, GitHub Action, write-up | Clean-machine install works |

**Main demo:** one screen. Forty packages, one suspicious connection. Press *Find out why* and watch groups switch off until one remains, then watch the fake token change and the sent data change with it. It replays recorded runs, and says so.

**Stop rule:** if Phase 0 fails after one focused round of fixes, stop. Do not lower the bar or build the interface anyway.

## 9. Not building

Live agent monitoring, blocking or antivirus, a 3D graph, a Windows kernel collector, automatic malware labels, or a general trace viewer. Each adds work in areas where others already compete.
