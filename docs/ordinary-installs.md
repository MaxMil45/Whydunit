# What proof changes on 64 ordinary npm installs

**Requiring a cause removed one of 11 alarms** on the 50 projects where both
tests finished. That's 9.1%, with a wide 95% Wilson interval of 1.6% to 37.7%.
Most of these installers really did cause the behaviour. Proving who did it
doesn't tell us whether it was harmful.

A single trace flagged **25 of 64** projects (39.1%, 95% interval 28.1% to 51.3%).
**All 14 missing comparisons raised alarms** and attempted network contact.
Eleven installs failed offline and three investigations hit the time limit
(`better-sqlite3`, `re2`, `sqlite3`). None was unsupported or lacked a script.
Those 14 were left unresolved here. [Replaying downloads](replayed-downloads.md) has since
explained nine of the 11. The figures below are from the original run. Counting them as cleared would turn one known
reduction into 15.

## Same 50 projects, four alarm rules

| Flag a project when… | Projects | Rate | 95% Wilson interval |
|---|---:|---:|---:|
| One ordinary trace shows a reportable event | 11 | 22% | 12.8–35.2% |
| Whydunit reports any finding | 11 | 22% | 12.8–35.2% |
| At least one cause is proven | 10 | 20% | 11.2–33.0% |
| A proven contact shows secret influence | 0 | 0% | 0–7.1% |

The trace and Whydunit flagged the same 11 projects. Only the `prisma` project
lost its alarm at the proof step. Its contact and five writes were inconclusive.
The separate `@prisma/engines` project had a proven contact and five proven writes.

**Only four of the ten projects with a proven cause contacted a server.**
All four secret tests returned `NotObserved`, as did the unattributed Prisma contact. No
contact test was missing or inconclusive. The other six projects had only file
activity (four credential reads and two projects changing files outside a script's
own package). Requiring secret influence excludes these by definition. It would
also miss harmful behaviour that sends no secrets.

## Cost after fetching

Across the 50 pairs, single traces took **50 runs and 118 seconds** in total.
Full investigations took **2,002 runs and 1,450 seconds**, about 12.3 times
as long. Median times were 1.5 and 16.2 seconds respectively. The engine ran
1,500 baselines, seven searches, 345 confirmations and 150 secret experiments.
Even the 39 quiet projects needed 30 runs apiece. They [now need 15](fewer-runs.md).

Including failures and timeouts, the engine started 2,388 experiments in 2,289
seconds, plus 64 separate traces in 313 seconds. Summed project time with setup
was 48 minutes. The [eight parallel jobs](https://github.com/MaxMil45/Whydunit/actions/runs/51585062051)
finished in 10 minutes 25 seconds including builds.

## What this answers

These are hypothetical false alarms on **presumed harmless** third-party projects.
Whydunit reports behaviour, without a maliciousness verdict. The sample favours
popular installers, shares dependencies and loses many network users to offline
failures. The intervals describe sampling uncertainty under a binomial model.
They can't correct these biases. No malware was tested, so this says nothing about
recall or precision. The trace proxy, sample and environment differ from
[the Packj study](https://arxiv.org/html/2603.27549). Its numbers aren't a benchmark
for this comparison.

[Method and repeat instructions](installs/method.md) · [Exact versions](installs/packages.txt) ·
[All 64 records](installs/results.jsonl) · [Recalculate](installs/summarize.py)
