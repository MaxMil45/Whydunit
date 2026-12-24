# Trying another date and username (2026-12-24)

The [last audit](adversarial-round-2.md) left a known gap. `CI` was the only condition that changed, so
a package that waited for a date, or for one person, was never seen to do anything.

## What is tried

Every project is now run in three surroundings instead of two:

| Surroundings | `CI` | Date | Username |
|---|---|---|---|
| Build server | set | today | `node` |
| Nothing changed | not set | today | `node` |
| Someone else, later | not set | five years ahead | `alex` |

The date and the username change **together**. If nothing differs, that one extra place has covered both.
If something does differ, the packages responsible are run again with only the date changed, and with
only the username changed. The report then says which one matters, or that both are needed.

Trying `CI`, the date and the username in every combination would take eight places instead of three.
Trying each on its own would take four.

- **Why five years?** A package that waits for a date usually acts from then on, so a later date
  catches more. Much further would pass 2038, when some older programs lose count of the time, and
  outlive the certificates of the fake internet.
- **Why `alex`?** Code that wants to avoid build servers and sandboxes avoids names like `runner`,
  `root` and `node`. An ordinary name is the least likely to be avoided.

## How it is done

- **Date:** a small library, [`clock.c`](../docker/clock.c), is loaded into every program in the
  container and moves the answer when it asks for the time. Measured durations and timers are left alone.
  The fake internet's clock moves too, so its replies and certificates agree. A test checks Node,
  Python, Perl and `date`, each started with an empty environment, and the date sent by the server.
- **Username:** the account itself is renamed, with its group and home folder, as well as `HOME`,
  `USER` and `LOGNAME`. Reports always write the home folder as `/home/node`, so that the same file
  has the same name whoever the user was.

If an install does not work with the changed date and username, the other surroundings are still tested.
The report says `NOT TESTED`, and `--fail-on-findings` counts that as a failure.

## Before and after

| Scenario | Before | After |
|---|---|---|
| `48`: steals a secret, but only from 2030 | Reported nothing | Named, only when the clock is five years ahead |
| `49`: steals a secret and edits `~/.bashrc`, but only for `alex` | Reported nothing | Named, only when the username is `alex` |
| `50`: one package needs both; another stops in 2030 | Missed the first, and gave no condition for the second | Both named, each with its own condition |
| `51`: sends the year and username, but always acts the same | Correct | Correct, with no condition |
| `52`: only reads the date and username | Correct | Correct, with nothing reported |

Scenarios `48` and `50` rely on 2030 being in the future, so they need a new date by then.

## What it costs

| Scenario | Experiments before | Experiments after |
|---|---|---|
| `52`, where nothing happens | 20 | 30 |
| `51`, one package that always acts | 82 | 115 |
| `50`, two packages with different conditions | 80 | 164 |

So most projects need about 40 to 50% more experiments, and take about that much longer. The extra runs to
tell the date from the username happen only when something differs. Once a cause is known in one place, it
is tried first in the next, which avoids searching a large project again from the start.

## What is still missed

A few dates and names can never show that a package is safe. These are all missed:

- **Other dates:** one particular day, a weekday or a time of day, unless it happens to be one of the two
  that were tried. Also anything that starts more than five years from now, or that has already stopped.
- **Other names:** anything meant for a username other than `node` and `alex`. Nobody can guess
  the name an attacker has in mind.
- **Other mixes:** a later date with `CI` set, or a later date but only for `node`. Something that acts
  later but avoids `alex` is missed as well.
- **Other conditions:** the computer's name, its language, time zone, address, or how much memory it has.
- **Programs that go around the clock:** those that ask the kernel directly, such as most Go programs, and
  others that do not use the system's C library. They still see today's date. So does code that looks at
  the time on a file it has just made.
- **Code that looks for the trick:** the library and the renamed account can both be noticed.

A leak that begins later, from a package that always contacts the same server, is found. The report says that the
secret was sent, but not that it depends on the date. The same was already true of `CI`.
