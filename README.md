# Whydunit

**Other tools show what your software did. Whydunit proves what made it do it.**

**[Watch the demo](https://maxmil45.github.io/Whydunit/)**: 40 packages narrow to the one that sent a secret away.

Some npm packages run code on your computer when you install them. Whydunit reinstalls your
project many times in sealed containers, switching packages on and off, until it can show which
one causes each behaviour. It then swaps one fake secret for another to see whether what gets
sent changes.

This is real output from a project with six packages that run install scripts:

```text
CONTACTS  opencollective.com                            PROVEN
  Cause     @nestjs/core 11.0.10
  Only when CI is not set
  Evidence  present 5/5 runs with this alone, 0/5 without it
  Secret    changing the fake token changed nothing that was sent
```

That one is a harmless funding message, but it only runs away from build servers, so a check
made only in CI would miss it.

## Try it

You need [Docker](https://www.docker.com/) and [Rust](https://rustup.rs/).

```sh
docker build -t whydunit-runner:2 docker
cargo run --release -- npm path/to/your/project
```

The project needs a `package-lock.json`. Only that file and `package.json` are copied into the
container. Your source code, `.env` and `.npmrc` are not.

| Option | Effect |
|---|---|
| `--allow-downloads` | Fetches the public files an install asks for once, then replays them offline |
| `--json <file>` | Saves the full result |

## How it works

1. **Fetch** the packages with scripts disabled, so none of their code runs.
2. **Run** the install scripts in a container with no internet. A fake internet answers every
   name and records each request, including HTTPS.
3. **Watch** files, processes and connections with `strace`.
4. **Search** for the smallest set of packages and conditions that still shows a behaviour,
   using delta debugging.
5. **Confirm** with fresh runs: present 5 out of 5 times with the cause, and 0 out of 5 without.
   Anything less is reported as inconclusive, with no package named.

## Does it get the right answer?

`cargo run --release -- gate` runs small projects with known, harmless planted behaviours and
scores the answers. It covers packages that only act together, packages that each do the same
thing, innocent bystanders, and installs that break when a package is removed.

The [first attempt failed](docs/phase-0-results.md) with three false accusations. Later,
[six scenarios written to break it](docs/adversarial-round-1.md) found four more faults. All 25
scenarios now get the right answer. The
[results on real projects](docs/phase-1-results.md) are recorded too. The author wrote both the
engine and the planted cases, so treat the scores as a regression test, not independent proof.

## Limits

- **It never says a package is safe.** It reports what happened under the conditions it tested.
- Linux behaviour only. A package may act differently on Windows or macOS.
- `CI` is the only condition it varies so far.
- Code can detect that it is being watched and behave itself.
- Containers are not a safe place for live malware. Do not use it for that.
- Private registries and local `file:` packages are not supported.
- Large installs are slow. Cypress took about 41 minutes.

## What came before

The ideas are not new. Delta debugging is decades old, and
[LDX](https://www.cs.purdue.edu/homes/dxu/pubs/ASPLOS16.pdf) (2016) inferred causes by changing an
input and comparing executions. Whydunit applies them to package installs. The
[design document](docs/design.md) explains the choices.

## Licence

[MIT](LICENSE)
