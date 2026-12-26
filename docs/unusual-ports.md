# Unusual ports (2026-12-26)

Could a package hide a stolen secret by sending it to a port other than 80 or 443? Small planted packages
asked this inside the sealed network, with a made-up secret and made-up names. Nothing left the container.

## What was found

| Scenario | Contact seen | Right package blamed | What was sent: before | What was sent: now |
|---|---|---|---|---|
| `59`: sends the fake `NPM_TOKEN` to port 8000 | Yes | Yes | **Could not tell** | Fake `NPM_TOKEN` found |
| `60`: the same on port 80, to compare | Yes | Yes | Fake `NPM_TOKEN` found | Fake `NPM_TOKEN` found |
| `61`: sends a harmless message to port 8000 | Yes | Yes | **Could not tell** | Swapping the secrets changed nothing |

So the contact and its cause were never missed, and nobody was wrongly accused. The value was: the fake
internet had no server on port 8000, so the connection was refused before anything was sent.

Three more cases were added after the fix was written, and it was not adjusted to them:

| Scenario | Result |
|---|---|
| `62`: the secret in a header, over HTTPS on port 9443 | Fake `NPM_TOKEN` found |
| `63`: the secret over a raw connection to port 4444 | Fake `NPM_TOKEN` found |
| `64`: HTTPS on port 8443 that refuses the fake certificate | Only the contact seen, and the report says so |

All 64 planted cases were then right, with no false accusations. That is a regression test on cases written
by the author, not a measure of how many real attacks would be caught.

## How it works now

A firewall rule inside the sealed network moves traffic for every other port to one server, which tells
HTTP, HTTPS and raw data apart by how they begin. It applies only to the addresses given to looked-up names.
Ports 53, 80 and 443 work as before, and so do servers that a script starts on `localhost`.

If a client sends nothing for five seconds, the connection is closed, so that waiting for a server to speak
does not hold up the install.

When nothing that was sent could be read, the report says so and does not guess:

```text
  Secret    could not tell whether the fake secrets affect what was sent
            Only the contact was seen. Nothing that was sent there could be read
```

## What is still missed

- **Only the install is seen.** What a package does later, when your code runs it, is not.
- UDP is noticed but not read. So is raw data sent to port 53, 80 or 443.
- A number typed in place of a name, such as `203.0.113.5:8000`, shows the contact only.
- A client that needs a real reply before it sends the secret, such as one for mail or a database, never
  gets one. The report then says that it could not tell.
- Where the firewall rule cannot be set up, other ports are noticed but not read, as before.
