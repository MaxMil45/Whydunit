"""Write one bounded Markdown summary for the job and the optional PR comment."""

import html
import json
import os
import sys
from pathlib import Path


def visible(value):
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in value)


def key(behaviour):
    return next(iter(behaviour.items()))


def describe(behaviour):
    kind, target = key(behaviour)
    return f"{kind}  {visible(target)}"


def changes(result):
    diff = result["comparison"]
    changed = diff["changed"]
    changed_keys = {key(b) for b in changed}
    new = [b for b in diff["new"] if key(b) not in changed_keys]
    gone = diff["gone"]
    yield f"{len(new)} new, {len(changed)} changed, {len(gone)} gone"
    if result["untested"] is not None:
        label = "New gap" if diff["new_untested"] else "Still untested"
        yield f"{label}  {visible(result['untested'])}"
    for doubt in result["unsettled"]:
        label = "New doubt" if doubt in diff["new_unsettled"] else "Still unresolved"
        yield f"{label}  {visible(doubt)}"
    versions = {p["location"]: p["version"] for p in result["packages"]}
    before = diff["previous_versions"]
    findings = {key(f["behaviour"]): f["verdict"] for f in result["findings"]}

    def sent_secret(behaviour):
        host = behaviour.get("Connect")
        return bool(host) and "Influences" in result["influence"].get(host, {})

    for label, group in [("New", new), ("Changed", changed), ("Gone", gone)]:
        if not group:
            continue
        yield f"\n{label}"
        for behaviour in sorted(group, key=lambda b: label != "Gone" and not sent_secret(b)):
            yield describe(behaviour)
            if label == "Gone":
                continue
            if sent_secret(behaviour):
                yield "  Fake secrets affected what was sent."
            verdict = findings[key(behaviour)]
            if "Proven" not in verdict:
                yield f"  {next(iter(verdict))}, no proven cause"
                continue
            seen = set()
            for i, cause in enumerate(verdict["Proven"]["causes"]):
                names = [f["Package"] for f in cause if isinstance(f, dict) and "Package" in f]
                yield ("  Cause  " if not i else "  Or     ") + " and ".join(map(visible, names))
                for path in names:
                    if path in before and path not in seen:
                        seen.add(path)
                        yield f"    {visible(path)} changed at the same time ({visible(before[path])} → {visible(versions[path])})"
    yield f"\n{len(diff['unchanged'])} unchanged. See the HTML report for conditions and evidence."
    if not result.get("imports"):
        yield "Only the install was checked, not code that runs when a package is imported."


def summary(result, receipt):
    if result is None or result["error"] is not None:
        return "## Whydunit\n\nInvestigation incomplete. See the job log for details.\n", False
    diff = result["comparison"]
    if diff is None:
        text = "\n".join(visible(line) for line in receipt.split("\n"))
        active = bool(result["findings"]) or result["untested"] is not None or bool(result["unsettled"])
    else:
        text = "\n".join(changes(result))
        active = bool(diff["new"]) or diff["new_untested"] or bool(diff["new_unsettled"])
    # One HTML block, even across blank lines. No raw mentions or Markdown links.
    escaped = html.escape(text, quote=False).translate(str.maketrans({c: f"&#{ord(c)};" for c in "\n\r@[]!:#\x60"}))
    if len(escaped) > 60000:
        escaped = escaped[:60000] + "… See the HTML report for more."
    return f"## Whydunit\n\n<pre><code>{escaped}</code></pre>\n", active


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    result = None
    if sys.argv[2] in ("0", "1"):
        result = json.loads((folder / "result.json").read_text(encoding="utf-8"))
    with (folder / "receipt").open(encoding="utf-8") as receipt:
        body, active = summary(result, receipt.read(60001))
    (folder / "summary.md").write_text(body, encoding="utf-8")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as job:
        job.write(body)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as outputs:
        print(f"summary={folder}/summary.md", file=outputs)
        print(f"active={str(active).lower()}", file=outputs)
