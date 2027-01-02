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


def escape(text):
    # One HTML block, even across blank lines. No raw mentions or Markdown links.
    escaped = html.escape(text, quote=False).translate(str.maketrans({c: f"&#{ord(c)};" for c in "\n\r@[]!:#\x60"}))
    if len(escaped) > 60000:
        escaped = escaped[:60000] + "… See the HTML report for more."
    return escaped


def diff_lines(result, diff):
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


def import_lines(imports):
    yield "\nWhen imported"
    if not imports["packages"]:
        yield "This project has no direct dependencies, so nothing was loaded."
        return
    imp_diff = imports.get("comparison")
    if imp_diff is not None:
        yield from diff_lines(imports, imp_diff)
    elif imports["findings"]:
        for finding in imports["findings"]:
            yield describe(finding["behaviour"])
            verdict = finding["verdict"]
            if "Proven" not in verdict:
                yield f"  {next(iter(verdict))}, no proven cause"
            else:
                for i, cause in enumerate(verdict["Proven"]["causes"]):
                    names = [f["Package"] for f in cause if isinstance(f, dict) and "Package" in f]
                    yield ("  Cause  " if not i else "  Or     ") + " and ".join(map(visible, names))
    else:
        yield "No reportable behaviour seen in packages that loaded normally."
    not_checked = imports.get("not_checked") or {}
    if not_checked:
        count = len(not_checked)
        noun, them = ("package", "it") if count == 1 else ("packages", "them")
        yield f"\nNot checked: {count} {noun} did not load normally, so finding nothing in {them} means nothing."
        for name in sorted(not_checked):
            yield f"  {visible(name)}: {visible(not_checked[name])}"


def changes(result):
    imports = result.get("imports")
    if imports:
        yield "When installed"
    yield from diff_lines(result, result["comparison"])
    if imports:
        yield from import_lines(imports)
    else:
        yield "Only the install was checked, not code that runs when a package is imported."


def has_active_findings(section):
    return bool(section["findings"]) or section["untested"] is not None or bool(section["unsettled"])


def has_active_diff(diff):
    return bool(diff["new"]) or diff["new_untested"] or bool(diff["new_unsettled"])


def read_tail(path, limit=60000):
    if not path.is_file():
        return ""
    with path.open("rb") as stream:
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(max(0, size - limit * 4))
        return stream.read().decode("utf-8", errors="replace")[-limit:]


def coverage_status(result):
    if result is None or result.get("error") is not None:
        return "failed", "failed"

    def incomplete(section):
        return section.get("untested") is not None or bool(section.get("unsettled"))

    install = "incomplete" if incomplete(result) else "finished"
    imports = result.get("imports")
    if imports is None:
        return install, "not-recorded"
    missed = len(imports.get("not_checked") or {})
    status = "incomplete" if missed or incomplete(imports) else "finished"
    return install, status


def coverage(result):
    install, status = coverage_status(result)
    imports = result.get("imports")
    if imports is None:
        return f"Install {install}, imports not recorded"
    missed = len(imports.get("not_checked") or {})
    targets = len(imports.get("packages") or [])
    return f"Install {install}, imports {status} ({targets} targeted, {missed} not checked)"


def summary(result, receipt, stderr=""):
    if result is None or result["error"] is not None:
        reason = ""
        if result is not None and result.get("error"):
            reason = str(result["error"])
        elif stderr.strip():
            reason = stderr.strip()
        elif receipt.strip():
            reason = receipt.strip()
        if reason:
            escaped = escape("\n".join(visible(line) for line in reason.splitlines()))
            return f"## Whydunit\n\nInvestigation incomplete.\n\n<pre><code>{escaped}</code></pre>\n\nSee the job log for details.\n", False
        return "## Whydunit\n\nInvestigation incomplete. See the job log for details.\n", False
    diff = result["comparison"]
    imports = result.get("imports")
    if diff is None:
        text = "\n".join(visible(line) for line in receipt.split("\n"))
        active = has_active_findings(result) or (bool(imports) and has_active_findings(imports))
    else:
        text = "\n".join(changes(result))
        imp_diff = imports.get("comparison") if imports else None
        active = has_active_diff(diff) or (imp_diff is not None and has_active_diff(imp_diff))
    text = coverage(result) + "\n\n" + text
    return f"## Whydunit\n\n<pre><code>{escape(text)}</code></pre>\n", active


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    result = None
    result_path = folder / "result.json"
    if sys.argv[2] in ("0", "1"):
        result = json.loads(result_path.read_text(encoding="utf-8"))
    elif result_path.is_file():
        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            result = None
        # The result was saved, but the run failed after it. It must not read as a finished check.
        if result is not None and result.get("error") is None:
            result = None
    receipt_path = folder / "receipt"
    if receipt_path.is_file():
        with receipt_path.open(encoding="utf-8") as receipt:
            receipt_text = receipt.read(60001)
    else:
        receipt_text = ""
    stderr_text = "" if result is not None and result.get("error") else read_tail(folder / "stderr")
    body, active = summary(result, receipt_text, stderr_text)
    (folder / "summary.md").write_text(body, encoding="utf-8")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as job:
        job.write(body)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as outputs:
        print(f"summary={folder}/summary.md", file=outputs)
        install, imports = coverage_status(result)
        print(f"install-status={install}", file=outputs)
        print(f"import-status={imports}", file=outputs)
        print(f"active={str(active).lower()}", file=outputs)
