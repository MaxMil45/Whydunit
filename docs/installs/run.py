"""Run one shard on an ephemeral Linux Actions runner. Only Whydunit runs hooks."""
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = Path(__file__).parent
BINARY = "./target/release/examples/installs"


def screen(lock):
    versions = set()
    for path, entry in lock["packages"].items():
        if not path:
            continue
        if not entry.get("resolved", "").startswith("https://registry.npmjs.org/") or not entry.get("integrity"):
            return "unsupported source"
        name = entry.get("name", path.rsplit("node_modules/", 1)[-1])
        versions.add((name, entry["version"]))

    queries = [{"package": {"name": n, "ecosystem": "npm"}, "version": v}
               for n, v in sorted(versions)]
    for offset in range(0, len(queries), 500):
        batch = queries[offset:offset + 500]
        data = json.dumps({"queries": batch}).encode()
        request = urllib.request.Request("https://api.osv.dev/v1/querybatch", data,
                                         {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=15) as response:
            results = json.load(response)["results"]
        if len(results) != len(batch):
            return "screen failed"
        for item, result in zip(batch, results):
            if any(v["id"].startswith("MAL-") for v in result.get("vulns", [])):
                return "OSV malware alert on " + item["package"]["name"] + "@" + item["version"]
    return None


def prepare(folder, name, version, row):
    (folder / "package.json").write_text(json.dumps({
        "private": True, "dependencies": {name: version}
    }))
    proc = subprocess.run([
        "npm", "install", "--package-lock-only", "--ignore-scripts", "--no-fund",
        "--no-audit", "--before=2025-03-01T00:00:00Z", "--fetch-retries=1"
    ], cwd=folder, capture_output=True, timeout=50)
    if proc.returncode:
        return "resolution failed"
    raw = (folder / "package-lock.json").read_bytes()
    row["lock_sha256"] = hashlib.sha256(raw).hexdigest()
    return screen(json.loads(raw))


def measure(folder, row):
    started = time.monotonic()
    try:
        signal.alarm(60)
        problem = prepare(folder, row["name"], row["version"], row)
    except (TimeoutError, subprocess.TimeoutExpired):
        problem = "setup timeout"
    except (OSError, ValueError, KeyError):
        problem = "screen failed"
    finally:
        signal.alarm(0)
        row["setup_ms"] = round(1000 * (time.monotonic() - started))
    if problem:
        row["status"] = problem
        return

    with subprocess.Popen([BINARY, folder], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True) as proc:
        try:
            out, _ = proc.communicate(timeout=270)
            status = None
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGINT)
            try:
                out, _ = proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, _ = proc.communicate()
            status = "timeout"
    for line in out.splitlines():
        row.update(json.loads(line))
    if status or proc.returncode or "status" not in row:
        row["status"] = status or "fetch or runner failure"


def expired(*_):
    raise TimeoutError()


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, expired)
    shard = int(sys.argv[1])
    subprocess.run([BINARY], check=True)
    with Path(f"part-{shard}.jsonl").open("w") as output:
        for index, line in enumerate((HERE / "packages.txt").read_text().splitlines()):
            if index % 8 != shard:
                continue
            name, version = line.split()
            print(index, name, version, flush=True)
            row = {"index": index, "name": name, "version": version}
            start = time.monotonic()
            with tempfile.TemporaryDirectory() as tmp:
                measure(Path(tmp), row)
            row["total_ms"] = round(1000 * (time.monotonic() - start))
            print(json.dumps(row, separators=(",", ":")), file=output, flush=True)
