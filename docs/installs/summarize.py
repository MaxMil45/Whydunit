"""Check coverage and reproduce the tables from the compact per-project records."""
from collections import Counter
import json
from math import sqrt
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).parent


def interval(k, n):
    if not n:
        return "n/a"
    z = 1.959964
    center = k + z * z / 2
    radius = z * sqrt(k * (n - k) / n + z * z / 4)
    scale = n + z * z
    return f"{k}/{n} ({k/n:.1%}, 95% CI {max(0, center-radius)/scale:.1%} to {min(scale, center+radius)/scale:.1%})"


def load(files):
    rows = [json.loads(line) for path in files for line in path.read_text().splitlines()]
    rows.sort(key=lambda row: row["index"])
    expected = list(enumerate((HERE / "packages.txt").read_text().splitlines()))
    observed = [(row["index"], row["name"] + " " + row["version"]) for row in rows]
    if expected != observed:
        raise ValueError("Missing, duplicated or changed project")
    for row in rows:
        if row["status"] == "paired":
            # A silent project skips the 15 runs with every package switched off.
            baselines = {30} if row["findings"] else {15, 30}
            if not row["trace_complete"] or row["exit"] != 0 or row["runs"]["Baseline"] not in baselines:
                raise ValueError(f"Invalid pair for {row['name']}")
            verdicts = row["findings"].get("contact", {})
            for verdict in ("proven", "intermittent", "inconclusive"):
                counted = sum(count for key, count in row["contacts"].items()
                              if key.split("/")[0] == verdict)
                if counted != verdicts.get(verdict, 0):
                    raise ValueError(f"Missing contact outcome for {row['name']}")
    return rows


def summarize(rows):
    print("Projects", len(rows), Counter(r["status"] for r in rows))
    traced = [r for r in rows if "trace" in r]
    print("Trace signals including failures", interval(sum(bool(r["trace"]) for r in traced), len(traced)))
    print("Trace signals outside pairs", Counter(r["status"] for r in traced
                                                 if r["status"] != "paired" and r["trace"]))
    paired = [r for r in rows if r["status"] == "paired"]
    alarms = {
        "Trace": {r["name"] for r in paired if r["trace"]},
        "Seen": {r["name"] for r in paired if r["findings"]},
        "Proven": {r["name"] for r in paired if any("proven" in counts for counts in r["findings"].values())},
        "Secret": {r["name"] for r in paired if "proven/influences" in r["contacts"]},
    }
    previous = alarms["Trace"]
    for label, hits in alarms.items():
        print(label, interval(len(hits), len(paired)), sorted(hits))
        if label != "Trace":
            print("  Lost vs trace", interval(len(alarms["Trace"] - hits), len(alarms["Trace"])),
                  "gained", len(hits - alarms["Trace"]), "lost vs previous", len(previous - hits))
        previous = hits
    print("Projects by contact outcome (can overlap)", Counter(key for r in paired for key in r["contacts"]))
    print("Projects with secret experiments", sum("Secret" in r["runs"] for r in paired))
    print("Project wall time including setup, failures and both methods (s)",
          sum(r["total_ms"] for r in rows) / 1000)
    for label, group in (("All recorded", rows), ("Paired", paired)):
        stages = Counter()
        for row in group:
            stages.update(row.get("runs", {}))
        counts = [sum(r["runs"].values()) for r in group if "runs" in r]
        if counts:
            print(label, "engine experiments", sum(counts), "median", median(counts), stages)
        for field in ("setup_ms", "fetch_ms", "trace_ms", "engine_ms"):
            seconds = [r[field] / 1000 for r in group if field in r]
            if seconds:
                print(label, field[:-3], "n", len(seconds), "seconds", round(sum(seconds), 3),
                      "median", median(seconds), "max", max(seconds))


if __name__ == "__main__":
    summarize(load([Path(p) for p in sys.argv[1:]] or [HERE / "results.jsonl"]))
