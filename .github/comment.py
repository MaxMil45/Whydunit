"""Update only the comment left by this action's GitHub Actions bot."""

import json
import os
import subprocess
from pathlib import Path

MARKER = "<!-- whydunit:install-summary -->"
AUTHOR = "github-actions[bot]"


def request(method, path, body=None):
    args = ["gh", "api", "--method", method, path]
    if method == "GET":
        args.extend(["--paginate", "--slurp"])
    else:
        args.extend(["--input", "-", "--silent"])
    data = json.dumps({"body": body}).encode() if body is not None else None
    response = subprocess.run(args, input=data, capture_output=True, check=True)
    if method == "GET":
        return json.loads(response.stdout)


def update(api, repo, number, summary, active):
    base = f"repos/{repo}/issues"
    path = f"{base}/{int(number)}/comments"
    body = MARKER + "\n" + summary
    for page in api("GET", path + "?per_page=100"):
        for item in page:
            if (item.get("user") or {}).get("login") == AUTHOR and (item["body"] or "").startswith(MARKER):
                if item["body"] != body:
                    api("PATCH", f"{base}/comments/{int(item['id'])}", body)
                return
    if active:
        api("POST", path, body)


def main():
    env = os.environ
    try:
        if not env.get("GH_TOKEN"):
            raise ValueError("No GitHub token")
        update(request, env["GITHUB_REPOSITORY"], env["PR_NUMBER"],
               Path(env["SUMMARY"]).read_text(encoding="utf-8"), env["ACTIVE"] == "true")
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError):
        print("::warning::Could not update the Whydunit comment. Check pull-requests: write. Fork PR tokens are read-only.")


if __name__ == "__main__":
    main()
