import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from comment import AUTHOR, MARKER, main, update
from summary import coverage_status, summary


class ActionTests(unittest.TestCase):
    def test_coverage_outputs(self):
        self.assertEqual(coverage_status({}), ("finished", "not-recorded"))
        self.assertEqual(coverage_status({"untested": [], "imports": {}}), ("incomplete", "finished"))
        for imports in ({"not_checked": ["x"]}, {"unsettled": ["y"]}):
            self.assertEqual(coverage_status({"imports": imports}), ("finished", "incomplete"))

    def test_older_report_without_coverage_fields_stays_explicit(self):
        old_report = {
            "error": None,
            "untested": None,
            "unsettled": [],
            "influence": {},
            "packages": [{"location": "demo", "version": "1.0.0"}],
            "findings": [],
            "comparison": {
                "new": [], "changed": [], "gone": [], "unchanged": [],
                "previous_versions": {}, "new_untested": False, "new_unsettled": [],
            },
        }
        body, active = summary(old_report, "")
        self.assertFalse(active)
        self.assertIn("Install finished, imports not recorded", body)
        self.assertIn("Only the install was checked", body)
        self.assertEqual(coverage_status(old_report), ("finished", "not-recorded"))

        # Missing import checks must mark imports incomplete even with zero findings.
        with_gap = dict(old_report, imports={
            "packages": [{"location": "demo", "version": "1.0.0"}],
            "not_checked": {"demo": "ImportError: missing native lib"},
            "findings": [],
            "influence": {},
            "untested": None,
            "unsettled": [],
        })
        gap_body, gap_active = summary(with_gap, "")
        self.assertFalse(gap_active)
        self.assertEqual(coverage_status(with_gap), ("finished", "incomplete"))
        self.assertIn("1 targeted, 1 not checked", gap_body)
        self.assertIn("means nothing", gap_body)

    def test_diff_and_hostile_strings(self):
        attack = "</code></pre>\n\n@team ![x](https://bad) <img> &#64;name \x60\x60\x60 \u202e"
        new = {"Connect": attack}
        changed = {"Read": "file"}
        verdict = {"Proven": {"causes": [[{"Package": attack}, "Later"], [{"Package": "other"}]]}}
        result = {
            "error": None, "untested": None, "unsettled": [], "influence": {attack: {"Influences": {"found": []}}},
            "packages": [{"location": attack, "version": "2"}, {"location": "other", "version": "3"}],
            "findings": [{"behaviour": b, "verdict": verdict} for b in [new, changed]],
            "comparison": {"new": [new, changed], "changed": [changed], "gone": [{"Probe": attack}],
                           "unchanged": [], "previous_versions": {attack: "1", "unrelated": "4"}, "new_untested": False, "new_unsettled": []}
        }
        body, active = summary(result, "")
        self.assertTrue(active)
        self.assertIn("1 new, 1 changed, 1 gone", body)
        self.assertIn("Only the install was checked", body)
        self.assertEqual(body.count("changed at the same time (1 → 2)"), 2)
        self.assertIn("Fake secrets affected", body)
        self.assertNotIn("unrelated", body)
        result["comparison"] = None
        for text in (body, summary(result, attack)[0]):
            self.assertEqual(text.count("</pre>"), 1)
            for token in ("@team", "![", "https:", "<img>", "&#64;name", "\u202e", "\x60\x60\x60"):
                self.assertNotIn(token, text)
        self.assertNotIn("\u202e", body)
        self.assertIn("@team", html.unescape(body))
        self.assertIn("npm 'my app' & \"b\"", html.unescape(summary(result, "npm 'my app' & \"b\"")[0]))
        self.assertLess(len(summary(result, "&" * 90000)[0]), 65535)

    def test_a_secret_without_a_proven_cause_comes_first(self):
        proven = {"Proven": {"causes": [[{"Package": "a"}]]}}
        unproven = {"Inconclusive": {"reason": "it varies"}}
        quiet, leak = {"Connect": "quiet.test"}, {"Connect": "leak.test"}
        result = {
            "error": None, "untested": None, "unsettled": [],
            "influence": {"quiet.test": "NotObserved", "leak.test": {"Influences": {"found": ["NPM_TOKEN"]}}},
            "packages": [{"location": "a", "version": "2"}],
            "findings": [{"behaviour": quiet, "verdict": proven}, {"behaviour": leak, "verdict": unproven}],
            "comparison": {"new": [quiet, leak], "changed": [], "gone": [], "unchanged": [],
                           "previous_versions": {}, "new_untested": False, "new_unsettled": []}
        }
        body, _ = summary(result, "")
        self.assertIn("Fake secrets affected", body)
        self.assertIn("no proven cause", body)
        self.assertLess(body.index("leak.test"), body.index("quiet.test"))

    def test_no_new_findings_only_updates_an_existing_comment(self):
        api = Mock(return_value=[[]])
        update(api, "owner/repo", "3", "quiet", False)
        api.assert_called_once_with("GET", "repos/owner/repo/issues/3/comments?per_page=100")
        fake = {"id": 4, "user": {"login": "someone"}, "body": MARKER}
        other = {"id": 5, "user": {"login": AUTHOR}, "body": "other"}
        api.return_value = [[fake, other]]
        update(api, "owner/repo", "3", "first", True)
        api.assert_called_with("POST", "repos/owner/repo/issues/3/comments", MARKER + "\nfirst")
        api.return_value.append([dict(other, id=6, body=MARKER + "\nfirst")])
        update(api, "owner/repo", "3", "quiet", False)
        api.assert_called_with("PATCH", "repos/owner/repo/issues/comments/6", MARKER + "\nquiet")

    def test_failed_lookup_does_not_attempt_to_create(self):
        env = {"GITHUB_REPOSITORY": "owner/repo", "PR_NUMBER": "7", "SUMMARY": __file__, "ACTIVE": "true", "GH_TOKEN": "stub-token"}
        with patch.dict(os.environ, env), patch("builtins.print") as warning, \
                patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "gh")) as stub:
            main()
            self.assertEqual(stub.call_count, 1)
            self.assertNotIn("stub-token", str(stub.call_args))
            self.assertIn("::warning::", warning.call_args.args[0])
            self.assertIn("pull-requests: write", warning.call_args.args[0])

    def test_imports_in_summary_and_active_flag(self):
        attack = "</code></pre>\n@team ![x](https://bad) <img> \u202e\x1b[31m"
        finding = {"behaviour": {"Connect": attack}, "verdict": {"Proven": {"causes": [[{"Package": attack}]]}}}
        result = {
            "error": None, "untested": None, "unsettled": [], "influence": {},
            "packages": [{"location": "tool", "version": "1"}],
            "findings": [],
            "comparison": {"new": [], "changed": [], "gone": [], "unchanged": [],
                           "previous_versions": {}, "new_untested": False, "new_unsettled": []},
            "imports": {
                "packages": [{"location": attack, "version": "2"}],
                "not_checked": {attack: f"failed {attack}"},
                "findings": [finding],
                "influence": {attack: {"Influences": {"found": ["NPM_TOKEN"]}}},
                "untested": None,
                "unsettled": [],
                "comparison": {"new": [{"Connect": attack}], "changed": [], "gone": [], "unchanged": [],
                               "previous_versions": {attack: "1"}, "new_untested": False, "new_unsettled": []},
            },
        }
        body, active = summary(result, "")
        self.assertTrue(active)
        self.assertIn("When installed", body)
        self.assertIn("When imported", body)
        self.assertIn("Install finished, imports incomplete (1 targeted, 1 not checked)", body)
        self.assertIn("Not checked: 1 package did not load normally", html.unescape(body))
        self.assertIn("Fake secrets affected", body)
        self.assertNotIn("Only the install was checked", body)
        self.assertEqual(body.count("</pre>"), 1)
        for token in ("@team", "![", "https:", "<img>", "\u202e", "\x1b"):
            self.assertNotIn(token, body)

        # No baseline: active must still be True when only imports have findings.
        result["comparison"] = None
        result["imports"]["comparison"] = None
        _, active = summary(result, "WHEN IMPORTED")
        self.assertTrue(active)
        result["imports"]["findings"] = []
        _, active = summary(result, "WHEN IMPORTED")
        self.assertFalse(active)

    def test_failed_summary_shows_known_reason_safely(self):
        attack = "</pre>\n@team ![x](https://bad) <script>\u202e\x1b[31m"
        body, active = summary({"error": f"Docker is not running {attack}"}, "")
        self.assertFalse(active)
        self.assertIn("Docker is not running", body)
        self.assertEqual(body.count("</pre>"), 1)
        for token in ("@team", "![", "https:", "<script>", "\u202e", "\x1b"):
            self.assertNotIn(token, body)

        body, active = summary(None, "", f"nope does not exist {attack}")
        self.assertFalse(active)
        self.assertIn("nope does not exist", body)
        self.assertNotIn("<script>", body)

        body, active = summary(None, "", "")
        self.assertFalse(active)
        self.assertEqual(body, "## Whydunit\n\nInvestigation incomplete. See the job log for details.\n")

        # Run summary.py as CI does on exit code 2, verifying result.json error is read.
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "result.json").write_text(json.dumps({"error": "missing lockfile"}), encoding="utf-8")
            (folder / "receipt").write_text("", encoding="utf-8")
            job_summary = folder / "job.md"
            gh_output = folder / "out"
            env = dict(os.environ, GITHUB_STEP_SUMMARY=str(job_summary), GITHUB_OUTPUT=str(gh_output))
            script = Path(__file__).with_name("summary.py")
            subprocess.run([sys.executable, str(script), str(folder), "2"], check=True, env=env)
            written = job_summary.read_text(encoding="utf-8")
            self.assertIn("missing lockfile", written)
            output = gh_output.read_text(encoding="utf-8")
            self.assertIn("active=false", output)
            self.assertIn("install-status=failed", output)
            self.assertIn("import-status=failed", output)

            # A failure after a clean result was saved is still a failure.
            (folder / "result.json").write_text(json.dumps({"error": None}), encoding="utf-8")
            (folder / "stderr").write_text("could not write report.html", encoding="utf-8")
            job_summary.write_text("", encoding="utf-8")
            subprocess.run([sys.executable, str(script), str(folder), "2"], check=True, env=env)
            late = html.unescape(job_summary.read_text(encoding="utf-8"))
            self.assertIn("Investigation incomplete", late)
            self.assertIn("could not write report.html", late)

            # When result.json does not exist on exit 2, stderr gives the reason.
            (folder / "result.json").unlink()
            (folder / "stderr").write_text("Unknown option: --nope", encoding="utf-8")
            job_summary.write_text("", encoding="utf-8")
            subprocess.run([sys.executable, str(script), str(folder), "2"], check=True, env=env)
            self.assertIn("Unknown option: --nope", html.unescape(job_summary.read_text(encoding="utf-8")))

            # Missing receipt file (for example when input check or build fails) must not crash.
            (folder / "receipt").unlink()
            (folder / "stderr").write_text("error[E0425]: build broke", encoding="utf-8")
            job_summary.write_text("", encoding="utf-8")
            gh_output.write_text("", encoding="utf-8")
            subprocess.run([sys.executable, str(script), str(folder), "101"], check=True, env=env)
            self.assertIn("error[E0425]: build broke", html.unescape(job_summary.read_text(encoding="utf-8")))
            output = gh_output.read_text(encoding="utf-8")
            self.assertIn("active=false", output)
            self.assertIn("install-status=failed", output)
            self.assertIn("import-status=failed", output)
            self.assertIn("summary=", output)

    def test_action_check_imports_input(self):
        action_path = Path(__file__).resolve().parent.parent / "action.yml"
        text = action_path.read_text(encoding="utf-8")
        match = re.search(
            r"  check-imports:\s+description: [^\n]+\s+default: '([^']+)'",
            text,
        )
        self.assertIsNotNone(match)
        default_value = match.group(1)
        self.assertEqual(default_value, "false")
        self.assertIn("CHECK_IMPORTS: ${{ inputs.check-imports }}", text)
        helper_match = re.search(r"(fail_with_summary\(\) \{.*?\n        \})", text, re.DOTALL)
        self.assertIsNotNone(helper_match)
        helper = helper_match.group(1)
        checks_match = re.search(r'(if \[\[ -z "\$FOLDER".*?)        # Build from the action directory', text, re.DOTALL)
        self.assertIsNotNone(checks_match)
        checks = checks_match.group(1)
        build_match = re.search(r"(# Build from the action directory.*?rm -f \"\$out/stderr\")", text, re.DOTALL)
        self.assertIsNotNone(build_match)
        build_block = build_match.group(1)

        candidates = [
            shutil.which("bash"),
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
        ]
        bash = None
        for candidate in candidates:
            if candidate and Path(candidate).is_file():
                probe = subprocess.run([candidate, "-c", "true"], capture_output=True)
                if probe.returncode == 0:
                    bash = candidate
                    break
        if bash is None:
            return
        # On Windows, prefer Git Bash when system32/bash.exe is a WSL launcher without Python.
        if Path(r"C:\Program Files\Git\bin\bash.exe").is_file():
            bash = r"C:\Program Files\Git\bin\bash.exe"
        repo = action_path.parent.as_posix()
        py = Path(sys.executable).as_posix()
        for value, expected_code, expects_flag in [
            (default_value, 0, False),
            ("false", 0, False),
            ("true", 0, True),
            ("", 2, False),
            ("yes", 2, False),
            ("1", 2, False),
            ("--bad", 2, False),
        ]:
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "out"
                out.mkdir()
                job_summary = Path(tmp) / "job.md"
                gh_output = Path(tmp) / "gh_out"
                cmd = (
                    f'set -euo pipefail; out="{out.as_posix()}"; GITHUB_ACTION_PATH="{repo}"; '
                    f'python3() {{ "{py}" "$@"; }}; '
                    f'FOLDER="."; BASELINE=""; HOSTS=""; CHECK_IMPORTS="$1"; FAIL="false"; '
                    f'{helper}\n{checks}\necho "${{args[*]}}"'
                )
                env = dict(os.environ, GITHUB_STEP_SUMMARY=str(job_summary), GITHUB_OUTPUT=str(gh_output))
                proc = subprocess.run([bash, "-c", cmd, "_", value], capture_output=True, text=True, env=env)
                self.assertEqual(proc.returncode, expected_code, f"value={value!r}: {proc.stderr}")
                if expected_code == 0:
                    self.assertEqual("--check-imports" in proc.stdout, expects_flag, f"value={value!r}: {proc.stdout}")
                else:
                    self.assertIn("check-imports must be true or false", proc.stderr)
                    self.assertIn("check-imports must be true or false", html.unescape(job_summary.read_text(encoding="utf-8")))
                    outputs = gh_output.read_text(encoding="utf-8")
                    self.assertIn("install-status=failed", outputs)
                    self.assertIn("import-status=failed", outputs)
                    self.assertIn("active=false", outputs)

        # A failing input check (dash folder or bad fail-on-findings) writes a summary and failure outputs.
        for folder_val, fail_val, expected_msg in [
            ("--oops", "false", "do not start with a dash"),
            (".", "maybe", "fail-on-findings must be true or false"),
        ]:
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "out"
                out.mkdir()
                job_summary = Path(tmp) / "job.md"
                gh_output = Path(tmp) / "gh_out"
                cmd = (
                    f'set -euo pipefail; out="{out.as_posix()}"; GITHUB_ACTION_PATH="{repo}"; '
                    f'python3() {{ "{py}" "$@"; }}; '
                    f'FOLDER="{folder_val}"; BASELINE=""; HOSTS=""; CHECK_IMPORTS="false"; FAIL="{fail_val}"; '
                    f'{helper}\n{checks}'
                )
                env = dict(os.environ, GITHUB_STEP_SUMMARY=str(job_summary), GITHUB_OUTPUT=str(gh_output))
                proc = subprocess.run([bash, "-c", cmd], capture_output=True, text=True, env=env)
                self.assertEqual(proc.returncode, 2)
                self.assertIn(expected_msg, html.unescape(job_summary.read_text(encoding="utf-8")))
                self.assertIn("install-status=failed", gh_output.read_text(encoding="utf-8"))

        # A failing cargo build writes a summary with its error and failure outputs.
        for stderr_line, expected_code, expected_text in [
            ("error: could not compile <bad> @team", 101, "error: could not compile <bad> @team"),
            ("", 137, "Building Whydunit failed with exit code 137."),
        ]:
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "out"
                out.mkdir()
                job_summary = Path(tmp) / "job.md"
                gh_output = Path(tmp) / "gh_out"
                stub = f'cargo() {{ printf "%s" "{stderr_line}" >&2; return {expected_code}; }}; '
                cmd = (
                    f'set -euo pipefail; out="{out.as_posix()}"; GITHUB_ACTION_PATH="{repo}"; '
                    f'python3() {{ "{py}" "$@"; }}; {stub}{helper}\n{build_block}'
                )
                env = dict(os.environ, GITHUB_STEP_SUMMARY=str(job_summary), GITHUB_OUTPUT=str(gh_output))
                proc = subprocess.run([bash, "-c", cmd], capture_output=True, text=True, env=env)
                self.assertEqual(proc.returncode, expected_code, f"stderr={proc.stderr}")
                raw = job_summary.read_text(encoding="utf-8")
                self.assertIn(expected_text, html.unescape(raw))
                self.assertNotIn("<bad>", raw)
                self.assertNotIn("@team", raw)
                outputs = gh_output.read_text(encoding="utf-8")
                self.assertIn("install-status=failed", outputs)
                self.assertIn("import-status=failed", outputs)
                self.assertIn("active=false", outputs)
                self.assertIn("summary=", outputs)


if __name__ == "__main__":
    unittest.main()
