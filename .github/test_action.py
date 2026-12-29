import html
import os
import subprocess
import unittest
from unittest.mock import Mock, patch

from comment import AUTHOR, MARKER, main, update
from summary import summary


class ActionTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
