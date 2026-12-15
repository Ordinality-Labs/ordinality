import subprocess
import unittest
from unittest.mock import patch

import pr_brief
from review_check import CORE, SIM, review


def pull(number, path, **updates):
    def connection(nodes):
        return {"nodes": nodes, "pageInfo": {"hasNextPage": False}}
    return {
        "number": number, "state": "OPEN", "mergeable": "MERGEABLE", "isDraft": False,
        "isCrossRepository": False, "baseRefName": "main", "headRefOid": f"{number:040x}",
        "baseRefOid": "a" * 40, "files": connection([{"path": path}]),
        "reviewThreads": connection([]), "reviewDecision": None, "statusCheckRollup": None,
        **updates,
    }


class PreflightTest(unittest.TestCase):
    @patch("pr_brief.subprocess.run")
    def test_independent_registry_additions_share_a_wave(self, run):
        tree = b"e" * 40
        clean = b"1\0" + tree + b"\0\0"
        conflict = b"0\0" + tree + b"\0lib.rs\0\0"
        run.return_value.stdout = clean + conflict + clean
        prs = [pull(i, CORE + "lib.rs") for i in (1, 2, 3)]
        prs.extend([pull(4, "other.rs"), pull(5, "other.rs", baseRefName="topic"),
                    pull(6, "other.rs", isDraft=True), pull(7, "other.rs", mergeable="CONFLICTING")])
        self.assertEqual([p["repair_wave"] for p in pr_brief.briefs(prs)],
                         [1, 1, 2, 1, None, None, None])
        run.assert_called_once()

    @patch("pr_brief.subprocess.run")
    def test_unknown_pair_is_not_clean(self, run):
        prs = [pull(1, "same"), pull(2, "same"), pull(3, "other")]
        run.return_value.stdout = b"1\0"
        self.assertEqual([p["repair_wave"] for p in pr_brief.briefs(prs)], [1, 2, 1])
        run.side_effect = subprocess.CalledProcessError(128, "git")
        self.assertEqual([p["repair_wave"] for p in pr_brief.briefs(prs)], [1, 2, 1])
        prs[1]["files"]["pageInfo"]["hasNextPage"] = True
        self.assertEqual([p["repair_wave"] for p in pr_brief.briefs(prs)], [1, None, 1])

    def test_named_regression_is_evidence_not_a_waiver(self):
        lines = [(CORE + "publisher.rs", "self.storage.sync_dir(path)?;")]
        missing = review(lines)
        self.assertEqual([matched for _, matched in missing], [False])
        tests = [(SIM + "tests/at07.rs", text) for text in ("#[test]", "fn reopen_after_crash() {")]
        self.assertEqual(review(lines + tests), [(missing[0][0], True)])
        self.assertEqual(review(tests + [(CORE + "tests.rs", "assert!(pin.is_valid());")]), [])
