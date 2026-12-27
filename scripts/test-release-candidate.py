"""Exercise candidate selection without credentials or a remote repository."""

from datetime import datetime, timezone
from pathlib import Path
import runpy
import unittest


candidate = runpy.run_path(str(Path(__file__).with_name("release-candidate.py")))["candidate"]
REPO = "owner/project"
SHA = "a" * 40
TAG = "v1.2.3-rc.1"
DIGEST = "c" * 64
NOW = datetime(2026, 1, 2, tzinfo=timezone.utc)


class Selection(unittest.TestCase):
    def setUp(self):
        self.run = dict(
            id=11, head_repository={"full_name": REPO}, repository={"full_name": REPO},
            head_sha=SHA, head_branch="main", event="push", path=".github/workflows/ci.yml",
            status="completed", conclusion="success", run_attempt=1, created_at="2026-01-01T22:00:00Z",
        )
        self.job = dict(name="package", conclusion="success")
        self.asset = dict(id=77, expired=False, name=f"release-{TAG}-{DIGEST}", workflow_run=dict(head_sha=SHA, id=11))
        self.replies = {
            f"workflows/ci.yml/runs?branch=main&event=push&head_sha={SHA}&status=success&per_page=1":
                {"workflow_runs": [self.run]},
            "runs/11/attempts/1/jobs": {"jobs": [self.job]},
            "runs/11": self.run,
            "runs/11/artifacts": {"artifacts": [self.asset]},
        }

    def lookup(self):
        def get(path):
            return self.replies[path.removeprefix(f"repos/{REPO}/actions/")]

        return candidate(REPO, SHA, TAG, NOW, get)

    def test_only_exact_immutable_bundle_is_promoted(self):
        self.assertEqual(self.lookup(), (11, 77, DIGEST))

    def test_wrong_source_or_incomplete_run_rebuilds(self):
        for field, value in dict(
            head_repository={"full_name": "fork/project"}, repository={"full_name": "other/repo"},
            head_sha="b" * 40, head_branch="other", event="pull_request", path=".github/workflows/fake.yml",
            status="in_progress", conclusion="failure", run_attempt=2, created_at="2026-01-01T00:00:00Z",
        ).items():
            with self.subTest(field=field):
                original = self.run[field]
                self.run[field] = value
                self.assertIsNone(self.lookup())
                self.run[field] = original

    def test_rerun_during_artifact_lookup_rebuilds(self):
        self.replies["runs/11"] = dict(self.run, run_attempt=2)
        self.assertIsNone(self.lookup())

    def test_skipped_package_is_not_a_pass(self):
        self.job["conclusion"] = "skipped"
        self.assertIsNone(self.lookup())

    def test_missing_or_ambiguous_bundle_rebuilds(self):
        for assets in ([], [self.asset, self.asset], [dict(self.asset, expired=True)],
                       [dict(self.asset, name=f"release-v1.2.3-{DIGEST}")],
                       [dict(self.asset, name=f"release-{TAG}-invalid")],
                       [dict(self.asset, workflow_run=dict(id=12, head_sha=SHA))],
                       [dict(self.asset, workflow_run=dict(id=11, head_sha="other"))]):
            with self.subTest(assets=assets):
                self.replies["runs/11/artifacts"]["artifacts"] = assets
                self.assertIsNone(self.lookup())


if __name__ == "__main__":
    unittest.main()
