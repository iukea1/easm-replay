"""When CI on main may take the result of the pull request that was just merged, see scripts/ci_reuse.py."""
import copy
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_reuse  # noqa: E402

REPO = "owner/repo"
BASE, HEAD, TESTED, PUSH, TREE, OTHER = (c * 40 for c in "abcdef")
NOW = datetime(2030, 1, 2, tzinfo=timezone.utc)
JOBS = ["changes", "test (3.14)", "docker", "collector", "scanner", "lab", "ci"]


def good():
    """What GitHub answers when the merge is exactly what the pull request tested."""
    side = {"repo": {"full_name": REPO}}
    return {
        "pulls": [{"number": 7, "merged_at": "x", "merge_commit_sha": PUSH,
                   "head": {"sha": HEAD, **side}, "base": {"ref": "main", **side}}],
        "run": {"id": 5, "event": "pull_request", "head_sha": HEAD, "status": "completed", "conclusion": "success",
                "head_repository": {"full_name": REPO}, "updated_at": (NOW - timedelta(hours=1)).isoformat()},
        "jobs": [{"name": n, "conclusion": "success", "steps": []} for n in JOBS],
        "marker": f"Tested {TESTED} for pull request 7",
        "commit": {"tree": {"sha": TREE}, "parents": [{"sha": BASE}, {"sha": HEAD}]},
        "files": {path: "same" for path in ci_reuse.CHECKERS},
    }


def ask(data):
    data["jobs"] and data["jobs"][0]["steps"].append({"name": data["marker"], "conclusion": "success"})

    def get(path):
        if path == f"commits/{PUSH}/pulls":
            return data["pulls"]
        if path.startswith("actions/workflows/ci.yml/runs?event=pull_request"):
            return {"workflow_runs": [data["run"]] if data["run"] else []}
        if path.startswith("actions/runs/5/jobs"):
            return {"total_count": data.get("total", len(data["jobs"])), "jobs": data["jobs"]}
        if path == f"git/commits/{TESTED}":
            return data["commit"]
        name = path.removeprefix("contents/").removesuffix(f"?ref={BASE}")
        return {"sha": data["files"][name]}

    return ci_reuse.tested_by(get, REPO, PUSH, BASE, TREE, {p: "same" for p in ci_reuse.CHECKERS}, NOW)


class Reuse(unittest.TestCase):
    def test_a_merge_that_is_exactly_what_the_pull_request_tested_is_not_tested_again(self):
        self.assertEqual(ask(good()), 5)

    def test_anything_else_is_tested(self):
        def jobs(name, **kw):
            return lambda d: next(j for j in d["jobs"] if j["name"] == name).update(kw)
        cases = {
            "a direct push": lambda d: d["pulls"].clear(),
            "two pull requests claim the commit": lambda d: d["pulls"].append(d["pulls"][0]),
            "not merged": lambda d: d["pulls"][0].update(merged_at=None),
            "another merge commit": lambda d: d["pulls"][0].update(merge_commit_sha=OTHER),
            "another base branch": lambda d: d["pulls"][0]["base"].update(ref="release"),
            "a fork": lambda d: d["pulls"][0]["head"].update(repo={"full_name": "someone/repo"}),
            "a deleted fork": lambda d: d["pulls"][0]["head"].update(repo=None),
            "no run": lambda d: d.update(run=None),
            "a failed run": lambda d: d["run"].update(conclusion="failure"),
            "a cancelled run": lambda d: d["run"].update(conclusion="cancelled"),
            "a run that is still going": lambda d: d["run"].update(status="in_progress", conclusion=None),
            "a run of another commit": lambda d: d["run"].update(head_sha=OTHER),
            "a run from a fork": lambda d: d["run"].update(head_repository={"full_name": "someone/repo"}),
            "a result older than a day": lambda d: d["run"].update(updated_at=(NOW - timedelta(hours=25)).isoformat()),
            "documents only, so the tests were skipped": jobs("lab", conclusion="skipped"),
            "a failed job": jobs("test (3.14)", conclusion="failure"),
            "a job that is missing": lambda d: d["jobs"].pop(4),
            "jobs on a second page": lambda d: d.update(total=101),
            "no record of what was tested": lambda d: d.update(marker="Tested"),
            "a record for another pull request": lambda d: d.update(marker=f"Tested {TESTED} for pull request 8"),
            "main moved after the test": lambda d: d["commit"]["parents"][0].update(sha=OTHER),
            "other files": lambda d: d["commit"]["tree"].update(sha=OTHER),
            **{f"{p} changed": lambda d, p=p: d["files"].update({p: "before"}) for p in ci_reuse.CHECKERS},
        }
        for name, change in cases.items():
            with self.subTest(name):
                data = copy.deepcopy(good())
                change(data)
                self.assertIsNone(ask(data))

    def test_a_night_without_changes_is_skipped_for_a_week_at_most(self):
        def night(sha, days):
            run = {"id": 9, "head_sha": sha, "updated_at": (NOW - timedelta(days=days)).isoformat()}
            return ci_reuse.same_night(lambda path: {"workflow_runs": [run]}, PUSH, NOW)
        self.assertEqual(night(PUSH, 1), 9)
        self.assertIsNone(night(OTHER, 1))
        self.assertIsNone(night(PUSH, 7))
        self.assertIsNone(ci_reuse.same_night(lambda path: {"workflow_runs": []}, PUSH, NOW))


class Trouble(unittest.TestCase):
    def test_github_out_of_reach_or_a_strange_answer_means_test(self):
        def down(path):
            raise OSError("unreachable")
        env = {"GITHUB_EVENT_NAME": "push", "GITHUB_REPOSITORY": REPO, "GITHUB_SHA": PUSH, "BEFORE": BASE}
        for get in (down, lambda path: {}, lambda path: None, lambda path: [None]):
            self.assertIsNone(ci_reuse.decide(get, env, NOW))
        self.assertIsNone(ci_reuse.decide(down, {}, NOW))

    def test_only_the_first_try_of_a_push_or_a_night_asks(self):
        asked = []
        for env in ({"GITHUB_EVENT_NAME": "pull_request"}, {"GITHUB_EVENT_NAME": "workflow_dispatch"},
                    {"GITHUB_EVENT_NAME": "push", "GITHUB_RUN_ATTEMPT": "2"}):
            self.assertIsNone(ci_reuse.decide(asked.append, env, NOW))
        self.assertEqual(asked, [])
