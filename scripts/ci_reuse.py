"""Has CI tested exactly this already? Then it isn't tested again. See docs/testing.md, "CI".

A merge into main usually holds the same files as the test merge that GitHub made for the pull request. The step
"Tested <commit> for pull request <number>" in ci.yml records which commit that was. Any doubt, and everything runs.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone

# Whoever changes how we test has to pass the new way on main too.
CHECKERS = (".github/workflows/ci.yml", "scripts/ci_reuse.py")
NEEDED = {"changes", "test (3.14)", "docker", "collector", "scanner", "lab", "ci"}
FRESH = timedelta(hours=24)  # images and the clock move on, even when our files don't
WEEK = timedelta(days=6, hours=12)


def age(run, now):
    return now - datetime.fromisoformat(run["updated_at"])


def tested_by(get, repo, push, before, tree, checkers, now):
    """The run of the pull request that tested these very files on this very main, or None."""
    pulls = get(f"commits/{push}/pulls")
    if len(pulls) != 1:
        return None
    pull = pulls[0]
    head = pull["head"]["sha"]
    if not (pull["merged_at"] and pull["merge_commit_sha"] == push and pull["base"]["ref"] == "main"
            and all((pull[side]["repo"] or {}).get("full_name") == repo for side in ("base", "head"))):
        return None
    runs = get(f"actions/workflows/ci.yml/runs?event=pull_request&head_sha={head}&per_page=1")["workflow_runs"]
    if not runs:
        return None
    run = runs[0]
    if not (run["event"] == "pull_request" and run["head_sha"] == head and run["status"] == "completed"
            and run["conclusion"] == "success" and run["head_repository"]["full_name"] == repo and age(run, now) < FRESH):
        return None
    answer = get(f"actions/runs/{run['id']}/jobs?per_page=100")
    jobs = answer["jobs"]
    if answer["total_count"] != len(jobs) or any(job["conclusion"] != "success" for job in jobs) \
            or not NEEDED <= {job["name"] for job in jobs}:
        return None
    steps = [step for job in jobs if job["name"] == "changes" for step in job["steps"]]
    marks = [found[1] for step in steps if step["conclusion"] == "success"
             and (found := re.fullmatch(rf"Tested ([0-9a-f]{{40}}) for pull request {pull['number']}", step["name"]))]
    if len(marks) != 1:
        return None
    tested = get(f"git/commits/{marks[0]}")
    if tested["tree"]["sha"] != tree or [parent["sha"] for parent in tested["parents"]] != [before, head]:
        return None
    if any(get(f"contents/{path}?ref={before}")["sha"] != blob for path, blob in checkers.items()):
        return None
    return run["id"]


def same_night(get, commit, now):
    """The last full run at night, if main hasn't changed since. Once a week it runs anyway, for what we don't pin."""
    runs = get("actions/workflows/ci.yml/runs?event=schedule&status=success&per_page=1")["workflow_runs"]
    return runs[0]["id"] if runs and runs[0]["head_sha"] == commit and age(runs[0], now) < WEEK else None


def decide(get, env, now):
    try:
        event = env["GITHUB_EVENT_NAME"]
        if event not in ("push", "schedule") or env.get("GITHUB_RUN_ATTEMPT", "1") != "1":
            return None
        if event == "schedule":
            return same_night(get, env["GITHUB_SHA"], now)
        tree, *blobs = subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}", *(f"HEAD:{path}" for path in CHECKERS)], text=True).split()
        return tested_by(get, env["GITHUB_REPOSITORY"], env["GITHUB_SHA"], env["BEFORE"], tree,
                         dict(zip(CHECKERS, blobs, strict=True)), now)
    except Exception as problem:  # noqa: BLE001  whatever went wrong, testing is the safe answer
        print(f"Could not tell ({type(problem).__name__}), so everything runs", file=sys.stderr)
        return None


def main():
    deadline = time.monotonic() + 30

    def get(path):
        request = urllib.request.Request(f"https://api.github.com/repos/{os.environ['GITHUB_REPOSITORY']}/{path}",
                                         headers={"Authorization": f"Bearer {os.environ['GH_TOKEN']}"})
        with urllib.request.urlopen(request, timeout=max(1, deadline - time.monotonic())) as answer:
            return json.load(answer)

    if run := decide(get, os.environ, datetime.now(timezone.utc)):
        print(run)


if __name__ == "__main__":
    main()
