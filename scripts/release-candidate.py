"""Select a fresh, gated release bundle from this exact main commit."""

import datetime
import json
import os
import re
import subprocess
import sys

MAX_AGE = datetime.timedelta(hours=24)


def api(path):
    data = subprocess.check_output(["gh", "api", path], timeout=10)
    return json.loads(data)


def candidate(repo, sha, tag, now, get=api):
    if not re.fullmatch(r"v[0-9][0-9A-Za-z.+-]*", tag):
        return None
    root = f"repos/{repo}/actions"
    query = f"branch=main&event=push&head_sha={sha}&status=success&per_page=1"
    runs = get(f"{root}/workflows/ci.yml/runs?{query}")["workflow_runs"]
    if not runs:
        return None
    run = runs[0]
    if not (
        run["head_repository"]["full_name"] == run["repository"]["full_name"] == repo
        and run["head_sha"] == sha
        and run["head_branch"] == "main"
        and run["event"] == "push"
        and run["path"] == ".github/workflows/ci.yml"
        and run["status"] == "completed"
        and run["conclusion"] == "success"
        and run["run_attempt"] == 1
        and datetime.timedelta() <= now - datetime.datetime.fromisoformat(run["created_at"]) < MAX_AGE
    ):
        return None
    run_id = int(run["id"])
    base = f"{root}/runs/{run_id}"
    jobs = get(f"{base}/attempts/1/jobs")["jobs"]
    if not any(j["name"] == "package" and j["conclusion"] == "success" for j in jobs):
        return None
    assets = get(f"{base}/artifacts")["artifacts"]
    prefix = f"release-{tag}-"
    matches = [a for a in assets if a["name"].startswith(prefix)]
    if len(matches) != 1:
        return None
    asset = matches[0]
    manifest = asset["name"].removeprefix(prefix)
    if not re.fullmatch(r"[0-9a-f]{64}", manifest):
        return None
    if asset["expired"] or asset["workflow_run"]["head_sha"] != sha or asset["workflow_run"]["id"] != run_id:
        return None
    latest = get(base)
    if latest["run_attempt"] != 1 or latest["status"] != "completed" or latest["conclusion"] != "success":
        return None
    return run_id, int(asset["id"]), manifest


if __name__ == "__main__":
    env = os.environ
    try:
        result = candidate(
            env["GITHUB_REPOSITORY"], env["GITHUB_SHA"], env["GITHUB_REF_NAME"],
            datetime.datetime.now(datetime.timezone.utc),
        )
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"Candidate lookup failed ({type(exc).__name__}); rebuilding", file=sys.stderr)
        result = None
    if result:
        print(f"run={result[0]}")
        print(f"artifact={result[1]}")
        print(f"manifest={result[2]}")
