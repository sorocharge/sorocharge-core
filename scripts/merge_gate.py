#!/usr/bin/env python3
"""Merge gate: the required `auto-merge` check.

This script is the only thing that merges pull requests automatically. It
runs from the default branch (never from pull-request code) and, for each
open pull request it is asked about, it:

1. looks for an approval from a maintainer named in .github/merge-gate.json,
   given on the pull request's latest commit, either as an Approve review or
   as a comment of the form `/approve <first 7+ characters of the commit>`.
   A new push therefore always needs a new approval;
2. reads the other required checks on that commit;
3. sets the `auto-merge` commit status: pending while it waits for the
   approval or a check, failure if a required check failed, success once the
   approval and every required check are in;
4. merges the pull request with a merge commit, pinned to the approved
   commit so that nothing pushed afterwards can ride along.

A pull request that changes .github/workflows/ is never merged by the gate,
because GitHub does not let the Actions token write workflow files. Once
approved and green, a maintainer merges it by hand.

Standard library only. It talks to the GitHub REST API over HTTPS and never
starts another process.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
REPO = os.environ["GITHUB_REPOSITORY"]
TOKEN = os.environ["GH_TOKEN"]
CONFIG_PATH = os.environ.get("MERGE_GATE_CONFIG", ".github/merge-gate.json")
APPROVE_RE = re.compile(r"^\s*/approve\s+([0-9a-f]{7,40})\b", re.IGNORECASE | re.MULTILINE)
# A comment that is just "/approve": it approves the commit that was the
# pull request's head when the comment was written (see head_since).
BARE_APPROVE_RE = re.compile(r"^\s*/approve\s*$", re.IGNORECASE)
SENSITIVE_PREFIXES = (".github/", "scripts/malware_scan.py", "security/")


def api(method: str, path: str, body: dict | None = None):
    url = path if path.startswith("http") else f"{API}/repos/{REPO}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {TOKEN}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"message": raw.decode(errors="replace")}


def get_all(path: str) -> list:
    items: list = []
    page = 1
    sep = "&" if "?" in path else "?"
    while True:
        status, data = api("GET", f"{path}{sep}per_page=100&page={page}")
        if status != 200:
            raise RuntimeError(f"GET {path} failed: {status} {data}")
        if isinstance(data, list):
            batch = data
        else:
            batch = data.get("check_runs", data.get("workflow_runs", []))
        items.extend(batch)
        if len(batch) < 100:
            return items
        page += 1


def is_maintainer(login: str, config: dict, cache: dict) -> bool:
    if login.lower() not in {m.lower() for m in config["maintainers"]}:
        return False
    if login not in cache:
        status, data = api("GET", f"/collaborators/{login}/permission")
        role = (data or {}).get("role_name", "") if status == 200 else ""
        cache[login] = role in ("admin", "maintain")
    return cache[login]


def head_since(pr: dict, head: str) -> str | None:
    """When `head` last became this pull request's head, by GitHub's clock.

    That is when GitHub started the latest `pull_request` workflow run for
    this commit on this pull request's branch. The latest, not the first: a
    branch pushed back to an older commit gets a new run, and an approval
    written before that push must not count. Commit dates are set by whoever
    made the commit, so they can't be trusted for this; run times are
    GitHub's. None when no such run exists yet, and then a bare "/approve"
    counts for nothing.
    """
    head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
    times = []
    for run in get_all(f"/actions/runs?event=pull_request&head_sha={head}"):
        if run.get("head_sha") != head or run.get("head_branch") != pr["head"]["ref"]:
            continue
        if ((run.get("head_repository") or {}).get("full_name")) != head_repo:
            continue
        if run.get("created_at"):
            times.append(run["created_at"])
    return max(times) if times else None


def find_approval(pr: dict, head: str, config: dict, cache: dict) -> str | None:
    """Return the maintainer who approved `head`, or None."""
    number = pr["number"]
    latest: dict[str, dict] = {}
    for review in get_all(f"/pulls/{number}/reviews"):
        login = (review.get("user") or {}).get("login", "")
        if review.get("state") in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest[login] = review
    if any(
        r["state"] == "CHANGES_REQUESTED" and is_maintainer(u, config, cache)
        for u, r in latest.items()
    ):
        return None
    for login, review in latest.items():
        if (
            review["state"] == "APPROVED"
            and review.get("commit_id") == head
            and is_maintainer(login, config, cache)
        ):
            return login
    since = None
    for comment in get_all(f"/issues/{number}/comments"):
        login = (comment.get("user") or {}).get("login", "")
        body = comment.get("body") or ""
        for prefix in APPROVE_RE.findall(body):
            if head.lower().startswith(prefix.lower()) and is_maintainer(login, config, cache):
                return login
        if BARE_APPROVE_RE.match(body):
            # Counts only if written after this commit became the head, so a
            # push after the comment needs a new one. ISO 8601 UTC strings
            # from the API compare correctly as text.
            since = since or head_since(pr, head) or "~"
            if (comment.get("created_at") or "") > since and is_maintainer(login, config, cache):
                return login
    return None


def check_states(head: str, required: list[str]) -> dict[str, str]:
    """success | failure | pending for each required check on `head`."""
    runs = get_all(f"/commits/{head}/check-runs")
    statuses = get_all(f"/commits/{head}/statuses")
    states: dict[str, str] = {}
    for name in required:
        matching = [r for r in runs if r.get("name") == name]
        if matching:
            run = max(matching, key=lambda r: r.get("id", 0))
            if run.get("status") != "completed":
                states[name] = "pending"
            elif run.get("conclusion") in ("success", "neutral", "skipped"):
                states[name] = "success"
            else:
                states[name] = "failure"
            continue
        ctx = [s for s in statuses if s.get("context") == name]
        if ctx:
            newest = max(ctx, key=lambda s: s.get("id", 0))
            states[name] = {"success": "success", "pending": "pending"}.get(
                newest.get("state", ""), "failure"
            )
        else:
            states[name] = "pending"
    return states


def set_status(head: str, context: str, state: str, description: str) -> None:
    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        run_url = f"{server}/{REPO}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    body = {"state": state, "context": context, "description": description[:140]}
    if run_url:
        body["target_url"] = run_url
    status, data = api("POST", f"/statuses/{head}", body)
    if status != 201:
        print(f"  could not set status: {status} {data}", file=sys.stderr)


def evaluate(pr: dict, config: dict, cache: dict) -> None:
    number, head = pr["number"], pr["head"]["sha"]
    short = head[:7]
    context = config.get("status_context", "auto-merge")
    print(f"#{number} at {short}: {pr['title']}")
    if pr.get("draft"):
        set_status(head, context, "pending", "Draft: mark it ready for review first")
        return
    files = [f["filename"] for f in get_all(f"/pulls/{number}/files")]
    sensitive = sorted({f for f in files if f.startswith(SENSITIVE_PREFIXES)})
    touches_workflows = any(f.startswith(".github/workflows/") for f in files)
    note = " Changes CI or security files." if sensitive else ""
    if sensitive:
        print("  changes CI or security files: " + ", ".join(sensitive))

    owners = " or ".join("@" + m for m in config["maintainers"])
    approver = find_approval(pr, head, config, cache)
    if not approver:
        set_status(head, context, "pending", f"Waiting for {owners} to approve: comment /approve.{note}")
        print("  no maintainer approval on this commit yet")
        return

    states = check_states(head, config["required_checks"])
    failed = [n for n, s in states.items() if s == "failure"]
    waiting = [n for n, s in states.items() if s == "pending"]
    if failed:
        set_status(head, context, "failure", "Approved, but failed: " + ", ".join(failed))
        print("  failed: " + ", ".join(failed))
        return
    if waiting:
        set_status(head, context, "pending", "Approved; waiting for: " + ", ".join(waiting))
        print("  waiting for: " + ", ".join(waiting))
        return

    # A branch protection rule that requires branches to be up to date
    # refuses the merge of a branch that is behind its base. Say so, instead
    # of letting GitHub's refusal turn the check red. Updating the branch
    # makes a new commit, which needs its own approval.
    status, compare = api("GET", f"/compare/{pr['base']['ref']}...{head}")
    if status == 200 and (compare or {}).get("behind_by", 0) > 0:
        set_status(
            head, context, "pending",
            f"Approved and green, but behind {pr['base']['ref']}: press Update branch, "
            "then comment /approve again.",
        )
        print(f"  behind {pr['base']['ref']} by {compare['behind_by']} commits")
        return

    if touches_workflows:
        set_status(
            head, context, "success",
            f"Approved by @{approver}, all checks green. Changes workflows: merge by hand.",
        )
        print("  green, but changes workflows: left for a maintainer to merge")
        return

    set_status(head, context, "success", f"Approved by @{approver}, all checks green. Merging.")
    status, data = api(
        "PUT",
        f"/pulls/{number}/merge",
        {
            "sha": head,
            "merge_method": config.get("merge_method", "merge"),
            "commit_title": f"Merge pull request #{number} from {pr['head']['label']}",
            "commit_message": f"{pr['title']}\n\nApproved by @{approver}; merged by the merge gate.",
        },
    )
    if status == 200 and (data or {}).get("merged"):
        print(f"  merged as {data.get('sha', '')[:7]}")
    else:
        message = (data or {}).get("message", "unknown error")
        set_status(head, context, "failure", f"Approved and green, but GitHub refused the merge: {message}")
        print(f"  merge refused: {status} {message}", file=sys.stderr)


def pull_requests_for_event() -> list[dict]:
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
        event = json.load(fh)
    numbers: list[int] = []
    if event_name == "pull_request_target":
        numbers = [event["pull_request"]["number"]]
    elif event_name == "issue_comment":
        if not (event.get("issue") or {}).get("pull_request"):
            return []
        body = (event.get("comment") or {}).get("body") or ""
        if not (APPROVE_RE.search(body) or BARE_APPROVE_RE.match(body)):
            return []
        numbers = [event["issue"]["number"]]
    elif event_name == "workflow_run":
        run = event["workflow_run"]
        numbers = [p["number"] for p in run.get("pull_requests") or []]
        if not numbers:  # pull requests from forks are not listed on the run
            numbers = [
                p["number"]
                for p in get_all("/pulls?state=open")
                if p["head"]["sha"] == run.get("head_sha")
            ]
    elif event_name == "workflow_dispatch" and (event.get("inputs") or {}).get("pr"):
        numbers = [int(event["inputs"]["pr"])]
    else:  # schedule, or a dispatch with no number: every open pull request
        return [p for p in get_all("/pulls?state=open") if p["base"]["ref"] == event["repository"]["default_branch"]]
    prs = []
    for n in numbers:
        status, data = api("GET", f"/pulls/{n}")
        if status == 200 and data["state"] == "open":
            prs.append(data)
    return prs


def main() -> int:
    with open(CONFIG_PATH, encoding="utf-8") as fh:
        config = json.load(fh)
    cache: dict = {}
    for pr in pull_requests_for_event():
        if pr["base"]["ref"] != pr["base"]["repo"]["default_branch"]:
            continue
        try:
            evaluate(pr, config, cache)
        except Exception as e:  # one bad pull request must not stop the rest
            print(f"#{pr['number']}: {e}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
