#!/usr/bin/env python3
"""Merge a patch/minor dependency PR after CI passed on its exact head.

Shared by almeki876/vyline and almeki876/vyline-galaxy (keep both copies
identical). Invoked from dependabot-auto-merge.yml (workflow_run, base-repo
context, script taken from main -- never from the PR head).

Why the explicit downstream dispatch exists: the merge is performed with
GITHUB_TOKEN, and push events created by GITHUB_TOKEN do not start new
workflow runs (only workflow_dispatch / repository_dispatch are exempt).
Without dispatching, a merged dependency update would silently never reach
worker-deploy (galaxy) or CI/Container latest (vyline).

Env:
  REPO             owner/repo
  BRANCH           PR head branch that CI passed on
  HEAD_SHA         exact head SHA that CI passed on
  CI_NAME          CI workflow name, for the alert comment
  DOWNSTREAM_MODE  "worker" (dispatch worker-deploy.yml when
                   cloudflare-worker/** changed) or "vyline" (dispatch
                   ci.yml and container.yml)
"""
import json
import os
import re
import subprocess
import sys

# "Bumps actions/checkout from 4 to 6", "Updates `jose` from 6.3.1 to 6.4.0",
# "Bump oven-sh/setup-bun from 2.0.1 to 2.1.0". Actions updates often carry
# a bare major version, which the previous dotted-only regex never matched,
# so every actions PR was left open as "unknown".
VERSION_PAIR = re.compile(
    r"from v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?![\d.])"
    r"\s+to\s+"
    r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?![\d.])"
)
# Only trust the title and Dependabot's own Bump/Updates lines. Release
# notes quoted in the body may contain unrelated "from X to Y" text.
BUMP_LINE = re.compile(r"^\s*[-*]?\s*(?:Bumps?|Updates?)\b")


def parse_version_pairs(title, body):
    lines = [title or ""]
    lines += [ln for ln in (body or "").splitlines() if BUMP_LINE.match(ln)]
    pairs = []
    for line in lines:
        for m in VERSION_PAIR.finditer(line):
            old = tuple(int(x) if x is not None else 0 for x in m.groups()[:3])
            new = tuple(int(x) if x is not None else 0 for x in m.groups()[3:])
            pairs.append((old, new))
    return pairs


def is_major_or_unknown(pairs):
    if not pairs:
        return True
    return any(new[0] != old[0] for old, new in pairs)


BUN_UPDATE_BRANCH = "deps/bun-update"
BUN_UPDATE_TITLE = "chore(deps): bun update（週次自動更新）"


def should_merge(branch, title, body):
    """True only for patch/minor Dependabot PRs and the weekly bun update.

    bun update stays within the semver ranges already declared in
    package.json and carries no version pair, so it is admitted by exact
    branch + title only; anything else on that branch is left for a human.
    """
    if branch == BUN_UPDATE_BRANCH:
        return title == BUN_UPDATE_TITLE
    return not is_major_or_unknown(parse_version_pairs(title, body))


def downstream_workflows(mode, changed_files):
    if mode == "worker":
        if any(p.startswith("cloudflare-worker/") for p in changed_files):
            return ["worker-deploy.yml"]
        return []
    if mode == "vyline":
        return ["ci.yml", "container.yml"]
    raise ValueError(f"unknown DOWNSTREAM_MODE: {mode!r}")


def gh(*args):
    return subprocess.run(["gh", *args], capture_output=True, text=True)


def gh_checked(*args):
    r = gh(*args)
    if r.returncode != 0:
        print(f"gh {' '.join(args)} failed rc={r.returncode}\n{r.stdout}\n{r.stderr}")
        sys.exit(1)
    return r


def main():
    repo = os.environ["REPO"]
    branch = os.environ["BRANCH"]
    head_sha = os.environ["HEAD_SHA"]
    ci_name = os.environ.get("CI_NAME", "CI")
    mode = os.environ["DOWNSTREAM_MODE"]

    r = gh_checked("pr", "list", "--repo", repo, "--head", branch,
                   "--state", "open",
                   "--json", "number,title,body,headRefOid,baseRefName")
    prs = json.loads(r.stdout or "[]")
    if not prs:
        print("no open PR for", branch)
        return 0
    pr = prs[0]
    # Merge only the exact commit CI passed on, into main. If the PR moved
    # after CI (e.g. Dependabot rebased it), leave it for its new CI run.
    if pr.get("baseRefName") != "main" or pr.get("headRefOid") != head_sha:
        print("PR head/base does not match the CI run; not merging:",
              pr["number"], pr.get("baseRefName"), pr.get("headRefOid"), head_sha)
        return 0

    if not should_merge(branch, pr["title"], pr.get("body")):
        gh_checked("pr", "comment", str(pr["number"]), "--repo", repo, "--body",
                   "自動適用しませんでした: メジャー更新（または判定不能）のため、"
                   f"内容を確認して手動でマージしてください。{ci_name} は成功しています。")
        print("major/unknown update left open:", pr["number"],
              parse_version_pairs(pr["title"], pr.get("body")))
        return 0

    r = gh_checked("pr", "view", str(pr["number"]), "--repo", repo,
                   "--json", "files")
    changed = [f["path"] for f in json.loads(r.stdout or "{}").get("files", [])]

    r = gh("pr", "merge", str(pr["number"]), "--repo", repo, "--squash",
           "--match-head-commit", head_sha, "--delete-branch")
    print(r.stdout, r.stderr)
    if r.returncode != 0:
        return r.returncode
    print("merged PR", pr["number"], "changed:", changed)

    # GITHUB_TOKEN merges do not trigger push workflows; dispatch the
    # downstream explicitly (workflow_dispatch is exempt from that rule).
    for wf in downstream_workflows(mode, changed):
        r = gh("workflow", "run", wf, "--repo", repo, "--ref", "main")
        print("dispatch", wf, "rc=", r.returncode, r.stdout, r.stderr)
        if r.returncode != 0:
            print(f"ERROR: PR merged but downstream dispatch of {wf} failed; "
                  "run it manually from main.")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
