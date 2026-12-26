#!/usr/bin/env python3
"""배포 직전 점검 — 버전 · 변경 기록 · 작업 트리 · 원격 · 태그 · CI 가 서로 맞는지 한 줄씩 알린다.

    python tools/release_check.py                    # 푸시한 뒤
    python tools/release_check.py --ci               # CI 가 끝난 뒤, 태그를 달기 전
    python tools/release_check.py --tag v0.4.0 --ci  # 태그를 단 뒤, 빌드하기 전

`--ci` 만 네트워크를 쓴다(`gh` 로 GitHub 에 묻는다). 그 밖에는 원격 브랜치도 마지막으로 push · fetch
한 때의 기록(`origin/main`)으로 본다. 하나라도 실패하면 1 로 끝난다. 절차는 RELEASING.md 에 있다.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from datetime import date
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "garim-guard"
WORKFLOW = "ci.yml"


class Check(NamedTuple):
    name: str
    ok: bool | None  # None 은 보지 않은 것이다 — 통과로 세지 않는다
    detail: str


class Output(NamedTuple):
    code: int
    out: str
    err: str


def run(*command: str) -> Output:
    try:
        done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return Output(127, "", f"{command[0]} 이 없다")
    return Output(done.returncode, done.stdout.strip(), done.stderr.strip())


def project_version(pyproject: str) -> str:
    return str(tomllib.loads(pyproject)["project"]["version"])


def locked_version(lock: str) -> str | None:
    """`uv.lock` 에 적힌 이 패키지의 버전."""
    for package in tomllib.loads(lock).get("package", []):
        if package.get("name") == PACKAGE:
            return package.get("version")
    return None


def check_version(pyproject: str, lock: str) -> Check:
    version, locked = project_version(pyproject), locked_version(lock)
    if version == locked:
        return Check("버전", True, f"pyproject.toml · uv.lock 모두 {version}")
    found = locked or f"{PACKAGE} 항목 없음"
    return Check("버전", False, f"pyproject.toml {version}, uv.lock {found} — `uv lock`")


def check_changelog(changelog: str, version: str) -> Check:
    """맨 위 절이 이 버전이고 날짜가 적혀 있는가 — `## 0.3.0 — 2026-12-26`."""
    heading = re.search(r"^## (.+)$", changelog, re.MULTILINE)
    if heading is None:
        return Check("변경 기록", False, "CHANGELOG.md 에 `## ` 절이 없다")
    title = heading.group(1).strip()
    found, _, day = title.partition(" — ")
    if found != version:
        return Check("변경 기록", False, f"맨 위 절이 {version} 이 아니라 `{title}` 이다")
    try:
        # fromisoformat 은 `20261226` 도 받는다 — 적는 꼴은 하나로 둔다.
        dated = date.fromisoformat(day).isoformat() == day
    except ValueError:
        dated = False
    if not dated:
        return Check("변경 기록", False, f"날짜(YYYY-MM-DD)가 없다 — `{title}`")
    return Check("변경 기록", True, title)


def check_clean(status: Output) -> Check:
    if status.code:
        return Check("작업 트리", False, f"git status 실패: {status.err[:120]}")
    changed = status.out.splitlines()
    if not changed:
        return Check("작업 트리", True, "커밋하지 않은 것이 없다")
    return Check("작업 트리", False, f"커밋하지 않은 파일 {len(changed)}개 — `git status`")


def check_pushed(remote: str) -> Check:
    # 0 들어 있다 · 1 없다 · 그 밖(128)은 그런 브랜치를 모른다.
    code = run("git", "merge-base", "--is-ancestor", "HEAD", remote).code
    if code == 0:
        return Check("푸시", True, f"HEAD 가 {remote} 에 있다(마지막 push · fetch 기준)")
    if code == 1:
        return Check("푸시", False, f"HEAD 가 {remote} 에 없다 — 푸시하지 않은 커밋이 있다")
    return Check("푸시", False, f"{remote} 를 모른다 — `git fetch` 를 한 적이 없다")


def check_tag(tag: str, version: str, head: str) -> Check:
    if tag != f"v{version}":
        return Check("태그", False, f"{tag} 가 이 버전의 태그 v{version} 이 아니다")
    # 주석 태그는 태그 객체를 가리킨다 — 커밋까지 따라간다.
    found = run("git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}")
    if found.code:
        return Check("태그", False, f"{tag} 가 없다")
    if found.out != head:
        return Check("태그", False, f"{tag} 는 {found.out[:7]}, HEAD 는 {head[:7]} 이다")
    return Check("태그", True, f"{tag} = HEAD({head[:7]})")


def judge_runs(runs: list[dict[str, Any]], head: str) -> Check:
    """이 커밋에서 가장 나중에 만든 CI 실행이 녹색으로 끝났는가."""
    mine = [item for item in runs if item.get("headSha") == head]
    if not mine:
        return Check("CI", False, f"{head[:7]} 의 실행이 없다 — 푸시했는지 본다")
    last = max(mine, key=lambda item: item["createdAt"])
    if last["status"] != "completed":
        return Check("CI", False, f"아직 끝나지 않았다({last['status']}) — {last['url']}")
    if last["conclusion"] != "success":
        return Check("CI", False, f"{last['conclusion']} — {last['url']}")
    return Check("CI", True, f"{head[:7]} 녹색")


def check_ci(head: str) -> Check:
    fields = "headSha,status,conclusion,createdAt,url"
    found = run("gh", "run", "list", "--commit", head, "--workflow", WORKFLOW, "--json", fields)
    if found.code:
        said = found.err.splitlines()
        return Check("CI", False, f"gh 로 묻지 못했다: {said[0][:120] if said else found.code}")
    return judge_runs(json.loads(found.out or "[]"), head)


def checks(*, tag: str | None, ci: bool, remote: str) -> list[Check]:
    pyproject = (ROOT / "pyproject.toml").read_text("utf-8")
    version = project_version(pyproject)
    head = run("git", "rev-parse", "HEAD").out
    # 다른 git 명령과 겹쳐도 색인을 잠그지 않는다.
    status = run("git", "--no-optional-locks", "status", "--porcelain")
    return [
        check_version(pyproject, (ROOT / "uv.lock").read_text("utf-8")),
        check_changelog((ROOT / "CHANGELOG.md").read_text("utf-8"), version),
        check_clean(status),
        check_pushed(remote),
        check_tag(tag, version, head) if tag else Check("태그", None, "--tag 를 주지 않았다"),
        check_ci(head) if ci else Check("CI", None, "--ci 를 주지 않았다"),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--tag", help="있어야 하고 HEAD 를 가리켜야 하는 태그 — vX.Y.Z")
    parser.add_argument("--ci", action="store_true", help="HEAD 의 CI 를 gh 로 묻는다(네트워크)")
    parser.add_argument("--remote", default="origin/main", help="HEAD 가 있어야 할 원격 브랜치")
    args = parser.parse_args(argv)
    results = checks(tag=args.tag, ci=args.ci, remote=args.remote)
    for item in results:
        mark = {True: "통과", False: "실패", None: "안 봄"}[item.ok]
        print(f"{mark}  {item.name} — {item.detail}")
    return 1 if any(item.ok is False for item in results) else 0


if __name__ == "__main__":
    sys.exit(main())
