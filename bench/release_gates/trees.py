"""견줄 리비전을 저장소 밖에 꺼내고, 기기가 한가해지기를 기다린다."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOAD_WAIT_SECONDS = 60 * 60


class TreeError(RuntimeError):
    """리비전을 찾거나 꺼내지 못했다."""


def git(*args: str, root: Path = ROOT) -> bytes:
    done = subprocess.run(["git", *args], cwd=root, capture_output=True, check=False)
    if done.returncode:
        raise TreeError(f"git {args[0]} 실패: {done.stderr.decode(errors='replace').strip()[:200]}")
    return done.stdout


def commit_of(revision: str, root: Path = ROOT) -> str:
    """리비전이 가리키는 커밋. `-` 로 시작하는 이름이 옵션으로 읽히지 않게 한다."""
    try:
        found = git(
            "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}", root=root
        )
    except TreeError as exc:
        raise TreeError(f"리비전을 찾을 수 없다: {revision}") from exc
    return found.decode().strip()


def extract(commit: str, target: Path, root: Path = ROOT) -> None:
    """`git archive` 로 커밋의 파일만 꺼낸다 — 작업 트리의 수정은 들어오지 않는다."""
    target.mkdir(parents=True)
    archive = target.with_suffix(".tar")
    git("archive", "--format=tar", f"--output={archive}", commit, root=root)
    subprocess.run(["tar", "-x", "-f", str(archive), "-C", str(target)], check=True)
    archive.unlink()


def copy_worktree(target: Path, root: Path = ROOT) -> int:
    """추적하는 파일을 디스크에 있는 그대로 복사한다. 빠진 `garim/` 의 새 파일 수를 돌려준다."""
    target.mkdir(parents=True)
    for name in git("ls-files", "-z", root=root).decode().split("\0"):
        source = root / name
        if not name or not source.is_file():  # 지웠지만 아직 스테이지하지 않은 파일
            continue
        copied = target / name
        copied.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, copied)
    new = git("ls-files", "--others", "--exclude-standard", "-z", "--", "garim", root=root)
    return len([name for name in new.split(b"\0") if name])


def code_digest(tree: Path) -> str:
    """`garim/` 의 내용 해시 — 무엇을 견줬는지 요약에 남긴다."""
    sha = hashlib.sha256()
    for path in sorted((tree / "garim").rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            sha.update(str(path.relative_to(tree)).encode() + b"\0" + path.read_bytes())
    return sha.hexdigest()[:16]


def wait_for_load(
    limit: float,
    *,
    load: Callable[[], float] = lambda: os.getloadavg()[0],
    sleep: Callable[[float], None] = time.sleep,
    seconds: float = LOAD_WAIT_SECONDS,
) -> bool:
    """1분 평균 부하가 `limit` 이하가 될 때까지 기다린다. 끝내 안 내려가면 False."""
    waited = 0.0
    while (now := load()) > limit:
        if waited >= seconds:
            return False
        if waited % 600 == 0:
            print(f"   부하 {now:.1f} — {limit:g} 이하가 될 때까지 기다린다", flush=True)
        sleep(30)
        waited += 30
    return True
