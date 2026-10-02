"""Small wrappers around the git command line."""

from __future__ import annotations

import subprocess
from pathlib import Path


class GitError(RuntimeError):
    pass


def _git(args: list[str], cwd: Path) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        raise GitError(result.stderr.strip() or f"git {' '.join(args)} failed")
    return result.stdout


def repo_root(start: Path) -> Path | None:
    """The top folder of the git repository containing `start`, or None."""
    try:
        return Path(_git(["rev-parse", "--show-toplevel"], start).strip())
    except (GitError, FileNotFoundError):
        return None


def staged_files(root: Path) -> list[str]:
    """Files added, copied, modified or renamed in the staging area (deleted files are skipped)."""
    out = _git(["diff", "--cached", "--name-only", "--diff-filter=ACMR"], root)
    return [line for line in out.splitlines() if line]


def tracked_files(root: Path) -> list[str]:
    out = _git(["ls-files"], root)
    return [line for line in out.splitlines() if line]


def file_at_revision(root: Path, path: str, rev: str = "HEAD") -> str | None:
    """Content of `path` at `rev`, or None if it did not exist there.

    Used by the security-regression check to compare old and new versions.
    """
    try:
        return _git(["show", f"{rev}:{path}"], root)
    except GitError:
        return None


def hooks_dir(root: Path) -> Path:
    """Where git looks for hooks (respects core.hooksPath and worktrees)."""
    path = Path(_git(["rev-parse", "--git-path", "hooks"], root).strip())
    return path if path.is_absolute() else root / path
