"""Where lines come from: the current files, and every commit in git history.

Why history matters: git stores a snapshot of every version of every file.
If you commit a .env file and delete it in the next commit, the old snapshot
is still inside .git, and anyone who clones the repo can read it with
`git log -p`. So a scan of the current files alone misses the most common leak.
"""

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next"}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock"}
MAX_FILE_BYTES = 2_000_000

HUNK_HEADER = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass
class Line:
    path: str
    number: int
    text: str
    commit: str | None = None  # None means the line is in the current files
    date: str | None = None


def is_git_repo(root: Path) -> bool:
    result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
        capture_output=True, text=True,
    )
    return result.returncode == 0 and result.stdout.strip() == "true"


def _skip(path: Path) -> bool:
    return path.name in SKIP_FILES or any(part in SKIP_DIRS for part in path.parts)


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:  # a NUL byte almost always means a binary file
        return None
    return data.decode("utf-8", errors="replace")


def current_files(root: Path):
    """Yield every line of the files as they are now.

    In a git repo we scan only tracked files. A secret in a .env file that
    .gitignore keeps out of git is safe on your machine; it is not a leak.
    """
    if is_git_repo(root):
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True
        ).stdout.decode("utf-8", errors="replace")
        paths = [Path(p) for p in out.split("\x00") if p]
    else:
        paths = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                paths.append((Path(dirpath) / name).relative_to(root))

    for rel in paths:
        if _skip(rel):
            continue
        text = _read_text(root / rel)
        if text is None:
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            yield Line(path=rel.as_posix(), number=number, text=line)


def history(root: Path, stats: dict):
    """Yield every line ever ADDED in any commit on any branch.

    We ask git for each commit's diff with zero context lines (-U0), so the
    output holds only what changed. Lines starting with '+' were added. We
    track the file name and the line number from the hunk headers.
    """
    cmd = [
        "git", "-C", str(root), "log", "--all", "-p", "--no-color", "--no-ext-diff",
        "-U0", "--date=short", "--format=%x00%H%x00%ad",
    ]
    proc = subprocess.run(cmd, capture_output=True, check=True)
    output = proc.stdout.decode("utf-8", errors="replace")

    commit = date = path = None
    number = 0
    stats["commits"] = 0
    for raw in output.splitlines():
        if raw.startswith("\x00"):
            _, commit, date = raw.split("\x00")
            stats["commits"] += 1
            path = None
        elif raw.startswith("+++ "):
            target = raw[4:]
            path = None if target == "/dev/null" else target.removeprefix("b/")
            if path and _skip(Path(path)):
                path = None
        elif raw.startswith("@@"):
            match = HUNK_HEADER.match(raw)
            number = int(match.group(1)) if match else 0
        elif raw.startswith("+") and path:
            yield Line(path=path, number=number, text=raw[1:], commit=commit, date=date)
            number += 1
