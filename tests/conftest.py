"""Shared test helpers.

Fake secrets are built at runtime from a prefix plus random characters, so
no test file contains a full key. That keeps GitHub's push protection quiet
and stops LeakSweep from flagging its own test suite.
"""

import random
import string
import subprocess
from pathlib import Path

import pytest

ALNUM = string.ascii_letters + string.digits


def fake(prefix: str, n: int, alphabet: str = ALNUM, seed: int = 7) -> str:
    rng = random.Random(seed + n + len(prefix))
    return prefix + "".join(rng.choice(alphabet) for _ in range(n))


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=repo, check=True, capture_output=True,
    )


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    return tmp_path


def commit(repo: Path, files: dict, message: str = "change") -> None:
    for rel, text in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)
