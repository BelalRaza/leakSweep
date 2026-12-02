"""Create a throwaway git repo with planted fake secrets, to try LeakSweep on.

    python demo/make_demo_repo.py            # creates ./demo-leaky-repo
    python -m leaksweep scan demo-leaky-repo

The story it tells, commit by commit:
  1. A payment service with a hardcoded Stripe live key, plus harmless
     placeholders in .env.example and the AWS docs.
  2. Someone commits their real .env file.
  3. They notice, delete .env and add it to .gitignore. The classic fix,
     which does NOT remove the secrets from history.
  4. A deploy script with a GitHub token, and a test using a local database.

Every "secret" is random text generated right now. None of them work
anywhere, and this file contains no full key, so GitHub's own secret
scanning will not block you from pushing the project.
"""

import secrets
import shutil
import string
import subprocess
import sys
from pathlib import Path

ALNUM = string.ascii_letters + string.digits


def rand(n: int, alphabet: str = ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Demo Dev", "-c", "user.email=demo@example.com", *args],
        cwd=repo, check=True, capture_output=True,
    )


def write(repo: Path, rel: str, text: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def main(target: str = "demo-leaky-repo") -> Path:
    repo = Path(target).resolve()
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")

    # 1. Hardcoded Stripe key, plus placeholders that must NOT count as real.
    write(repo, "app/payments.py", f'import stripe\n\nstripe.api_key = "{"sk_" + "live_" + rand(24)}"\n')
    write(repo, "config/settings.py", 'import os\n\nOPENAI_API_KEY = os.getenv("OPENAI_API_KEY")\n')
    write(repo, ".env.example",
          "OPENAI_API_KEY=sk-your-openai-key-here\n"
          "MONGODB_URI=mongodb+srv://user:<password>@cluster.example.net/app\n")
    write(repo, "docs/aws-setup.md",
          "Put your keys in ~/.aws/credentials, for example:\n\n"
          f"aws_access_key_id = {'AKIA' + 'IOSFODNN7EXAMPLE'}\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "Add payment service")

    # 2. The real .env gets committed by mistake.
    write(repo, ".env",
          f"MONGODB_URI=mongodb+srv://admin:{rand(16)}@cluster0.{rand(5).lower()}.mongodb.net/prod\n"
          f"NEXTAUTH_SECRET={rand(32, ALNUM + '_-')}\n"
          f"ELEVENLABS_API_KEY={rand(32, '0123456789abcdef')}\n")
    git(repo, "add", ".env")
    git(repo, "commit", "-q", "-m", "Add env config")

    # 3. The "fix": delete .env and ignore it. History still has it.
    git(repo, "rm", "-q", ".env")
    write(repo, ".gitignore", ".env\n")
    git(repo, "add", ".gitignore")
    git(repo, "commit", "-q", "-m", "Remove .env and ignore it")

    # 4. A deploy script with a token, and a test against a local database.
    write(repo, "scripts/deploy.sh", f"#!/bin/sh\nGITHUB_TOKEN={'ghp' + '_' + rand(36)}\n./release.sh\n")
    write(repo, "tests/test_db.py", 'TEST_DB = "postgres://dev:password123@localhost:5432/test"\n')  # leaksweep:ignore
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "Add deploy script and db test")

    # A real .env on disk that git ignores: safe, so LeakSweep must NOT report it.
    write(repo, ".env", f"NEXTAUTH_SECRET={rand(32)}\n")

    print(f"Demo repo ready: {repo}")
    print(f"Now run:  python -m leaksweep scan {repo}")
    return repo


if __name__ == "__main__":
    main(*sys.argv[1:])
