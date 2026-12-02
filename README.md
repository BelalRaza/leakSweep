# LeakSweep

Find leaked secrets (API keys, tokens, database passwords, private keys) in a folder **and in every commit of its git history**, then decide which ones are real risks and which are only placeholders.

```
$ python -m leaksweep scan demo-leaky-repo

## Summary
**5 secrets need rotation now.** 3 of them were deleted from the files but are still in git history.

| # | Severity | Verdict      | Type                                   | Location            | Secret               |
|---|----------|--------------|----------------------------------------|---------------------|----------------------|
| 1 | CRITICAL | likely real  | Stripe live secret key                 | app/payments.py:3   | sk_l************jU   |
| 3 | HIGH     | likely real  | Database URL with password             | .env:1 (history)    | 4h6A**********IX     |
| 6 | INFO     | needs review | Database URL with password             | tests/test_db.py:1  | pass*****23          |
```

## Why

Developers commit secrets by accident all the time: a `.env` file, a key pasted into a script. The usual "fix" is to delete the file and add it to `.gitignore`, but git keeps every old snapshot, so anyone who clones the repo can still read the key with `git log -p`. Bots scan public repos for exactly this.

Finding candidate strings is the easy part. The hard part, and the part security teams spend their time on, is **triage**: is `sk-your-key-here` a real key? Is `AKIAIOSFODNN7EXAMPLE` (the key from the AWS docs)? LeakSweep answers that for each hit and explains why.

## What it does

- **12 detection rules**: AWS, GitHub, Stripe, OpenAI, Anthropic, Google, Slack, private keys, database URLs, JWTs, plus a generic `*_KEY / *_SECRET / *_TOKEN = value` rule.
- **Scans git history** on all branches, and reports which secrets were deleted but are still readable.
- **Skips gitignored files**: a secret in your local, ignored `.env` is not a leak.
- **Triage with reasons**: `likely real`, `needs review` or `likely placeholder`, using documented example keys, placeholder text, template variables (`${DB_PASS}`), environment references, Shannon entropy, local database hosts and test file paths.
- **Safe reports**: Markdown or JSON, with every secret masked (`sk_l************jU`).
- **CI ready**: exit code 1 when something at or above `--fail-on` is found.

No dependencies beyond Python 3.10+ and the `git` command.

## Quick start

```bash
# 1. Build a throwaway repo with planted fake secrets
python demo/make_demo_repo.py

# 2. Scan it
python -m leaksweep scan demo-leaky-repo

# 3. Scan one of your own repos (clone it fresh so you get full history)
git clone https://github.com/<you>/<repo>.git /tmp/myrepo
python -m leaksweep scan /tmp/myrepo -o leaksweep-report.md
```

Install as a command if you prefer: `pip install -e .` then `leaksweep scan PATH`.

## Options

| Option | Meaning |
|---|---|
| `--no-history` | Scan only the current files, not git history |
| `--format md\|json` | Report format (default `md`) |
| `-o FILE` | Write the report to a file instead of the screen |
| `--fail-on LEVEL` | Exit with code 1 if a non-placeholder finding is at or above `low`, `medium`, `high` (default) or `critical`; `never` always exits 0 |
| `--hide-placeholders` | Leave placeholders out of the Markdown report |

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` bad path.

## Ignoring an intentional fake secret

Add `leaksweep:ignore` anywhere on the line, usually in a comment:

```python
TEST_URL = "postgres://dev:pw@localhost/test"  # leaksweep:ignore
```

## Use it in CI

`.github/workflows/ci.yml` runs the tests and then scans this repo with itself:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0          # full history, so every commit is scanned
- run: python -m leaksweep scan . --fail-on low --hide-placeholders
```

## How it works

```
cli.py ──> scanner.scan()
              ├─ sources.current_files()   tracked files as they are now
              ├─ sources.history()         every line ever added, from `git log -p`
              ├─ match_line()              run rules.RULES on each line
              ├─ merge by (rule, secret)   one finding per secret, with first commit
              └─ triage.triage()           verdict, severity and reasons
           report.to_markdown() / to_json()   masked output
```

[LEARN.md](LEARN.md) walks through every concept the code uses, with examples and exercises.

## Limitations

- Pattern based: a secret in a format no rule knows, with no telling variable name, is missed.
- Line by line: a key split across lines is missed.
- It does not test whether a key still works. Doing that against keys you do not own is not okay, so that step is left to the key's owner.
- No scanning inside binaries or app packages (APK/IPA) yet.

## Project layout

```
leaksweep/
  rules.py     detection patterns and severities
  entropy.py   Shannon entropy
  sources.py   current files and git history
  scanner.py   matching, merging, findings
  triage.py    real vs placeholder decisions
  report.py    Markdown and JSON output, masking
  cli.py       command line
demo/make_demo_repo.py   builds a leaky demo repo
tests/                   20 pytest tests
```

Only scan repositories you own or have permission to test.
