import json

from leaksweep.cli import main
from leaksweep.report import mask, to_json, to_markdown
from leaksweep.scanner import scan
from leaksweep.triage import REAL

from conftest import commit, fake

STRIPE = fake("sk_" + "live_", 24)
TOKEN = fake("ghp" + "_", 36)


def test_secret_deleted_later_is_still_found_in_history(repo):
    commit(repo, {".env": f"STRIPE_KEY={STRIPE}\n"}, "add env")
    (repo / ".env").unlink()
    commit(repo, {".gitignore": ".env\n"}, "remove env")

    result = scan(repo)
    [finding] = [f for f in result.findings if f.verdict == REAL]
    assert finding.rule.id == "stripe-live-key"
    assert finding.only_in_history
    assert finding.commit is not None
    assert any("git history" in r for r in finding.reasons)
    assert result.commits_scanned == 2


def test_gitignored_file_on_disk_is_not_a_leak(repo):
    commit(repo, {".gitignore": ".env\n", "app.py": "print('hi')\n"})
    (repo / ".env").write_text(f"STRIPE_KEY={STRIPE}\n")
    assert scan(repo).findings == []


def test_secret_in_current_files_is_marked_present(repo):
    commit(repo, {"deploy.sh": f"GITHUB_TOKEN={TOKEN}\n"})
    [finding] = scan(repo).findings
    assert finding.in_current_files and not finding.only_in_history


def test_plain_folder_without_git_still_scans(tmp_path):
    (tmp_path / "app.py").write_text(f'key = "{STRIPE}"\n')
    result = scan(tmp_path)
    assert not result.history_scanned
    assert [f.rule.id for f in result.findings] == ["stripe-live-key"]


def test_reports_never_contain_the_raw_secret(repo):
    commit(repo, {"deploy.sh": f"GITHUB_TOKEN={TOKEN}\n"})
    result = scan(repo)
    markdown, js = to_markdown(result), to_json(result)
    assert TOKEN not in markdown and TOKEN not in js
    assert mask(TOKEN) in markdown
    assert json.loads(js)["summary"][REAL] == 1


def test_mask_keeps_only_a_few_characters():
    assert mask("short") == "*****"
    assert mask(TOKEN) == TOKEN[:4] + "*" * 12 + TOKEN[-2:]


def test_cli_exit_codes(repo, tmp_path_factory, capsys):
    commit(repo, {"deploy.sh": f"GITHUB_TOKEN={TOKEN}\n"})
    assert main(["scan", str(repo)]) == 1
    assert main(["scan", str(repo), "--fail-on", "never"]) == 0

    clean = tmp_path_factory.mktemp("clean")
    (clean / "README.md").write_text("Set API_KEY=your-key-here before running.\n")
    assert main(["scan", str(clean)]) == 0
    assert main(["scan", str(clean / "missing")]) == 2
