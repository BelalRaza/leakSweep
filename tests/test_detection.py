from leaksweep.entropy import shannon_entropy
from leaksweep.scanner import match_line
from leaksweep.triage import PLACEHOLDER, REAL, REVIEW, triage
from leaksweep.rules import RULES

from conftest import fake

RULE = {r.id: r for r in RULES}


def ids(line, path="app.env"):
    return [rule.id for rule, _, _ in match_line(line, path)]


# --- entropy -------------------------------------------------------------

def test_entropy_known_values():
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("ab") == 1.0
    assert shannon_entropy("abcd") == 2.0
    assert shannon_entropy(fake("", 32)) > 4.0


# --- rules ---------------------------------------------------------------

def test_provider_rules_match_their_formats():
    assert ids(f"key = {fake('AKIA', 16, '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ')}") == ["aws-access-key-id"]
    assert ids(f"token: {fake('ghp' + '_', 36)}") == ["github-token"]
    assert ids(f"STRIPE={fake('sk_' + 'live_', 24)}") == ["stripe-live-key"]
    assert ids(f"k={fake('AIza', 35)}") == ["google-api-key"]
    assert ids("-----BEGIN RSA PRIVATE KEY-----") == ["private-key"]  # leaksweep:ignore


def test_provider_rule_wins_over_generic_on_same_text():
    # Both rules could match; we want one finding, from the more precise rule.
    assert ids(f"OPENAI_API_KEY={fake('sk-proj-', 40)}") == ["openai-key"]


def test_generic_rule_skips_unquoted_code_but_catches_env_files():
    assert ids("api_key = load_key_from_vault", path="app.py") == []
    assert ids(f"API_KEY={fake('', 32)}", path=".env") == ["generic-secret"]
    assert ids(f'api_key = "{fake("", 32)}"', path="app.py") == ["generic-secret"]


def test_db_url_captures_password_and_host():
    [(rule, secret, extras)] = list(match_line("postgres://app:s3cr3tPw@db.prod.internal:5432/x", "x.env"))  # leaksweep:ignore
    assert rule.id == "db-connection-string"
    assert (secret, extras["host"]) == ("s3cr3tPw", "db.prod.internal")


def test_generic_rule_records_the_variable_name():
    [(_, _, extras)] = list(match_line(f"NEXTAUTH_SECRET={fake('', 32)}", ".env"))
    assert extras["variable"] == "NEXTAUTH_SECRET"


# --- triage --------------------------------------------------------------

def test_documented_example_key_is_placeholder():
    verdict, severity, _ = triage(RULE["aws-access-key-id"], "AKIA" + "IOSFODNN7EXAMPLE", "README.md")
    assert (verdict, severity) == (PLACEHOLDER, "info")


def test_placeholder_text_and_env_references_are_placeholders():
    assert triage(RULE["generic-secret"], "your-api-key-here", ".env")[0] == PLACEHOLDER
    assert triage(RULE["generic-secret"], "process.env.API_KEY", "a.yml")[0] == PLACEHOLDER
    assert triage(RULE["generic-secret"], "aaaaaaaabbbb", ".env")[0] == PLACEHOLDER


def test_low_entropy_generic_value_is_placeholder():
    # 5 distinct characters, but "a" dominates, so entropy is only about 1.6
    verdict, _, reasons = triage(RULE["generic-secret"], "aaaaaaaabcde", ".env")
    assert verdict == PLACEHOLDER and "entropy" in reasons[0]


def test_local_database_and_test_files_need_review():
    verdict, severity, _ = triage(RULE["db-connection-string"], "Zx81Kq2Lw0", "config.env", host="localhost")
    assert (verdict, severity) == (REVIEW, "low")
    verdict, _, _ = triage(RULE["stripe-live-key"], fake("sk_" + "live_", 24), "tests/test_pay.py")
    assert verdict == REVIEW


def test_template_variables_are_placeholders():
    for value in ("${DB_PASS}", "{password}", "{{ token }}", "$SECRET_KEY"):
        assert triage(RULE["db-connection-string"], value, "deploy.yml")[0] == PLACEHOLDER


def test_ignore_marker_skips_the_line():
    line = f"API_KEY={fake('', 32)}  # leaksweep:" + "ignore"
    assert ids(line) == []


def test_random_provider_key_is_real():
    verdict, severity, _ = triage(RULE["github-token"], fake("ghp" + "_", 36), "deploy.sh")
    assert (verdict, severity) == (REAL, "critical")
