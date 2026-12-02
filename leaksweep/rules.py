"""Detection rules: what a leaked secret looks like.

Two kinds of rules:

1. Provider rules match formats with a fixed prefix, like AWS keys that
   always start with AKIA. A prefix makes them precise: random text almost
   never starts with "AKIA" followed by exactly 16 capitals and digits.

2. The generic rule matches assignments such as API_KEY = "...". It catches
   secrets from any provider, but it also matches lots of harmless values,
   so it needs a minimum entropy (randomness) and the triage step to filter
   out placeholders.

Every pattern has a named group called `secret`, the part we report.
"""

import re
from dataclasses import dataclass

SEVERITIES = ["info", "low", "medium", "high", "critical"]


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    pattern: re.Pattern
    severity: str
    min_entropy: float = 0.0
    remediation: str = ""


ROTATE = "Revoke this credential and create a new one before anything else."

RULES = [
    Rule(
        id="private-key",
        name="Private key",
        pattern=re.compile(
            r"(?P<secret>-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)"
        ),
        severity="critical",
        remediation="Generate a new key pair and remove the old public key everywhere it is trusted.",
    ),
    Rule(
        id="aws-access-key-id",
        name="AWS access key ID",
        pattern=re.compile(r"\b(?P<secret>(?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        severity="critical",
        remediation="Deactivate the key in AWS IAM, create a new one, then check CloudTrail for any use.",
    ),
    Rule(
        id="github-token",
        name="GitHub token",
        pattern=re.compile(
            r"\b(?P<secret>(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b"
        ),
        severity="critical",
        remediation="Delete the token under GitHub Settings > Developer settings and create a new one.",
    ),
    Rule(
        id="stripe-live-key",
        name="Stripe live secret key",
        pattern=re.compile(r"\b(?P<secret>(?:sk|rk)_live_[A-Za-z0-9]{24,99})\b"),
        severity="critical",
        remediation="Roll the key in the Stripe dashboard. Live keys can move real money.",
    ),
    Rule(
        id="stripe-test-key",
        name="Stripe test key",
        pattern=re.compile(r"\b(?P<secret>sk_test_[A-Za-z0-9]{24,99})\b"),
        severity="low",
        remediation="Test keys cannot move money, but roll it anyway so nobody can spam your test account.",
    ),
    Rule(
        id="anthropic-key",
        name="Anthropic API key",
        pattern=re.compile(r"\b(?P<secret>sk-ant-[A-Za-z0-9_\-]{32,})"),
        severity="high",
        remediation=ROTATE + " Anyone holding it can run up usage on your account.",
    ),
    Rule(
        id="openai-key",
        name="OpenAI API key",
        pattern=re.compile(r"\b(?P<secret>sk-(?!ant-)(?:proj-)?[A-Za-z0-9_\-]{32,})"),
        severity="high",
        remediation=ROTATE + " Anyone holding it can run up usage on your account.",
    ),
    Rule(
        id="google-api-key",
        name="Google API key",
        pattern=re.compile(r"\b(?P<secret>AIza[0-9A-Za-z_\-]{35})"),
        severity="high",
        remediation="Delete or restrict the key in Google Cloud Console. These keys were long treated as "
        "public, but an unrestricted one can call paid APIs.",
    ),
    Rule(
        id="slack-token",
        name="Slack token",
        pattern=re.compile(r"\b(?P<secret>xox[baprs]-[A-Za-z0-9-]{10,})"),
        severity="high",
        remediation=ROTATE,
    ),
    Rule(
        id="db-connection-string",
        name="Database URL with password",
        # The secret is only the password; the host tells triage whether it is a local dev database.
        pattern=re.compile(
            r"(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s:/@'\"]+:"
            r"(?P<secret>[^\s@/'\"]+)@(?P<host>[^\s/'\":?]+)"
        ),
        severity="high",
        remediation="Change the database user's password, then check who connected recently.",
    ),
    Rule(
        id="jwt",
        name="JSON Web Token",
        pattern=re.compile(
            r"\b(?P<secret>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
        ),
        severity="medium",
        remediation="If this token is still valid, change the signing secret so every old token stops working.",
    ),
    Rule(
        id="generic-secret",
        name="Hardcoded secret in an assignment",
        pattern=re.compile(
            r"(?i)(?P<name>[A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|passwd|password|"
            r"private[_-]?key|access[_-]?key)[A-Za-z0-9_.-]*)['\"]?\s*[:=]\s*"
            r"(?P<quote>['\"]?)(?P<secret>[A-Za-z0-9_\-+/=.]{8,})"
        ),
        severity="medium",
        min_entropy=3.0,
        remediation=ROTATE + " Move the value into an environment variable that is never committed.",
    ),
]

# Source files where an unquoted value after `token =` is code, not a literal.
CODE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".go", ".rb",
    ".php", ".cs", ".swift", ".dart", ".c", ".cpp", ".rs", ".scala",
}
