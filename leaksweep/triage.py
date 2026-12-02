"""Triage: is this a real secret, or a placeholder that only looks like one?

This is the judgement call a security analyst makes after a scanner fires.
A scanner that reports every "api_key = your-key-here" wastes people's time,
and people stop reading reports that are mostly noise. So each finding gets
a verdict:

    likely real          rotate it now
    needs review         probably low risk, but a human should look
    likely placeholder   not a real credential, shown only for completeness

Checks run from most certain to least certain, and the first decisive one wins.
"""

import re
from pathlib import PurePosixPath

from .entropy import shannon_entropy
from .rules import SEVERITIES

REAL = "likely real"
REVIEW = "needs review"
PLACEHOLDER = "likely placeholder"

# Example keys published in official documentation. Built from two parts so
# this file never contains the full key and other scanners do not flag it.
KNOWN_EXAMPLES = {
    "AKIA" + "IOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY",
}

PLACEHOLDER_MARKERS = (
    "example", "sample", "dummy", "placeholder", "your", "changeme", "change_me",
    "replace", "redacted", "insert", "xxxx", "1234", "<", ">", "...",
)

# Human-chosen words. If a real password looks like this it is weak; if it is
# a dev default it is harmless. Either way a person should decide, not the tool.
WEAK_WORDS = ("password", "passw0rd", "secret", "admin", "qwerty", "letmein", "welcome")

# Template variables like ${DB_PASS}, {{ token }} or {password} are filled in
# at runtime. The real value lives somewhere else, so this line is not a leak.
TEMPLATE_VAR = re.compile(r"\$\{|\{\{|\$\(|%\(|^\{[^}]*\}$|^\$[A-Za-z_]")

ENV_REFERENCE = re.compile(r"^(process\.env|os\.environ|os\.getenv|import\.meta\.env|env\.|settings\.)", re.I)
DOTTED_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "host.docker.internal", "db", "postgres", "mongo", "redis"}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture", "mocks", "examples", "example", "docs"}
TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")


def downgrade(severity: str) -> str:
    return SEVERITIES[max(0, SEVERITIES.index(severity) - 1)]


def is_test_or_template(path: str) -> bool:
    p = PurePosixPath(path)
    if any(part.lower() in TEST_DIRS for part in p.parts[:-1]):
        return True
    name = p.name.lower()
    return name.endswith(TEMPLATE_SUFFIXES) or name.startswith("test_") or ".test." in name or ".spec." in name


def triage(rule, secret: str, path: str, host: str | None = None):
    """Return (verdict, severity, reasons) for one finding."""
    reasons = []
    lowered = secret.lower()
    entropy = shannon_entropy(secret)

    if secret in KNOWN_EXAMPLES:
        return PLACEHOLDER, "info", ["this exact key is the published example from the provider's documentation"]

    if TEMPLATE_VAR.search(secret):
        return PLACEHOLDER, "info", ["is a template variable, filled in at runtime"]

    marker = next((m for m in PLACEHOLDER_MARKERS if m in lowered), None)
    if marker:
        return PLACEHOLDER, "info", [f"contains the placeholder text '{marker}'"]

    if len(set(secret)) <= 3:
        return PLACEHOLDER, "info", ["built from 3 or fewer distinct characters, so it is filler, not a key"]

    if rule.id == "generic-secret":
        if ENV_REFERENCE.match(secret):
            return PLACEHOLDER, "info", ["reads the value from the environment instead of hardcoding it"]
        if DOTTED_IDENTIFIER.match(secret):
            return PLACEHOLDER, "info", ["looks like a code reference (a.b.c), not a literal value"]

    if entropy < rule.min_entropy:
        return PLACEHOLDER, "info", [
            f"entropy {entropy:.2f} is below {rule.min_entropy:.1f}, too predictable for a generated key"
        ]

    severity = rule.severity
    verdict = REAL

    weak = next((w for w in WEAK_WORDS if w in lowered), None)
    if weak:
        verdict, severity = REVIEW, downgrade(severity)
        reasons.append(f"contains the word '{weak}': a weak real password or a dev default, a human must decide")

    if host and host.lower() in LOCAL_HOSTS:
        verdict, severity = REVIEW, "low"
        reasons.append(f"the database host '{host}' is a local development machine")

    if is_test_or_template(path):
        verdict, severity = REVIEW, downgrade(severity)
        reasons.append("found in a test, docs or template file")

    if verdict == REAL:
        reasons.append(f"matches the {rule.name} format with entropy {entropy:.2f}")

    return verdict, severity, reasons
