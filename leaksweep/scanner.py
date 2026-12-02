"""The scanner: run every rule on every line, then merge and triage the hits.

The same secret usually shows up more than once: in the current file and in
the commit that added it. We merge those into one finding per secret, and
record two facts an analyst cares about:

    in_current_files   is it still there right now?
    commit             which commit first put it into history?

A secret that is gone from the files but still in history is the classic
"I deleted my .env" mistake, and it is just as exposed as one still in the files.
"""

from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from . import sources
from .entropy import shannon_entropy
from .rules import CODE_EXTENSIONS, RULES, SEVERITIES, Rule
from .triage import PLACEHOLDER, triage

IGNORE_MARKER = "leaksweep:ignore"


@dataclass
class Finding:
    rule: Rule
    secret: str
    path: str
    line: int
    host: str | None = None
    variable: str | None = None  # e.g. NEXTAUTH_SECRET, for the generic rule
    commit: str | None = None
    date: str | None = None
    in_current_files: bool = False
    verdict: str = ""
    severity: str = ""
    reasons: list = field(default_factory=list)

    @property
    def entropy(self) -> float:
        return shannon_entropy(self.secret)

    @property
    def label(self) -> str:
        return f"{self.rule.name} ({self.variable})" if self.variable else self.rule.name

    @property
    def only_in_history(self) -> bool:
        return self.commit is not None and not self.in_current_files


@dataclass
class ScanResult:
    root: str
    findings: list
    files_scanned: int
    commits_scanned: int
    history_scanned: bool


def match_line(text: str, path: str):
    """Yield (rule, secret, extras) for every rule that fires on one line.

    extras holds optional named groups: `host` for database URLs and
    `name` (the variable name) for the generic rule.

    A line containing `leaksweep:ignore` is skipped. Use it for intentional
    fake secrets in tests, the same way gitleaks uses `gitleaks:allow`.
    """
    if IGNORE_MARKER in text:
        return
    seen_spans = []
    ext = PurePosixPath(path).suffix.lower()
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            span = m.span("secret")
            # A provider rule already claimed this text; skip the generic duplicate.
            if any(s[0] <= span[0] < s[1] for s in seen_spans):
                continue
            if rule.id == "generic-secret" and not m.group("quote") and ext in CODE_EXTENSIONS:
                continue  # `token = get_token()` in code is a function call, not a literal
            seen_spans.append(span)
            groups = m.groupdict()
            yield rule, m.group("secret"), {"host": groups.get("host"), "variable": groups.get("name")}


def scan(root, include_history: bool = True) -> ScanResult:
    root = Path(root).resolve()
    merged: dict[tuple, Finding] = {}
    files = set()

    for line in sources.current_files(root):
        files.add(line.path)
        for rule, secret, extras in match_line(line.text, line.path):
            key = (rule.id, secret)
            if key not in merged:
                merged[key] = Finding(rule, secret, line.path, line.number, **extras)
            merged[key].in_current_files = True

    stats = {"commits": 0}
    history_scanned = include_history and sources.is_git_repo(root)
    if history_scanned:
        # git log lists newest commits first, so the last hit we see is the oldest one.
        for line in sources.history(root, stats):
            for rule, secret, extras in match_line(line.text, line.path):
                key = (rule.id, secret)
                finding = merged.get(key)
                if finding is None:
                    finding = merged[key] = Finding(rule, secret, line.path, line.number, **extras)
                finding.commit, finding.date = line.commit, line.date
                if not finding.in_current_files:
                    finding.path, finding.line = line.path, line.number

    findings = []
    for f in merged.values():
        f.verdict, f.severity, f.reasons = triage(f.rule, f.secret, f.path, f.host)
        if f.only_in_history and f.verdict != PLACEHOLDER:
            f.reasons.append("deleted from the current files but still readable in git history")
        findings.append(f)

    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.path, f.line))
    return ScanResult(
        root=str(root),
        findings=findings,
        files_scanned=len(files),
        commits_scanned=stats["commits"],
        history_scanned=history_scanned,
    )
