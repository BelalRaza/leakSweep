"""Turn findings into a report a person can act on, in Markdown or JSON.

Rule one of security reporting: never print the full secret. A report gets
pasted into tickets, chats and emails, and a report holding raw keys becomes
the next leak. We show just enough characters to recognise the key.
"""

import json
from datetime import date

from .triage import PLACEHOLDER, REAL, REVIEW

HISTORY_SECTION = [
    "## How to clean git history",
    "",
    "Deleting a file only adds a new commit; the old snapshot with the secret stays in `.git`.",
    "",
    "1. **Rotate first.** Forks, old clones and caches may already hold the secret, and no cleanup reaches them.",
    "2. Put each leaked value on its own line in `replacements.txt`, then run "
    "`git filter-repo --replace-text replacements.txt` (BFG Repo Cleaner also works).",
    "3. Force push every branch and tag, and ask anyone with a clone to clone again.",
    "",
]


def steps(f) -> list[str]:
    """The fix for one finding, in the order it should be done."""
    if f.verdict == PLACEHOLDER:
        return []
    out = []
    if f.verdict == REVIEW:
        out.append("Check whether this is a real credential. If it is only a dev default, you can leave it.")
    out.append(f.rule.remediation)
    if f.in_current_files:
        out.append(f"Delete it from `{f.path}` and read it from an environment variable instead.")
    if f.commit:
        out.append("Remove it from git history (see 'How to clean git history' below).")
    return out


def mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    hidden = min(len(secret) - 6, 12)
    return secret[:4] + "*" * hidden + secret[-2:]


def short(commit: str | None) -> str:
    return commit[:7] if commit else ""


def where(f) -> str:
    state = "still in current files" if f.in_current_files else "only in git history"
    return f"`{f.path}` line {f.line} ({state})"


def summary_counts(findings):
    return {v: sum(1 for f in findings if f.verdict == v) for v in (REAL, REVIEW, PLACEHOLDER)}


def headline(findings) -> str:
    real = [f for f in findings if f.verdict == REAL]
    if not real:
        if any(f.verdict == REVIEW for f in findings):
            return "No secrets that look real, but a person should check the 'needs review' items below."
        return "No secrets found that look real."
    hidden = sum(1 for f in real if f.only_in_history)
    noun = "secret needs" if len(real) == 1 else "secrets need"
    text = f"**{len(real)} {noun} rotation now.**"
    if hidden:
        text += f" {hidden} of them {'was' if hidden == 1 else 'were'} deleted from the files but {'is' if hidden == 1 else 'are'} still in git history."
    return text


def to_markdown(result, show_placeholders: bool = True) -> str:
    findings = result.findings
    actionable = [f for f in findings if f.verdict != PLACEHOLDER]
    placeholders = [f for f in findings if f.verdict == PLACEHOLDER]
    counts = summary_counts(findings)
    scope = f"{result.files_scanned} tracked files"
    scope += f", {result.commits_scanned} commits on all branches" if result.history_scanned else ", history not scanned"

    out = [
        "# LeakSweep report",
        "",
        f"**Target:** `{result.root}`  ",
        f"**Scanned:** {scope}  ",
        f"**Date:** {date.today().isoformat()}",
        "",
        "## Summary",
        "",
        headline(findings),
        "",
        "| Verdict | Count |",
        "|---|---|",
        *[f"| {verdict} | {n} |" for verdict, n in counts.items()],
        "",
    ]

    if actionable:
        out += [
            "## Findings",
            "",
            "| # | Severity | Verdict | Type | Location | Secret |",
            "|---|---|---|---|---|---|",
        ]
        for i, f in enumerate(actionable, 1):
            loc = f"{f.path}:{f.line}" + (" (history)" if f.only_in_history else "")
            out.append(
                f"| {i} | {f.severity.upper()} | {f.verdict} | {f.label} | `{loc}` | `{mask(f.secret)}` |"
            )
        out += ["", "## Details", ""]
        for i, f in enumerate(actionable, 1):
            out += [f"### {i}. {f.label}: {f.severity.upper()}, {f.verdict}", ""]
            out.append(f"- **Where:** {where(f)}")
            if f.commit:
                out.append(f"- **First committed:** `{short(f.commit)}` on {f.date}")
            out.append(f"- **Why flagged:** {'; '.join(f.reasons)}")
            out.append(f"- **Entropy:** {f.entropy:.2f} bits per character")
            out.append("- **What to do:**")
            out += [f"  {n}. {step}" for n, step in enumerate(steps(f), 1)]
            out.append("")
        if any(f.commit for f in actionable):
            out += HISTORY_SECTION

    if show_placeholders and placeholders:
        out += ["## Ignored as placeholders", ""]
        for f in placeholders:
            out.append(f"- `{f.path}:{f.line}` {f.label}: {'; '.join(f.reasons)}")
        out.append("")

    out.append("_Secrets are masked on purpose: a report that prints full keys becomes the next leak._")
    return "\n".join(out) + "\n"


def to_json(result) -> str:
    data = {
        "target": result.root,
        "files_scanned": result.files_scanned,
        "commits_scanned": result.commits_scanned,
        "history_scanned": result.history_scanned,
        "summary": summary_counts(result.findings),
        "findings": [
            {
                "rule_id": f.rule.id,
                "type": f.rule.name,
                "variable": f.variable,
                "severity": f.severity,
                "verdict": f.verdict,
                "path": f.path,
                "line": f.line,
                "commit": f.commit,
                "date": f.date,
                "in_current_files": f.in_current_files,
                "secret_masked": mask(f.secret),
                "entropy": round(f.entropy, 2),
                "reasons": f.reasons,
                "steps": steps(f),
            }
            for f in result.findings
        ],
    }
    return json.dumps(data, indent=2) + "\n"
