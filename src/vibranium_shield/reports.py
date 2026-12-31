"""Threat model (Markdown), SARIF and pull request text."""

from __future__ import annotations

from collections import defaultdict
from typing import Any
from urllib.parse import quote

from . import __version__, knowledge
from .models import Finding, Patch, ScanResult, Severity, Stride
from .rules import RULES

_QUESTIONS = {
    Stride.SPOOFING: "Can someone pretend to be another user or service?",
    Stride.TAMPERING: "Can someone change code, data or images without being noticed?",
    Stride.REPUDIATION: "Can someone deny an action because there is no record?",
    Stride.INFO_DISCLOSURE: "Can someone read data they should not see?",
    Stride.DENIAL: "Can someone make the service unavailable?",
    Stride.ELEVATION: "Can someone gain more access than they were given?",
}
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0"}


def _cell(text: str) -> str:
    """Names and values come from scanned files, so stop them from adding Markdown or HTML."""
    for a, b in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ("|", "\\|"), ("\n", " "), ("[", "\\["), ("@", "&#64;")):
        text = text.replace(a, b)
    return text


def threat_model(result: ScanResult, target: str = "this project") -> str:
    """STRIDE threat model in which every threat points at the line that causes it."""
    groups: dict[Stride, list[Finding]] = defaultdict(list)
    for f in result.findings:
        groups[f.stride].append(f)
    counts = ", ".join(f"{n} {s}" for s, n in result.counts().items() if n) or "none"
    out = [f"# Threat model: {_cell(target)}", "",
           f"Files checked: {result.files_scanned}. Threats: {counts}.", "",
           "It covers configuration that Vibranium Shield has rules for. It does not cover application code,",
           "business logic or how the system is used, so a category without threats is not proof of safety.", ""]
    for stride in Stride:
        out += [f"## {stride.value}", "", _QUESTIONS[stride], ""]
        if not groups[stride]:
            out += ["No threats found by the current rules.", ""]
            continue
        out += ["| Severity | Threat | Asset | Evidence | Mitigation |", "| --- | --- | --- | --- | --- |"]
        out += [
            f"| {f.severity.value} | {_cell(f'{f.title}. {f.message}')} | {_cell(f.resource)} "
            f"| {_cell(f.file)}:{f.line} ({f.rule_id}) | {_cell(f.remediation)} |"
            for f in groups[stride]
        ]
        out.append("")
    if result.errors:
        out += ["## Not checked", "", "These files could not be read:", ""]
        out += [f"- {_cell(e.file)}: {_cell(e.message)}" for e in result.errors]
        out.append("")
    return "\n".join(out)


def sarif(result: ScanResult) -> dict[str, Any]:
    """SARIF 2.1.0, which GitHub code scanning shows inline on pull requests."""
    entries = knowledge.default().entries
    used = sorted({f.rule_id for f in result.findings})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Vibranium Shield", "version": __version__,
                "rules": [{
                    "id": r.id, "name": r.title, "shortDescription": {"text": r.title},
                    "help": {"text": r.remediation + "\n\n" + "\n".join(entries[s].title for s in r.standards)},
                    "properties": {"security-severity": _SARIF_SCORE[r.severity.value], "tags": ["security"]},
                } for r in (RULES[i] for i in used)],
            }},
            "results": [{
                "ruleId": f.rule_id, "ruleIndex": used.index(f.rule_id), "level": _SARIF_LEVEL[f.severity.value],
                "message": {"text": f"{f.title}: {f.message} {f.remediation}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": quote(f.file)}, "region": {"startLine": f.line}}}],
                "partialFingerprints": {"vshield/v1": f.id},
            } for f in result.findings],
        }],
    }


def pull_request(patches: list[Patch], unresolved: list[Finding], head: str) -> tuple[str, str]:
    """Title and body for a pull request that holds the validated patches."""
    good = [p for p in patches if p.status == "validated"]
    worst = max((p.finding.severity for p in good), key=lambda s: s.rank, default=Severity.LOW)
    plural = "" if len(good) == 1 else "s"
    title = f"Fix {len(good)} security finding{plural} (worst: {worst.value})"
    out = ["Vibranium Shield wrote these fixes. Each one passed the syntax, resolution, regression and",
           "deletion checks. **Read the review notes before you merge:** some changes affect running systems.", "",
           "| Severity | Finding | Where | Fix by | Review note |", "| --- | --- | --- | --- | --- |"]
    for p in good:
        f = p.finding
        out.append(f"| {f.severity.value} | {f.rule_id} {_cell(f.title)} | {_cell(f.file)}:{f.line} "
                   f"| {_cell(p.model or 'rule')} | {_cell(p.explanation)} |")
    cited = {c.id: c for p in good for c in p.citations if c.id in p.finding.standards}
    out += ["", "**Standards**", "", *(f"- [{c.title}]({c.url})" for c in cited.values())]
    if unresolved:
        out += ["", f"**Still open ({len(unresolved)})**", ""]
        out += [f"- {f.severity.value}: {f.rule_id} {_cell(f.title)}, {_cell(f.file)}:{f.line}" for f in unresolved]
    out += ["", f"Audit trail head: `{head}`"]
    return title, "\n".join(out)
