"""Turns findings into patches, and keeps only patches that pass every check."""

from __future__ import annotations

import difflib
import hashlib
from collections import Counter, defaultdict
from pathlib import PurePosixPath

import hcl2

from . import knowledge
from .fixers import FIXERS
from .hcl import parse
from .llm import LLMError, PatchProposal, Proposer
from .models import Check, Finding, HealResult, Patch
from .scanner import kind_of, normalize, scan_files
from .scanners import yaml_files as yf
from .scanners.dockerfile import instructions
from .secrets import redact

MAX_ATTEMPTS = 3


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def make_diff(path: str, old: str, new: str) -> str:
    """Unified diff with secrets hidden, so it is safe to store and show."""
    lines = difflib.unified_diff(
        old.splitlines(keepends=True), new.splitlines(keepends=True), f"a/{path}", f"b/{path}"
    )
    return redact("".join(x if x.endswith("\n") else x + "\n" for x in lines))


def inventory(path: str, text: str) -> Counter[str]:
    """The things a fix must not delete. Removing a resource also removes its findings."""
    match kind_of(path):
        case "terraform":
            return Counter(f"{b.type} {b.address}" for b in parse(text))
        case "docker":
            keep = {"FROM": "stage", "CMD": "command", "ENTRYPOINT": "command", "COPY": "copy", "ADD": "copy",
                    "RUN": "run"}
            return Counter(keep[i.op] for i in instructions(text) if i.op in keep)
    docs = yf.load_all(text)
    out: Counter[str] = Counter()
    match yf.classify(path, docs):
        case "kubernetes":
            for obj in (o for d in docs if isinstance(d, dict) for o in yf.objects(d)):
                out[yf.object_name(obj)] += 1
                for c in yf.containers(yf.pod_spec(obj) or {}):
                    out[f"{yf.object_name(obj)}/{c.get('name')}"] += 1
        case "actions":
            for name, job in (docs[0].get("jobs") or {}).items():
                out[f"job {name}"] = 1
                out[f"steps in {name}"] = len(job.get("steps") or [])
        case "ansible":
            out.update(name for name, _ in yf.tasks(docs[0]))
    return out


def validate(files: dict[str, str], finding: Finding, new_text: str) -> list[Check]:
    """Check a patched file against the original. files must hold the file's whole directory."""
    path = finding.file
    checks: list[Check] = []

    def check(name: str, passed: bool, detail: str = "") -> None:
        checks.append(Check(name=name, passed=passed, detail="" if passed else detail))

    before, after = scan_files(files), scan_files({**files, path: new_text})
    error = next((e.message for e in after.errors if e.file == path), "")
    if not error and kind_of(path) == "terraform":
        try:
            hcl2.loads(new_text)
        except Exception as e:  # python-hcl2 exposes its parser's own exception types
            error = f"{type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}"
    check("Syntax is valid", not error, error)
    if error:
        return checks

    # Compare counts per rule: ids that contain a position can shift after an edit.
    old = Counter((f.file, f.rule_id) for f in before.findings)
    new = Counter((f.file, f.rule_id) for f in after.findings)
    key = (path, finding.rule_id)
    check("Finding is resolved", new[key] < old[key], f"{finding.rule_id} is still reported.")
    added = sorted(f"{rule} in {file}" for file, rule in new - old)
    check("No new findings", not added, ", ".join(added))
    lost = sorted(inventory(path, files[path]) - inventory(path, new_text))
    check("Nothing was deleted", not lost, "Missing: " + ", ".join(lost))
    return checks


def apply_edits(text: str, proposal: PatchProposal) -> str:
    for edit in proposal.edits:
        n = text.count(edit.old_text) if edit.old_text else 0
        if n != 1:
            raise ValueError(f"old_text must occur exactly once but occurs {n} times: {edit.old_text[:80]!r}")
        text = text.replace(edit.old_text, edit.new_text)
    return text


def remediate(files: dict[str, str], finding: Finding, llm: Proposer | None = None) -> tuple[Patch, str] | None:
    """Return a patch and the patched text, or None if there is nothing to propose."""
    text = files[finding.file]
    entries = knowledge.default().for_finding(finding)

    def build(new: str, checks: list[Check], source: str, note: str, model: str | None = None) -> tuple[Patch, str]:
        return Patch(
            finding=finding, source=source, model=model, explanation=redact(note),
            status="validated" if checks and all(c.passed for c in checks) else "rejected",
            diff=make_diff(finding.file, text, new), checks=checks, citations=[e.cite() for e in entries],
            base_sha256=_sha(text), result_sha256=_sha(new),
        ), new

    rejected = None
    fixer = FIXERS.get(finding.rule_id)
    if fixer and (fix := fixer(text, finding)):
        result = build(fix[0], validate(files, finding, fix[0]), "rule", fix[1])
        if result[0].status == "validated":
            return result
        rejected = result
    if llm is None:
        return rejected

    feedback = ""
    for _ in range(MAX_ATTEMPTS):
        proposal, model = llm.propose(text, finding, entries, feedback)
        if not proposal.can_fix or not proposal.edits:
            return rejected
        try:
            new = apply_edits(text, proposal)
            checks = validate(files, finding, new)
        except ValueError as e:
            new, checks = text, [Check(name="Edits apply", passed=False, detail=redact(str(e)))]
        rejected = build(new, checks, "llm", proposal.explanation, model)
        if rejected[0].status == "validated":
            return rejected
        failed = "; ".join(f"{c.name}: {c.detail}" for c in checks if not c.passed)
        feedback = f"\nYour last answer was rejected. Failed checks: {failed}\nTry again."
    return rejected


def heal(files: dict[str, str], llm: Proposer | None = None) -> HealResult:
    """Fix findings one at a time, checking each patch against the result of the ones before it."""
    files = normalize(files)
    before = scan_files(files)
    current = dict(files)
    patches: list[Patch] = []
    folders: dict[str, list[str]] = defaultdict(list)
    for path in files:
        folders[str(PurePosixPath(path).parent)].append(path)

    for paths in folders.values():
        given_up: set[str] = set()
        while True:
            scope = {p: current[p] for p in paths}
            finding = next((f for f in scan_files(scope).findings if f.id not in given_up), None)
            if finding is None:
                break
            try:
                result = remediate(scope, finding, llm)
            except LLMError:
                if not patches and not given_up:
                    raise  # nothing worked yet, so this is a setup problem the user should see
                result = None
            if result:
                patches.append(result[0])
            if result and result[0].status == "validated":
                current[finding.file] = result[1]  # the count of this rule fell, so the loop ends
            else:
                given_up.add(finding.id)

    after = scan_files(current)
    return HealResult(
        before=before, after=after, patches=patches, unresolved=after.findings,
        files={p: t for p, t in current.items() if t != files[p]},
    )
