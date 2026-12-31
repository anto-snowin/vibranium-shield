"""Command line interface: vshield."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
from pathlib import Path

from . import __version__, reports
from .drift import detect
from .github import GitHub, GitHubError, repo_prefix
from .lineage import Lineage
from .llm import LLMError, NebiusProposer, list_models
from .models import ScanResult, Severity
from .remediation import heal
from .scanner import collect, scan_files, write_back

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}


def _paint(text: str, severity: str) -> str:
    use = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    return f"{COLORS[severity]}{text}\033[0m" if use else text


def _load(path: str) -> tuple[Path, dict[str, str], list]:
    root = Path(path)
    files, errors = collect(root)
    return root, files, errors


def _print_scan(result: ScanResult) -> None:
    for f in result.findings:
        print(f"{_paint(f.severity.value.upper().ljust(8), f.severity.value)} {f.rule_id:7} {f.file}:{f.line}")
        print(f"         {f.title}: {f.message}\n         Fix: {f.remediation}")
    for e in result.errors:
        print(f"NOT CHECKED {e.file}: {e.message}", file=sys.stderr)
    counts = ", ".join(f"{n} {s}" for s, n in result.counts().items() if n) or "no findings"
    print(f"\n{result.files_scanned} files checked in {result.duration_ms:.0f} ms: {counts}")


def cmd_scan(args: argparse.Namespace) -> int:
    root, files, errors = _load(args.path)
    result = scan_files(files)
    result.errors += errors
    Lineage().record_scan(root.resolve().name, result)
    if args.format == "text":
        _print_scan(result)
    elif args.format == "json":
        print(result.model_dump_json(indent=2))
    else:
        print(json.dumps(reports.sarif(result), indent=2))
    limit = Severity(args.fail_on).rank if args.fail_on != "never" else 99
    if result.errors and args.fail_on != "never":
        return 1  # an unread file is not a clean file
    return int(any(f.severity.rank >= limit for f in result.findings))


def cmd_fix(args: argparse.Namespace) -> int:
    root, files, errors = _load(args.path)
    llm = None if args.no_llm else NebiusProposer.from_env()
    if llm is None and not args.no_llm:
        print("NEBIUS_API_KEY is not set, so only built-in fixes are used.\n", file=sys.stderr)
    result = heal(files, llm)
    run_id, head = Lineage().record_heal(root.resolve().name, result)
    for p in result.patches:
        f = p.finding
        print(f"{p.status.upper():9} {f.rule_id} {f.title} ({f.file}:{f.line}, fix by {p.model or 'rule'})")
        for c in p.checks:
            if not c.passed:
                print(f"          Failed: {c.name}. {c.detail}")
        if p.status == "validated":
            print(f"          Review: {p.explanation}\n\n{p.diff}")
    for e in errors + result.before.errors:
        print(f"NOT CHECKED {e.file}: {e.message}", file=sys.stderr)
    fixed = sum(p.status == "validated" for p in result.patches)
    print(f"{fixed} fixed, {len(result.unresolved)} still open. Audit run: {run_id}")
    for f in result.unresolved:
        print(f"  {f.severity.value:8} {f.rule_id} {f.file}:{f.line} {f.remediation}")

    if not result.files:
        return 0
    if args.pr:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if not token:
            raise GitHubError("Set GITHUB_TOKEN to open a pull request.")
        prefix = repo_prefix(root)
        title, body = reports.pull_request(result.patches, result.unresolved, head)
        url = GitHub(args.pr, token).open_pull_request(
            {prefix + p: files[p] for p in result.files}, {prefix + p: t for p, t in result.files.items()},
            title, body, f"vibranium-shield/{run_id}", args.base,
        )
        print(f"\nPull request: {url}")
    elif args.write:
        write_back(root, result.files)
        print(f"\nUpdated {len(result.files)} files.")
    else:
        print("\nNothing was changed. Use --write to update the files or --pr owner/repo to open a pull request.")
    return 0


def cmd_drift(args: argparse.Namespace) -> int:
    # PowerShell writes redirected output as UTF-16 or with a byte order mark.
    raw = Path(args.plan).read_bytes()
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    items = detect(json.loads(text))
    if args.format == "json":
        print(json.dumps([i.model_dump(mode="json") for i in items], indent=2))
    else:
        for i in items:
            print(f"{_paint(i.severity.value.upper().ljust(8), i.severity.value)} {i.address} was {i.action}")
            for c in i.changes:
                print(f"         {c.path}: {json.dumps(c.before)} -> {json.dumps(c.after)}")
            print(f"         {i.advice}")
        print(f"{len(items)} drifted resources")
    return int(bool(items))


def cmd_threat_model(args: argparse.Namespace) -> int:
    root, files, errors = _load(args.path)
    result = scan_files(files)
    result.errors += errors
    text = reports.threat_model(result, root.resolve().name)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8", newline="\n")
        print(f"Wrote {args.output}")
    else:
        print(text)
    return 0


def cmd_lineage(args: argparse.Namespace) -> int:
    log = Lineage()
    if args.action == "verify":
        state = log.verify()
        print(f"{state['events']} events, chain is intact. Head: {state['head']}" if state["valid"]
              else f"The chain is broken at event {state['broken_at']}.")
        return int(not state["valid"])
    for r in log.runs():
        left = "" if r["remaining"] is None else f", {r['remaining']} left after {r['patches']} patches"
        print(f"{r['run_id']}  {r['ts']}  {r['target']}: {r['found']} findings{left}")
    return 0


def cmd_models(args: argparse.Namespace) -> int:
    print("\n".join(list_models()))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    try:
        local = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        local = args.host == "localhost"
    if not local and not os.environ.get("VSHIELD_API_TOKEN"):
        print("Set VSHIELD_API_TOKEN before listening on a public address.", file=sys.stderr)
        return 2
    uvicorn.run("vibranium_shield.api:app", host=args.host, port=args.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vshield", description="Autonomous DevSecOps guardian")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(required=True, metavar="command")

    def command(name: str, fn, help_: str) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=help_)
        p.set_defaults(fn=fn)
        return p

    p = command("scan", cmd_scan, "report misconfigurations")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("--fail-on", choices=[*Severity, "never"], default="high", type=str,
                   help="exit with 1 at this severity or above (default: high)")
    p = command("fix", cmd_fix, "propose validated fixes")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--no-llm", action="store_true", help="use built-in fixes only")
    where = p.add_mutually_exclusive_group()
    where.add_argument("--write", action="store_true", help="update the files")
    where.add_argument("--pr", metavar="OWNER/REPO", help="open a pull request")
    p.add_argument("--base", help="base branch for --pr (default: the repository's default branch)")
    p = command("drift", cmd_drift, "report drift from terraform show -json")
    p.add_argument("plan")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p = command("threat-model", cmd_threat_model, "write a STRIDE threat model")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("-o", "--output")
    p = command("lineage", cmd_lineage, "show or verify the audit trail")
    p.add_argument("action", choices=["list", "verify"], nargs="?", default="list")
    command("models", cmd_models, "list the models your Nebius key can use")
    p = command("serve", cmd_serve, "run the API and dashboard")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles may default to a legacy code page
    args = parser.parse_args(argv)
    try:
        return args.fn(args)
    except (LLMError, GitHubError, OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
