"""Finds the files to check and runs the matching rules on them."""

from __future__ import annotations

import os
import time
from collections import defaultdict
from pathlib import Path, PurePosixPath

from ruamel.yaml.error import YAMLError

from .models import Finding, ScanError, ScanResult
from .scanners.dockerfile import scan_dockerfile
from .scanners.terraform import scan_module
from .scanners.yaml_files import scan_yaml

SKIP_DIRS = {".git", ".terraform", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".vibranium"}
MAX_FILE_BYTES = 1_000_000


def kind_of(path: str) -> str | None:
    p = PurePosixPath(path)
    name = p.name.lower()
    if p.suffix == ".tf":
        return "terraform"
    if p.suffix in {".yml", ".yaml"}:
        return "yaml"
    if name in {"dockerfile", "containerfile"} or name.startswith("dockerfile.") or p.suffix == ".dockerfile":
        return "docker"
    return None


def normalize(files: dict[str, str]) -> dict[str, str]:
    """Use LF line endings everywhere. write_back restores CRLF where a file had it."""
    return {path: text.replace("\r\n", "\n") for path, text in files.items()}


def write_back(root: Path, files: dict[str, str]) -> None:
    base = root.resolve()
    base = base.parent if base.is_file() else base
    for rel, text in files.items():
        path = base / rel
        crlf = b"\r\n" in path.read_bytes()
        path.write_bytes((text.replace("\n", "\r\n") if crlf else text).encode())


def collect(root: Path) -> tuple[dict[str, str], list[ScanError]]:
    """Read every supported file under root, keyed by its POSIX path relative to root."""
    root = root.resolve()
    if not root.exists():
        raise FileNotFoundError(root)
    paths = [root] if root.is_file() else []
    base = root.parent if root.is_file() else root
    if root.is_dir():
        for folder, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            paths += [Path(folder, n) for n in sorted(names)]
    files: dict[str, str] = {}
    errors: list[ScanError] = []
    for path in paths:
        rel = path.relative_to(base).as_posix()
        if kind_of(rel) is None or path.is_symlink():
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                raise ValueError("file is larger than 1 MB")
            files[rel] = path.read_bytes().decode("utf-8")
        except (OSError, ValueError) as e:
            errors.append(ScanError(file=rel, message=str(e)))
    return normalize(files), errors


def scan_files(files: dict[str, str]) -> ScanResult:
    """Check in-memory files. A file that cannot be parsed is reported in errors, not dropped."""
    started = time.perf_counter()
    files = normalize(files)
    findings: list[Finding] = []
    errors: list[ScanError] = []
    modules: dict[str, dict[str, str]] = defaultdict(dict)
    scanned = 0

    def run(path: str, check) -> None:
        nonlocal scanned
        scanned += 1
        try:
            findings.extend(check())
        except (ValueError, YAMLError, TypeError, AttributeError, KeyError, RecursionError) as e:
            message = str(e).strip().splitlines()
            errors.append(ScanError(file=path, message=message[0] if message else type(e).__name__))

    for path, text in files.items():
        match kind_of(path):
            case "terraform":
                modules[str(PurePosixPath(path).parent)][path] = text
            case "yaml":
                run(path, lambda p=path, t=text: list(scan_yaml(p, t)))
            case "docker":
                run(path, lambda p=path, t=text: list(scan_dockerfile(p, t)))

    for module in modules.values():
        good = {}
        for path, text in module.items():
            before = len(errors)
            run(path, lambda p=path, t=text: list(scan_module({p: t})) and [])
            if len(errors) == before:
                good[path] = text
        try:
            findings.extend(scan_module(good))
        except ValueError as e:
            errors.append(ScanError(file=next(iter(good), "?"), message=str(e)))

    unique = {f.id: f for f in findings}
    ordered = sorted(unique.values(), key=lambda f: (-f.severity.rank, f.file, f.line, f.rule_id))
    return ScanResult(
        files_scanned=scanned,
        duration_ms=round((time.perf_counter() - started) * 1000, 2),
        findings=ordered,
        errors=errors,
    )
