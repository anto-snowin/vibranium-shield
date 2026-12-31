"""Dockerfile rules."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from ..models import Finding
from ..rules import RULES
from ..secrets import is_literal_secret, is_secret_name
from .yaml_files import mutable_image

_ARCHIVE = re.compile(r"\.(?:tar|tgz|tbz2?|txz|tar\.\w+)(?:\s|$)")
_REMOTE = re.compile(r"https?://|git@|\.git(?:\s|#|$)")
_PIPE_TO_SHELL = re.compile(r"\b(?:curl|wget)\b[^|;&]{0,500}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")
_PAIR = re.compile(r"""([\w.-]+)=(?:"([^"]*)"|'([^']*)'|(\S*))""")


@dataclass
class Instruction:
    op: str
    args: str
    line: int  # 1-based


def instructions(text: str) -> list[Instruction]:
    out: list[Instruction] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start, stripped = i, lines[i].strip()
        i += 1
        if not stripped or stripped.startswith("#"):
            continue
        parts = [stripped]
        while parts[-1].endswith("\\") and i < len(lines):
            parts[-1] = parts[-1][:-1]
            if not lines[i].strip().startswith("#"):
                parts.append(lines[i].strip())
            else:
                parts.append("\\")
            i += 1
        op, _, args = " ".join(p for p in parts if p != "\\").partition(" ")
        out.append(Instruction(op.upper(), args.strip(), start + 1))
        # Skip heredoc bodies so their lines are not read as instructions.
        for word in re.findall(r"<<-?[\"']?(\w+)[\"']?", args) if op.upper() in {"RUN", "COPY"} else []:
            while i < len(lines) and lines[i].strip() != word:
                i += 1
            i += 1
    if not any(x.op == "FROM" for x in out):
        raise ValueError("no FROM instruction")
    return out


def plain_add(args: str) -> bool:
    return not (_REMOTE.search(args) or _ARCHIVE.search(args))


def scan_dockerfile(path: str, text: str) -> Iterator[Finding]:
    def hit(rule: str, at: int, message: str, where: str) -> Finding:
        return Finding.build(RULES[rule], path, at, where, message)

    stages: set[str] = set()
    user: str | None = None
    final_from = 1
    counts: dict[str, int] = {}
    for ins in instructions(text):
        n = counts[ins.op] = counts.get(ins.op, 0) + 1
        where = f"{ins.op}#{n}"
        if ins.op == "FROM":
            words = [w for w in ins.args.split() if not w.startswith("--")]
            image = words[0]
            if image not in stages and image != "scratch" and "$" not in image and mutable_image(image):
                yield hit("DF002", ins.line, f"{image} can change between builds.", where)
            if len(words) == 3 and words[1].lower() == "as":
                stages.add(words[2])
            user, final_from = None, ins.line
        elif ins.op == "USER":
            user = ins.args.split(":")[0].strip()
        elif ins.op == "ADD" and plain_add(ins.args):
            yield hit("DF003", ins.line, "ADD is used where COPY is enough.", where)
        elif ins.op in {"ENV", "ARG"}:
            pairs = [(m[1], m[2] or m[3] or m[4] or "") for m in _PAIR.finditer(ins.args)]
            if not pairs and ins.op == "ENV" and " " in ins.args:
                pairs = [tuple(ins.args.split(None, 1))]
            for name, value in pairs:
                if is_secret_name(name) and is_literal_secret(value):
                    yield hit("DF004", ins.line, f"{name} is stored in the image history.", f"{ins.op}.{name}")
        elif ins.op == "RUN" and _PIPE_TO_SHELL.search(ins.args):
            yield hit("DF005", ins.line, "The script runs without an integrity check.", where)
    if user in (None, "root", "0"):
        yield hit("DF001", final_from, "The final stage has no non-root USER.", "final stage")
