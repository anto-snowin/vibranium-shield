"""A small HCL reader that keeps source offsets.

python-hcl2 returns values without usable positions, and rewriting a file from its tree loses
comments. The rules need line numbers and the fixers need to edit in place, so this module only
locates blocks and attributes. python-hcl2 is still used to check the syntax of patched files.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_IDENT = re.compile(r"[A-Za-z_][\w-]*")
_HEREDOC = re.compile(r"<<-?\s*([A-Za-z_]\w*)[^\n]*\n")


class HclError(ValueError):
    pass


@dataclass
class Attr:
    name: str
    raw: str
    start: int  # offset of the name
    value_start: int
    value_end: int

    @property
    def literal(self) -> str | None:
        """The string value if this is a plain quoted string with no interpolation."""
        raw = self.raw.strip()
        if len(raw) >= 2 and raw[0] == raw[-1] == '"' and "${" not in raw and '"' not in raw[1:-1]:
            return raw[1:-1]
        return None


@dataclass
class Block:
    type: str
    labels: list[str]
    start: int
    body_start: int  # offset just after "{"
    end: int = 0  # offset of the closing "}"
    attrs: dict[str, Attr] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)

    @property
    def address(self) -> str:
        return ".".join(self.labels) if self.type == "resource" else ".".join([self.type, *self.labels])

    def children(self, type_: str) -> list[Block]:
        return [b for b in self.blocks if b.type == type_]

    def value(self, name: str) -> str | None:
        attr = self.attrs.get(name)
        return attr.raw.strip() if attr else None


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def mask(text: str) -> str:
    """Blank out comments, string contents and heredoc bodies, keeping every offset."""
    out = list(text)
    i, n = 0, len(text)

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if c == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise HclError("unterminated comment")
            blank(i, j + 2)
            i = j + 2
        elif c == '"':
            j = _string_end(text, i)
            blank(i + 1, j)
            i = j + 1
        elif c == "<" and (m := _HEREDOC.match(text, i)):
            close = re.compile(rf"^[ \t]*{m.group(1)}[ \t]*$", re.M).search(text, m.end())
            if not close:
                raise HclError("unterminated heredoc")
            blank(i, close.end())
            out[i] = "0"  # keep the value non-empty
            for k in range(i, close.end()):
                if out[k] == "\n":
                    out[k] = " "
            i = close.end()
        else:
            i += 1
    return "".join(out)


def _string_end(text: str, i: int) -> int:
    """Offset of the quote that closes the string opening at i, allowing nested ${ "..." }."""
    j, n = i + 1, len(text)
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
        elif c == '"':
            return j
        elif c == "\n":
            break
        elif text.startswith("${", j) or text.startswith("%{", j):
            if text[j - 1] == text[j]:  # "$${" is an escaped literal
                j += 2
                continue
            depth, j = 1, j + 2
            while j < n and depth:
                if text[j] == '"':
                    j = _string_end(text, j)
                elif text[j] == "{":
                    depth += 1
                elif text[j] == "}":
                    depth -= 1
                j += 1
        else:
            j += 1
    raise HclError("unterminated string")


def parse(text: str) -> list[Block]:
    masked = mask(text)
    root = Block("root", [], 0, 0)
    end = _body(text, masked, 0, root)
    if end != len(text):
        raise HclError(f"unexpected '}}' on line {line_of(text, end)}")
    return root.blocks


def _body(text: str, m: str, i: int, parent: Block) -> int:
    n = len(m)
    while i < n:
        if m[i].isspace() or m[i] in ",;":
            i += 1
            continue
        if m[i] == "}":
            return i
        ident = _IDENT.match(m, i)
        if not ident:
            raise HclError(f"unexpected {text[i]!r} on line {line_of(text, i)}")
        name, start, i = ident.group(), i, ident.end()
        labels: list[str] = []
        while True:
            while i < n and m[i] in " \t":
                i += 1
            if i >= n or m[i] == "\n":
                raise HclError(f"unexpected end of line {line_of(text, start)}")
            if m[i] == "=":
                value_start = i + 1
                while value_start < n and m[value_start] in " \t":
                    value_start += 1
                i = _value_end(m, value_start)
                stop = value_start + len(m[value_start:i].rstrip())
                # A masked string or heredoc can end in blanks, so trust the raw text there.
                raw_stop = value_start + len(text[value_start:i].rstrip())
                stop = max(stop, raw_stop) if text[value_start : value_start + 2] == "<<" else stop
                parent.attrs[name] = Attr(name, text[value_start:stop], start, value_start, stop)
                break
            if m[i] == "{":
                block = Block(name, labels, start, i + 1)
                block.end = _body(text, m, i + 1, block)
                if block.end >= n:
                    raise HclError(f"block opened on line {line_of(text, start)} is never closed")
                parent.blocks.append(block)
                i = block.end + 1
                break
            if m[i] == '"':
                close = m.index('"', i + 1)
                labels.append(text[i + 1 : close])
                i = close + 1
            elif label := _IDENT.match(m, i):
                labels.append(label.group())
                i = label.end()
            else:
                raise HclError(f"unexpected {text[i]!r} on line {line_of(text, i)}")
    return i


def _value_end(m: str, i: int) -> int:
    depth = 0
    while i < len(m):
        c = m[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif c == "\n" and depth == 0:
            return i
        i += 1
    if depth:
        raise HclError("unbalanced brackets")
    return i
