"""Reports infrastructure drift from a Terraform plan.

Terraform already compares state with the real infrastructure. This reads the resource_drift
section of `terraform show -json`, hides sensitive values and ranks each change.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel

from .models import Severity
from .secrets import is_literal_secret, is_secret_name

_SECURITY = re.compile(
    r"(?i)ingress|egress|cidr|acl|polic|encrypt|public|kms|role|security_group|permission|principal|http_tokens"
    r"|logging|versioning|tls|ssl"
)
HIDDEN = "(sensitive)"


class Change(BaseModel):
    path: str
    before: Any = None
    after: Any = None


class DriftItem(BaseModel):
    address: str
    action: str
    severity: Severity
    changes: list[Change]
    advice: str


def _compare(before: Any, after: Any, hide_b: Any, hide_a: Any, path: str = "") -> list[Change]:
    if before == after:
        return []
    key = re.sub(r"\[\d+\]$", "", path).rsplit(".", 1)[-1]
    if hide_b is True or hide_a is True or is_secret_name(key):
        return [Change(path=path, before=HIDDEN, after=HIDDEN)]
    if isinstance(before, dict) and isinstance(after, dict):
        out = []
        for k in sorted(before.keys() | after.keys()):
            out += _compare(before.get(k), after.get(k), _sub(hide_b, k), _sub(hide_a, k), f"{path}.{k}".lstrip("."))
        return out
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        out = []
        for i, (b, a) in enumerate(zip(before, after, strict=True)):
            out += _compare(b, a, _sub(hide_b, i), _sub(hide_a, i), f"{path}[{i}]")
        return out
    return [Change(path=path, before=_mask(before, hide_b), after=_mask(after, hide_a))]


def _sub(marks: Any, key: str | int) -> Any:
    if isinstance(marks, dict):
        return marks.get(key)
    if isinstance(marks, list) and isinstance(key, int) and key < len(marks):
        return marks[key]
    return marks is True


def _mask(value: Any, marks: Any) -> Any:
    if marks is True:
        return HIDDEN
    if isinstance(value, dict):
        return {k: HIDDEN if is_secret_name(k) and is_literal_secret(v) else _mask(v, _sub(marks, k))
                for k, v in value.items()}
    if isinstance(value, list):
        return [_mask(v, _sub(marks, i)) for i, v in enumerate(value)]
    return value


def detect(plan: dict[str, Any]) -> list[DriftItem]:
    if not isinstance(plan, dict) or "format_version" not in plan:
        raise ValueError("Not a Terraform plan. Create one with: terraform show -json plan.tfplan > plan.json")
    items = []
    for res in plan.get("resource_drift") or []:
        change = res.get("change") or {}
        if "delete" in (change.get("actions") or []):
            items.append(DriftItem(
                address=res["address"], action="deleted", severity=Severity.HIGH, changes=[],
                advice="Someone deleted this outside Terraform. Applying the plan creates it again.",
            ))
            continue
        changes = _compare(change.get("before"), change.get("after"),
                           change.get("before_sensitive"), change.get("after_sensitive"))
        if changes:
            risky = any(_SECURITY.search(c.path) for c in changes)
            items.append(DriftItem(
                address=res["address"], action="changed", severity=Severity.HIGH if risky else Severity.LOW,
                changes=changes,
                advice="Apply the plan to restore the configuration, or update the code if the change was intended.",
            ))
    return sorted(items, key=lambda d: (-d.severity.rank, d.address))
