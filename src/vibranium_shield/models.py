"""Data types shared by the scanners, the remediation engine, the API and the CLI."""

from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field, computed_field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


class Stride(StrEnum):
    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFO_DISCLOSURE = "Information disclosure"
    DENIAL = "Denial of service"
    ELEVATION = "Elevation of privilege"


class Rule(BaseModel):
    id: str
    title: str
    severity: Severity
    stride: Stride
    remediation: str
    standards: list[str] = Field(description="Ids of entries in knowledge.json")


class Finding(BaseModel):
    id: str
    rule_id: str
    title: str
    severity: Severity
    stride: Stride
    file: str
    line: int
    resource: str
    message: str
    remediation: str
    standards: list[str]

    @classmethod
    def build(cls, rule: Rule, file: str, line: int, resource: str, message: str) -> Finding:
        # The line is left out of the id so a finding keeps its id when code above it moves.
        digest = hashlib.sha256(f"{rule.id}|{file}|{resource}".encode()).hexdigest()[:12]
        return cls(
            id=digest,
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            stride=rule.stride,
            file=file,
            line=line,
            resource=resource,
            message=message,
            remediation=rule.remediation,
            standards=rule.standards,
        )


class ScanError(BaseModel):
    file: str
    message: str


class ScanResult(BaseModel):
    files_scanned: int
    duration_ms: float
    findings: list[Finding]
    errors: list[ScanError] = []

    @computed_field
    @property
    def counts_by_severity(self) -> dict[str, int]:
        return self.counts()

    def counts(self) -> dict[str, int]:
        return {s.value: sum(f.severity == s for f in self.findings) for s in Severity}


class Check(BaseModel):
    name: str
    passed: bool
    detail: str = ""


class Citation(BaseModel):
    id: str
    title: str
    url: str


class Patch(BaseModel):
    finding: Finding
    source: Literal["rule", "llm"]
    model: str | None = None
    status: Literal["validated", "rejected"]
    explanation: str
    diff: str
    checks: list[Check]
    citations: list[Citation] = []
    base_sha256: str
    result_sha256: str


class HealResult(BaseModel):
    before: ScanResult
    after: ScanResult
    patches: list[Patch]
    unresolved: list[Finding]
    files: dict[str, str] = Field(description="Patched content of each changed file")
