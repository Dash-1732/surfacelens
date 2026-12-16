"""Core data model: severities, findings and scan results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity: {value!r}") from None

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    """A single observation about the target.

    ``id`` is stable across runs (e.g. ``headers.hsts.missing``) so results can be
    diffed, suppressed or mapped to SARIF rules.
    """

    id: str
    title: str
    severity: Severity
    description: str
    remediation: str = ""
    evidence: str = ""
    references: tuple[str, ...] = ()
    cwe: int | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = str(self.severity)
        data["references"] = list(self.references)
        return data


@dataclass
class CheckError:
    check: str
    message: str


@dataclass
class ScanResult:
    target: str
    started_at: str
    duration_s: float
    findings: list[Finding] = field(default_factory=list)
    errors: list[CheckError] = field(default_factory=list)
    checks_run: list[str] = field(default_factory=list)
    profile: str = ""
    # findings that exist but are outside the owner's control, with the reason
    not_applicable: list[tuple[Finding, str]] = field(default_factory=list)

    @property
    def score(self) -> int:
        from .scoring import score

        return score(self.findings)

    @property
    def grade(self) -> str:
        from .scoring import grade

        return grade(self.score)

    def counts(self) -> dict[str, int]:
        out = {str(s): 0 for s in Severity}
        for f in self.findings:
            out[str(f.severity)] += 1
        return out

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity, f.id))

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "duration_s": round(self.duration_s, 3),
            "score": self.score,
            "grade": self.grade,
            "counts": self.counts(),
            "checks_run": self.checks_run,
            "profile": self.profile,
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "not_applicable": [{**f.to_dict(), "reason": r} for f, r in self.not_applicable],
            "errors": [asdict(e) for e in self.errors],
        }
