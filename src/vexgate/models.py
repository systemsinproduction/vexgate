"""Core data models for vexgate findings, human decisions, state memory, and gate evaluations."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.UNKNOWN: 0,
        }[self]

    @classmethod
    def parse(cls, value: str | None) -> "Severity":
        if not value:
            return cls.UNKNOWN
        v = str(value).strip().upper()
        aliases = {
            "CRITICAL": cls.CRITICAL,
            "CRIT": cls.CRITICAL,
            "HIGH": cls.HIGH,
            "ERROR": cls.HIGH,
            "MEDIUM": cls.MEDIUM,
            "MODERATE": cls.MEDIUM,
            "MED": cls.MEDIUM,
            "WARNING": cls.MEDIUM,
            "WARN": cls.MEDIUM,
            "LOW": cls.LOW,
            "NOTE": cls.LOW,
            "INFO": cls.LOW,
            "NEGLIGIBLE": cls.LOW,
        }
        return aliases.get(v, cls.UNKNOWN)

    @classmethod
    def parse_threshold(cls, value: str) -> "Severity":
        """Strictly parse a CLI/CI --fail-on threshold (rejects typos instead of defaulting to UNKNOWN)."""
        v = str(value or "").strip().upper()
        allowed = {
            "CRITICAL": cls.CRITICAL,
            "HIGH": cls.HIGH,
            "MEDIUM": cls.MEDIUM,
            "LOW": cls.LOW,
        }
        if v not in allowed:
            raise ValueError(
                f"Invalid --fail-on severity '{value}'. Must be one of: CRITICAL, HIGH, MEDIUM, LOW."
            )
        return allowed[v]


class FindingCategory(str, Enum):
    VULN = "vuln"
    MISCONFIG = "misconfig"
    # Enum label for secret-detection findings, not a credential.
    SECRET = "secret"  # nosec B105
    SAST = "sast"

    @classmethod
    def parse(cls, value: str | None) -> "FindingCategory":
        if not value:
            return cls.VULN
        v = str(value).strip().lower()
        for member in cls:
            if member.value == v:
                return member
        return cls.VULN


# Standard OpenVEX v0.2.0 justifications for status == "not_affected"
OPENVEX_JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)


class DecisionStatus(str, Enum):
    NOT_AFFECTED = "not_affected"
    ACCEPTED_RISK = "accepted_risk"
    UNDER_INVESTIGATION = "under_investigation"
    FIXED = "fixed"


class FindingOutcome(str, Enum):
    REGRESSED = "REGRESSED"    # Previously fixed/regressed in state or marked fixed -> ALWAYS fails gate
    EXPIRED = "EXPIRED"        # Accepted risk or investigation deadline passed -> ALWAYS fails gate
    NEW = "NEW"                # Never seen before -> fails if severity >= fail_on
    OPEN = "OPEN"              # Seen previously and still unreviewed -> fails if >= fail_on (unless allow_existing_open)
    SUPPRESSED = "SUPPRESSED"  # Covered by valid not_affected or unexpired accepted_risk/under_investigation
    FIXED = "FIXED"            # Previously active in state for active scanner, absent in current scan


@dataclass(frozen=True)
class Finding:
    """Normalized security finding from SARIF, Trivy, Grype, OSV-Scanner, npm audit, or pip-audit."""
    fingerprint: str
    rule_id: str                 # e.g. CVE-2025-1234, GHSA-..., DS-0002, or SAST rule ID
    title: str
    severity: Severity
    scanner: str                 # e.g. trivy, grype, gitleaks, semgrep, osv-scanner, npm-audit, pip-audit
    target: str                  # e.g. requirements.txt, os:debian-12, app/auth.py
    category: FindingCategory = FindingCategory.VULN
    package: str = ""            # canonical lowercase package name (PEP 503 for PyPI)
    installed_version: str = ""
    fixed_version: str = ""
    purl: str = ""               # e.g. pkg:pypi/requests@2.31.0
    line: int | None = None
    message: str = ""
    help_uri: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["category"] = self.category.value
        return d


@dataclass
class Decision:
    """A Git-tracked human triage decision that rescans NEVER overwrite."""
    fingerprint: str
    status: DecisionStatus
    reason: str
    rule_id: str = ""
    target: str = ""
    package: str = ""
    category: str = ""
    justification: str = ""      # OpenVEX justification when status == not_affected
    expires_on: str | None = None  # YYYY-MM-DD (required for accepted_risk AND under_investigation)
    owner: str = ""
    decided_at: str = ""         # Full UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ) or legacy YYYY-MM-DD
    allow_regression: bool = False  # Explicitly permit suppressing a previously fixed finding

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "fingerprint": self.fingerprint,
            "status": self.status.value,
            "rule_id": self.rule_id,
            "target": self.target,
        }
        if self.category:
            out["category"] = self.category
        if self.package:
            out["package"] = self.package
        if self.justification:
            out["justification"] = self.justification
        if self.expires_on:
            out["expires_on"] = self.expires_on
        out["reason"] = self.reason
        if self.owner:
            out["owner"] = self.owner
        if self.decided_at:
            out["decided_at"] = self.decided_at
        if self.allow_regression:
            out["allow_regression"] = True
        return out


@dataclass
class EvaluatedFinding:
    finding: Finding
    outcome: FindingOutcome
    blocking: bool
    decision: Decision | None = None
    note: str = ""
    expiring_soon: bool = False
    days_remaining: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding": self.finding.to_dict(),
            "outcome": self.outcome.value,
            "blocking": self.blocking,
            "decision": self.decision.to_dict() if self.decision else None,
            "note": self.note,
            "expiring_soon": self.expiring_soon,
            "days_remaining": self.days_remaining,
        }


@dataclass
class GateReport:
    """Complete result of evaluating current scan findings against Git decision memory & state."""
    evaluated_at: str
    fail_on: Severity
    scanners: list[str]
    items: list[EvaluatedFinding] = field(default_factory=list)
    fixed_items: list[dict[str, Any]] = field(default_factory=list)
    warn_expiring_days: int = 7

    @property
    def blocking_items(self) -> list[EvaluatedFinding]:
        return [x for x in self.items if x.blocking]

    @property
    def expiring_soon_items(self) -> list[EvaluatedFinding]:
        return [x for x in self.items if x.expiring_soon]

    @property
    def passed(self) -> bool:
        return len(self.blocking_items) == 0

    def counts(self) -> dict[str, int]:
        c = {
            "REGRESSED": 0,
            "EXPIRED": 0,
            "NEW": 0,
            "OPEN": 0,
            "SUPPRESSED": 0,
            "FIXED": len(self.fixed_items),
            "BLOCKING": 0,
            "EXPIRING_SOON": 0,
            "TOTAL_ACTIVE": len(self.items),
        }
        for it in self.items:
            c[it.outcome.value] = c.get(it.outcome.value, 0) + 1
            if it.blocking:
                c["BLOCKING"] += 1
            if it.expiring_soon:
                c["EXPIRING_SOON"] += 1
        return c

    def to_dict(self) -> dict[str, Any]:
        return {
            "evaluated_at": self.evaluated_at,
            "fail_on": self.fail_on.value,
            "warn_expiring_days": self.warn_expiring_days,
            "passed": self.passed,
            "scanners": self.scanners,
            "counts": self.counts(),
            "items": [x.to_dict() for x in self.items],
            "fixed_items": self.fixed_items,
        }
