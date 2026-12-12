"""Data models for audit findings, check errors, and overall scan results."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class Severity(str, Enum):
    """Risk severity levels ordered from highest to lowest priority."""

    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


# Used for sorting findings consistently (High first, then Medium, then Low).
SEVERITY_ORDER: dict[Severity, int] = {
    Severity.HIGH: 0,
    Severity.MEDIUM: 1,
    Severity.LOW: 2,
}


@dataclass(frozen=True)
class Finding:
    """Represents a single security risk or cost-waste issue found in Azure."""

    severity: Severity
    check_name: str
    resource_id: str
    region: str | None
    explanation: str
    suggested_fix: str

    def to_dict(self) -> dict[str, str | None]:
        """Convert the finding into a JSON-serializable dictionary."""
        return {
            "severity": self.severity.value,
            "check_name": self.check_name,
            "resource_id": self.resource_id,
            "region": self.region,
            "explanation": self.explanation,
            "suggested_fix": self.suggested_fix,
        }


@dataclass(frozen=True)
class CheckError:
    """Records a check that failed to run so partial results are still reported."""

    check_name: str
    error_message: str

    def to_dict(self) -> dict[str, str]:
        """Convert the check error into a JSON-serializable dictionary."""
        return {
            "check_name": self.check_name,
            "error_message": self.error_message,
        }


@dataclass
class ScanResult:
    """Aggregates all findings and errors produced by a single audit scan."""

    subscription_id: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[CheckError] = field(default_factory=list)
    demo_mode: bool = False
    scanned_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def counts_by_severity(self) -> dict[str, int]:
        """Return total finding counts grouped by High, Medium, and Low severity."""
        counts = {
            Severity.HIGH.value: 0,
            Severity.MEDIUM.value: 0,
            Severity.LOW.value: 0,
        }
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def sorted_findings(self) -> list[Finding]:
        """Return findings sorted from highest severity to lowest."""
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER[f.severity], f.check_name, f.resource_id),
        )

    def top_findings(self, limit: int = 5) -> list[Finding]:
        """Return the highest-priority findings up to the given limit."""
        return self.sorted_findings()[:limit]

    def to_dict(self) -> dict:
        """Convert the complete scan result into a JSON-serializable dictionary."""
        return {
            "subscription_id": self.subscription_id,
            "scanned_at": self.scanned_at,
            "demo_mode": self.demo_mode,
            "total_findings": len(self.findings),
            "counts_by_severity": self.counts_by_severity(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "errors": [e.to_dict() for e in self.errors],
        }
