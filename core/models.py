from enum import Enum
from dataclasses import dataclass
from typing import Protocol
from datetime import datetime

class FileStatus(Enum):
    UNCHANGED = "Unchanged"
    MODIFIED = "Modified"
    MOVED_RENAMED = "Moved / Renamed"
    MISSING = "Missing"
    NEW = "New"
    SUSPECTED_ENCRYPTED = "Suspected Encrypted"
    SUSPECTED_RANSOM_NOTE = "Suspected Ransom Note"
    CANARY_TRIGGERED = "Canary Triggered"
    UNREADABLE = "Unreadable"
    UNVERIFIED = "Unverified"
    UNSTABLE = "Unstable"
    OUTDATED = "Outdated"


class ScanState(Enum):
    COMPLETE = "Complete"
    INCOMPLETE = "Incomplete"


class ThreatLevel(Enum):
    NORMAL = "Normal"
    SUSPICIOUS = "Suspicious"
    LIKELY_RANSOMWARE = "Likely Ransomware"


class TriageBucket(Enum):
    VERIFIED_HEALTHY = "Verified Healthy"
    COMPROMISED = "Compromised"
    REVIEW_NEEDED = "Review Needed"

@dataclass(frozen=True)
class FileRecord:
    rel_path: str
    sha256: str | None
    size: int
    mtime_ns: int
    status: FileStatus

@dataclass(frozen=True)
class DetectionFinding:
    rule_name: str
    rel_path: str | None
    threat_level: ThreatLevel
    reason: str
    evidence: str

@dataclass(frozen=True)
class ScanResult:
    root_path: str
    started_at: datetime
    completed_at: datetime
    state: ScanState
    files_scanned: int
    scanned_files: tuple[FileRecord, ...]
    findings: tuple[DetectionFinding, ...]

@dataclass(frozen=True)
class DiffFinding:
    rel_path: str
    status: FileStatus
    baseline_hash: str | None
    current_hash: str | None

class DetectionRule(Protocol):
    """Common interface for ransomware behavioral detection rules."""

    name: str

    def evaluate(
        self,
        baseline_data: tuple[FileRecord, ...],
        current_data: tuple[FileRecord, ...],
        diff_findings: tuple[DiffFinding, ...],
    ) -> tuple[DetectionFinding, ...]:
        ...