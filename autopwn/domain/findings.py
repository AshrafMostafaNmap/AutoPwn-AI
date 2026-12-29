"""Findings: what scanners report (Observation) and the issue it is about (Finding).

An Observation is one scanner's report at one moment, in its own terms. A Finding is the
issue, identified by its fingerprint; it keeps every observation and has one state that only
`finding_state` changes.
"""
from __future__ import annotations

import enum
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from .hashing import sha256_text


class Band(enum.StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingStatus(enum.StrEnum):
    DETECTED = "detected"               # a scanner reported it; nothing proved it yet
    VALIDATED = "validated"             # a safe check or a retest reproduced it
    FALSE_POSITIVE = "false_positive"
    RISK_ACCEPTED = "risk_accepted"
    FIXED = "fixed"
    NOT_OBSERVED = "not_observed"       # the same scanner looked again and did not see it


class Verdict(enum.StrEnum):
    """What a safe check concluded (stage 6)."""
    CONFIRMED = "confirmed"
    NOT_CONFIRMED = "not_confirmed"
    INCONCLUSIVE = "inconclusive"


@dataclass
class Observation:
    scanner: str
    rule_id: str                        # the scanner's own id: nuclei template, NSE script, NVT, CVE
    title: str
    address: str = ""
    port: int | None = None
    protocol: str = "tcp"
    url: str = ""
    param: str = ""
    severity: str = ""                  # the scanner's own word
    cvss: float | None = None
    cvss_vector: str = ""
    cve: list[str] = field(default_factory=list)
    cwe: str = ""
    cpe: str = ""
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    confidence: float = 0.5
    evidence: list[str] = field(default_factory=list)           # SHA-256 of stored evidence
    data: dict[str, Any] = field(default_factory=dict)
    seen_at: float = field(default_factory=time.time)

    @property
    def raw_hash(self) -> str:
        """Hash of what the scanner said, without when it said it."""
        said = {k: v for k, v in asdict(self).items() if k not in ("seen_at", "evidence")}
        return sha256_text(json.dumps(said, sort_keys=True, default=str))


@dataclass
class Finding:
    fingerprint: str
    title: str
    address: str
    port: int | None = None
    protocol: str = "tcp"
    url: str = ""
    param: str = ""
    category: str = ""
    cve: list[str] = field(default_factory=list)
    cwe: str = ""
    cpe: str = ""
    cvss: float = 0.0
    cvss_vector: str = ""
    band: Band = Band.INFO
    risk_score: float = 0.0
    description: str = ""
    remediation: str = ""
    confidence: float = 0.0
    status: FindingStatus = FindingStatus.DETECTED
    verdict: Verdict | None = None
    verdict_note: str = ""
    observations: list[Observation] = field(default_factory=list)
    proof: list[str] = field(default_factory=list)              # SHA-256 of what a safe check recorded

    @property
    def sources(self) -> list[str]:
        return list(dict.fromkeys(o.scanner for o in self.observations))

    @property
    def evidence(self) -> list[str]:
        return list(dict.fromkeys([*self.proof, *(sha for o in self.observations for sha in o.evidence)]))
