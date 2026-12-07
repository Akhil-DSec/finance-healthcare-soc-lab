"""Data models for the Healthcare & Financial Services Security Analyst Lab.

Every record here is synthetic and invented. Patient IDs (``PAT-0001``),
account numbers (``ACCT-0001``) and card numbers (``4111-1111-1111-1111``,
labelled TEST) are fake test values. There is no real PHI, no real payment
data and no real incident in this project.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

SECTORS = ("healthcare", "finance")
SEVERITIES = ("Low", "Medium", "High", "Critical")
ALERT_STATUSES = (
    "NEW",
    "IN_PROGRESS",
    "ESCALATED",
    "RESOLVED_TRUE_POSITIVE",
    "CLOSED_FALSE_POSITIVE",
)
CASE_STATUSES = ("OPEN", "IN_PROGRESS", "ESCALATED", "CLOSED")

# Sources that produce events in this lab.
SOURCES = ("ehr", "payment", "network", "endpoint", "auth")

# Fake test card numbers only. Never a real card number.
TEST_CARDS = (
    "4111-1111-1111-1111",
    "5500-0000-0000-0004",
    "3782-822463-10005",
)


@dataclass
class Event:
    """One synthetic telemetry event, from any source."""

    event_id: str
    timestamp: datetime
    source: str
    sector: str
    event_type: str
    user: str = ""
    host: str = ""
    ip: str = ""
    # Healthcare fields (all synthetic)
    patient_id: str = ""
    unit: str = ""
    record_action: str = ""
    # Finance fields (all synthetic, test values only)
    card_number: str = ""
    account_id: str = ""
    amount: float = 0.0
    beneficiary: str = ""
    beneficiary_known: bool = True
    # Network / endpoint fields
    dest_ip: str = ""
    bytes_out: int = 0
    process: str = ""
    command: str = ""
    file_path: str = ""
    data_tag: str = ""
    success: bool = True
    details: str = ""

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items()}
        d["timestamp"] = self.timestamp.isoformat()
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "Event":
        data = dict(data)
        data["timestamp"] = datetime.fromisoformat(data["timestamp"])
        return cls(**data)


@dataclass
class Alert:
    """One detection alert raised by a rule in src/detection.py."""

    alert_id: str
    rule_id: str
    rule_name: str
    severity: str
    sector: str
    timestamp: datetime
    entity: str  # user / host / card / account / ip under investigation
    summary: str
    mitre_technique: str = ""
    evidence: list = field(default_factory=list)  # event_ids
    status: str = "NEW"
    disposition: str = ""
    assignee: str = ""
    case_id: str = ""

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items()}
        d["timestamp"] = self.timestamp.isoformat()
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "Alert":
        data = dict(data)
        data["timestamp"] = datetime.fromisoformat(data["timestamp"])
        return cls(**data)


@dataclass
class Case:
    """A case groups related alerts into one investigation."""

    case_id: str
    title: str
    sector: str
    severity: str
    status: str = "OPEN"
    alert_ids: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    created: datetime = field(default_factory=datetime.now)
    owner: str = ""

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items()}
        d["created"] = self.created.isoformat()
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "Case":
        data = dict(data)
        data["created"] = datetime.fromisoformat(data["created"])
        return cls(**data)
