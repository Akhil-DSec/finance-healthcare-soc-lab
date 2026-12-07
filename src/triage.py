"""Alert triage, dispositions and case management.

Triage workflow (SOC analyst queue)::

    NEW -> IN_PROGRESS -> RESOLVED_TRUE_POSITIVE
                     \\-> ESCALATED
                     \\-> CLOSED_FALSE_POSITIVE

Cases group related alerts into one investigation. A case can be
OPEN, IN_PROGRESS, ESCALATED or CLOSED. Nothing here touches a real
system: dispositions are analyst judgements recorded in SQLite.
"""

from __future__ import annotations

from .models import ALERT_STATUSES, Alert, Case, CASE_STATUSES

# Allowed status transitions for an alert.
ALLOWED_TRANSITIONS = {
    "NEW": {"IN_PROGRESS", "ESCALATED", "CLOSED_FALSE_POSITIVE"},
    "IN_PROGRESS": {"ESCALATED", "RESOLVED_TRUE_POSITIVE",
                    "CLOSED_FALSE_POSITIVE"},
    "ESCALATED": {"RESOLVED_TRUE_POSITIVE", "CLOSED_FALSE_POSITIVE",
                  "IN_PROGRESS"},
    "RESOLVED_TRUE_POSITIVE": set(),
    "CLOSED_FALSE_POSITIVE": set(),
}

DISPOSITIONS = (
    "TRUE_POSITIVE",
    "FALSE_POSITIVE",
    "BENIGN_TRUE_POSITIVE",
    "INCONCLUSIVE",
)


def can_transition(current: str, new: str) -> bool:
    """True if an alert may move from ``current`` to ``new``."""
    if current not in ALERT_STATUSES or new not in ALERT_STATUSES:
        return False
    return new in ALLOWED_TRANSITIONS.get(current, set())


def transition_alert(alert: Alert, new_status: str,
                     disposition: str = "", assignee: str = "") -> Alert:
    """Move an alert to ``new_status``; raises ValueError if illegal."""
    if not can_transition(alert.status, new_status):
        raise ValueError(
            f"Illegal triage transition {alert.status} -> {new_status}")
    if new_status in ("RESOLVED_TRUE_POSITIVE", "CLOSED_FALSE_POSITIVE") \
            and disposition and disposition not in DISPOSITIONS:
        raise ValueError(f"Unknown disposition: {disposition!r}")
    alert.status = new_status
    if disposition:
        alert.disposition = disposition
    if assignee:
        alert.assignee = assignee
    return alert


def triage_summary(alerts: list[Alert]) -> dict:
    """Counts by status, severity and sector for the queue view."""
    by_status = {s: 0 for s in ALERT_STATUSES}
    by_severity: dict[str, int] = {}
    by_sector: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for a in alerts:
        by_status[a.status] = by_status.get(a.status, 0) + 1
        by_severity[a.severity] = by_severity.get(a.severity, 0) + 1
        by_sector[a.sector] = by_sector.get(a.sector, 0) + 1
        by_rule[a.rule_id] = by_rule.get(a.rule_id, 0) + 1
    return {
        "total": len(alerts),
        "by_status": by_status,
        "by_severity": by_severity,
        "by_sector": by_sector,
        "by_rule": by_rule,
        "open": sum(1 for a in alerts
                    if a.status in ("NEW", "IN_PROGRESS", "ESCALATED")),
    }


def filter_alerts(alerts: list[Alert], sector: str = "",
                  severity: str = "", status: str = "",
                  rule_id: str = "") -> list[Alert]:
    """Filter the alert queue. Empty filter values match everything."""
    out = list(alerts)
    if sector:
        out = [a for a in out if a.sector == sector]
    if severity:
        out = [a for a in out if a.severity == severity]
    if status:
        out = [a for a in out if a.status == status]
    if rule_id:
        out = [a for a in out if a.rule_id == rule_id]
    return out


def create_case(case_id: str, title: str, sector: str, severity: str,
                alert_ids: list[str], owner: str = "") -> Case:
    """Create a case grouping ``alert_ids`` into one investigation."""
    if not title.strip():
        raise ValueError("Case title must not be empty")
    if not alert_ids:
        raise ValueError("A case must link at least one alert")
    if severity not in ("Low", "Medium", "High", "Critical"):
        raise ValueError(f"Unknown severity: {severity!r}")
    return Case(case_id=case_id, title=title, sector=sector,
                severity=severity, alert_ids=list(alert_ids), owner=owner)


def add_note(case: Case, note: str, author: str = "analyst") -> Case:
    """Append an investigation note to a case."""
    if not note.strip():
        raise ValueError("Note must not be empty")
    case.notes.append(f"{author}: {note.strip()}")
    return case


def close_case(case: Case) -> Case:
    """Close a case. Only OPEN / IN_PROGRESS / ESCALATED cases close."""
    if case.status == "CLOSED":
        raise ValueError("Case is already closed")
    if case.status not in CASE_STATUSES:
        raise ValueError(f"Unknown case status: {case.status!r}")
    case.status = "CLOSED"
    return case
