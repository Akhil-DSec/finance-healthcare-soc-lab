"""Reports: case reports, shift handoffs, console / JSON / Markdown output.

CLI exit codes (documented in README and docs/TECHNICAL.md):

* ``0`` — run completed, no alerts found.
* ``1`` — run completed, one or more alerts found.
* ``2`` — usage error or unreadable input.
"""

from __future__ import annotations

import json
from datetime import datetime

from .models import Alert, Case, Event
from .triage import triage_summary

EXIT_NO_ALERTS = 0
EXIT_ALERTS_FOUND = 1
EXIT_ERROR = 2


def exit_code_for(alerts: list[Alert]) -> int:
    """0 when no alerts, 1 when at least one alert fired."""
    return EXIT_ALERTS_FOUND if alerts else EXIT_NO_ALERTS


def console_summary(events: list[Event], alerts: list[Alert]) -> str:
    """One-page text summary printed to stdout by the CLI."""
    summary = triage_summary(alerts)
    lines = [
        "Healthcare & Financial Services Security Analyst Lab",
        f"Events analysed: {len(events)}",
        f"Alerts raised:   {summary['total']} "
        f"({summary['open']} open)",
        "",
        "By severity:",
    ]
    for sev in ("Critical", "High", "Medium", "Low"):
        if sev in summary["by_severity"]:
            lines.append(f"  {sev:<9} {summary['by_severity'][sev]}")
    lines.append("")
    lines.append("By rule:")
    for rule_id, count in sorted(summary["by_rule"].items()):
        lines.append(f"  {rule_id:<12} {count}")
    lines.append("")
    for a in alerts:
        lines.append(f"[{a.severity}] {a.rule_id} — {a.summary}")
    return "\n".join(lines)


def alerts_to_json(events: list[Event], alerts: list[Alert],
                   dataset: str = "") -> str:
    """Machine-readable report of a run."""
    return json.dumps({
        "generated_at": datetime.now().isoformat(),
        "dataset": dataset,
        "event_count": len(events),
        "alert_count": len(alerts),
        "summary": triage_summary(alerts),
        "alerts": [a.to_dict() for a in alerts],
    }, indent=2)


def alerts_to_markdown(events: list[Event], alerts: list[Alert],
                       dataset: str = "") -> str:
    """Markdown report of a run (also written to ``reports/``)."""
    summary = triage_summary(alerts)
    lines = [
        f"# Detection Report — {dataset or 'dataset'}",
        "",
        f"- Events analysed: {len(events)}",
        f"- Alerts raised: {summary['total']} ({summary['open']} open)",
        "",
        "## Alerts by severity",
        "",
    ]
    for sev in ("Critical", "High", "Medium", "Low"):
        lines.append(f"- {sev}: {summary['by_severity'].get(sev, 0)}")
    lines += ["", "## Alerts", ""]
    if not alerts:
        lines.append("No alerts. No rule fired on this dataset.")
    for a in alerts:
        lines.append(f"### [{a.severity}] {a.rule_id} — {a.rule_name}")
        lines.append("")
        lines.append(f"- **Entity:** {a.entity}")
        lines.append(f"- **Sector:** {a.sector}")
        lines.append(f"- **Time:** {a.timestamp.isoformat()}")
        lines.append(f"- **MITRE:** {a.mitre_technique or 'n/a'}")
        lines.append(f"- **Status:** {a.status}")
        lines.append(f"- **Summary:** {a.summary}")
        lines.append(f"- **Evidence events:** {len(a.evidence)}")
        lines.append("")
    lines.append(
        "_All data in this report is synthetic. No real patients, "
        "accounts, card numbers or incidents are involved._")
    return "\n".join(lines)


def case_report(case: Case, alerts: list[Alert]) -> str:
    """Markdown case report for one investigation."""
    linked = [a for a in alerts if a.alert_id in set(case.alert_ids)]
    lines = [
        f"# Case {case.case_id}: {case.title}",
        "",
        f"- Sector: {case.sector}",
        f"- Severity: {case.severity}",
        f"- Status: {case.status}",
        f"- Owner: {case.owner or 'unassigned'}",
        f"- Created: {case.created.isoformat()}",
        "",
        "## Linked alerts",
        "",
    ]
    for a in linked:
        lines.append(f"- [{a.severity}] {a.rule_id} — {a.summary} "
                     f"({a.status})")
    lines += ["", "## Notes", ""]
    if not case.notes:
        lines.append("No notes yet.")
    for note in case.notes:
        lines.append(f"- {note}")
    lines += ["", "## Disposition", "",
              "Record the final disposition here when the case closes: "
              "true positive, false positive, or benign true positive, "
              "with the evidence that supports it.", ""]
    return "\n".join(lines)


def shift_handoff(alerts: list[Alert], cases: list[Case],
                  outgoing: str = "Day shift",
                  incoming: str = "Night shift") -> str:
    """Markdown shift-handoff: what the incoming shift must know."""
    summary = triage_summary(alerts)
    open_alerts = [a for a in alerts
                   if a.status in ("NEW", "IN_PROGRESS", "ESCALATED")]
    lines = [
        "# Shift Handoff",
        "",
        f"- From: {outgoing}",
        f"- To: {incoming}",
        f"- Generated: {datetime.now().isoformat()}",
        "",
        "## Queue at a glance",
        "",
        f"- Total alerts: {summary['total']}",
        f"- Open: {summary['open']}",
        f"- Critical open: "
        f"{sum(1 for a in open_alerts if a.severity == 'Critical')}",
        f"- High open: "
        f"{sum(1 for a in open_alerts if a.severity == 'High')}",
        "",
        "## Open alerts (triage first)",
        "",
    ]
    if not open_alerts:
        lines.append("No open alerts. Queue is clear.")
    for a in sorted(open_alerts,
                    key=lambda x: (x.severity, x.timestamp)):
        lines.append(f"- [{a.severity}] {a.rule_id} — {a.entity}: "
                     f"{a.summary} (status {a.status})")
    lines += ["", "## Open cases", ""]
    open_cases = [c for c in cases if c.status != "CLOSED"]
    if not open_cases:
        lines.append("No open cases.")
    for c in open_cases:
        lines.append(f"- {c.case_id}: {c.title} "
                     f"[{c.severity}, {c.status}] — "
                     f"{len(c.alert_ids)} alert(s)")
    lines += ["",
              "## Watch items",
              "",
              "- Re-check any credential-stuffing source IP for a "
              "successful login after the handoff.",
              "- Any open PHI case: confirm whether the HIPAA breach "
              "assessment (docs/playbooks/phi-snooping.md) is complete "
              "before the next shift ends.",
              ""]
    return "\n".join(lines)
