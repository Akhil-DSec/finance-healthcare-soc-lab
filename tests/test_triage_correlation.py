"""Tests for triage transitions, case management and correlation."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from src.correlation import (
    build_timeline, correlate_alert, entity_events, shared_entities,
)
from src.models import Alert, Event
from src.telemetry import generate_dataset
from src.detection import run_all_rules
from src.triage import (
    add_note, can_transition, close_case, create_case, filter_alerts,
    transition_alert, triage_summary,
)

T0 = datetime(2026, 12, 7, 9, 0, 0)


def _alert(**kw):
    base = dict(alert_id="PHI-SNOOP-nurse.jones", rule_id="PHI-SNOOP",
                rule_name="Unusual Access to Patient Records",
                severity="High", sector="healthcare", timestamp=T0,
                entity="nurse.jones", summary="test alert")
    base.update(kw)
    return Alert(**base)


# --- Triage transitions ----------------------------------------------------------

def test_new_can_go_in_progress():
    assert can_transition("NEW", "IN_PROGRESS")


def test_new_can_be_closed_false_positive():
    assert can_transition("NEW", "CLOSED_FALSE_POSITIVE")


def test_new_cannot_go_directly_to_resolved():
    assert not can_transition("NEW", "RESOLVED_TRUE_POSITIVE")


def test_resolved_is_terminal():
    assert not can_transition("RESOLVED_TRUE_POSITIVE", "IN_PROGRESS")
    assert not can_transition("RESOLVED_TRUE_POSITIVE", "NEW")


def test_closed_fp_is_terminal():
    assert not can_transition("CLOSED_FALSE_POSITIVE", "IN_PROGRESS")


def test_unknown_status_rejected():
    assert not can_transition("NEW", "BOGUS")
    assert not can_transition("BOGUS", "NEW")


def test_transition_alert_updates_status_and_assignee():
    a = _alert()
    transition_alert(a, "IN_PROGRESS", assignee="analyst.1")
    assert a.status == "IN_PROGRESS"
    assert a.assignee == "analyst.1"


def test_transition_alert_illegal_raises():
    a = _alert()
    with pytest.raises(ValueError):
        transition_alert(a, "RESOLVED_TRUE_POSITIVE")


def test_transition_alert_bad_disposition_raises():
    a = _alert()
    transition_alert(a, "IN_PROGRESS")
    with pytest.raises(ValueError):
        transition_alert(a, "RESOLVED_TRUE_POSITIVE",
                         disposition="NOT_A_DISPOSITION")


def test_transition_alert_valid_disposition():
    a = _alert()
    transition_alert(a, "IN_PROGRESS")
    transition_alert(a, "RESOLVED_TRUE_POSITIVE",
                     disposition="TRUE_POSITIVE")
    assert a.status == "RESOLVED_TRUE_POSITIVE"
    assert a.disposition == "TRUE_POSITIVE"


def test_escalated_can_return_to_in_progress():
    a = _alert(status="ESCALATED")
    transition_alert(a, "IN_PROGRESS")
    assert a.status == "IN_PROGRESS"


# --- Triage summary / filters -----------------------------------------------------

def test_triage_summary_counts():
    alerts = [_alert(), _alert(alert_id="X2", severity="Critical",
                               sector="finance", status="ESCALATED"),
              _alert(alert_id="X3", status="CLOSED_FALSE_POSITIVE")]
    s = triage_summary(alerts)
    assert s["total"] == 3
    assert s["open"] == 2
    assert s["by_status"]["NEW"] == 1
    assert s["by_status"]["ESCALATED"] == 1
    assert s["by_severity"]["Critical"] == 1
    assert s["by_sector"]["finance"] == 1
    assert s["by_rule"]["PHI-SNOOP"] == 3


def test_filter_alerts_by_sector():
    alerts = run_all_rules(generate_dataset("attack"))
    assert len(filter_alerts(alerts, sector="healthcare")) == 3
    assert len(filter_alerts(alerts, sector="finance")) == 4


def test_filter_alerts_by_severity():
    alerts = run_all_rules(generate_dataset("attack"))
    assert len(filter_alerts(alerts, severity="Critical")) == 4
    assert len(filter_alerts(alerts, severity="High")) == 3


def test_filter_alerts_by_status_and_rule():
    alerts = run_all_rules(generate_dataset("attack"))
    assert len(filter_alerts(alerts, status="NEW")) == 7
    assert len(filter_alerts(alerts, rule_id="CARD-FRAUD")) == 2
    assert filter_alerts(alerts, status="ESCALATED") == []


def test_filter_alerts_empty_filter_returns_all():
    alerts = run_all_rules(generate_dataset("attack"))
    assert len(filter_alerts(alerts)) == 7


# --- Cases ------------------------------------------------------------------------

def test_create_case_links_alerts():
    case = create_case("CASE-001", "PHI snooping by nurse.jones",
                       "healthcare", "High",
                       ["PHI-SNOOP-nurse.jones"], owner="analyst.1")
    assert case.status == "OPEN"
    assert case.alert_ids == ["PHI-SNOOP-nurse.jones"]


def test_create_case_empty_title_raises():
    with pytest.raises(ValueError):
        create_case("CASE-001", "  ", "healthcare", "High", ["A1"])


def test_create_case_no_alerts_raises():
    with pytest.raises(ValueError):
        create_case("CASE-001", "Title", "healthcare", "High", [])


def test_create_case_bad_severity_raises():
    with pytest.raises(ValueError):
        create_case("CASE-001", "Title", "healthcare", "Severe", ["A1"])


def test_add_note_appends():
    case = create_case("CASE-001", "Title", "healthcare", "High", ["A1"])
    add_note(case, "Called the unit manager.", author="analyst.1")
    assert len(case.notes) == 1
    assert "unit manager" in case.notes[0]


def test_add_note_empty_raises():
    case = create_case("CASE-001", "Title", "healthcare", "High", ["A1"])
    with pytest.raises(ValueError):
        add_note(case, "   ")


def test_close_case():
    case = create_case("CASE-001", "Title", "healthcare", "High", ["A1"])
    close_case(case)
    assert case.status == "CLOSED"
    with pytest.raises(ValueError):
        close_case(case)


# --- Correlation -------------------------------------------------------------------

def test_entity_events_finds_user_events_across_sources():
    events = generate_dataset("attack")
    found = entity_events(events, "nurse.jones")
    assert len(found) >= 25
    assert {e.source for e in found} == {"ehr"}
    stamps = [e.timestamp for e in found]
    assert stamps == sorted(stamps)


def test_entity_events_card_alias():
    events = generate_dataset("attack")
    found = entity_events(events, "card ****1111")
    assert len(found) >= 11  # 8 test auths + 3 high-value
    assert all(e.card_number.endswith("1111") for e in found)


def test_entity_events_unknown_entity_empty():
    events = generate_dataset("attack")
    assert entity_events(events, "nobody.here") == []


def test_build_timeline_is_chronological_and_flags_evidence():
    events = generate_dataset("attack")
    alert = [a for a in run_all_rules(events)
             if a.rule_id == "PHI-SNOOP"][0]
    timeline = build_timeline(events, alert)
    assert len(timeline) >= 25
    stamps = [t["timestamp"] for t in timeline]
    assert stamps == sorted(stamps)
    assert any(t["is_alert_evidence"] for t in timeline)
    assert all("source" in t and "description" in t for t in timeline)


def test_correlate_alert_package():
    events = generate_dataset("attack")
    alert = [a for a in run_all_rules(events)
             if a.rule_id == "EXFIL"][0]
    pkg = correlate_alert(events, alert)
    assert pkg["evidence_count"] == 1
    assert pkg["timeline_count"] >= 1
    assert "network" in pkg["sources_seen"]
    assert pkg["alert"]["rule_id"] == "EXFIL"


def test_shared_entities_same_incident():
    events = generate_dataset("attack")
    alerts = run_all_rules(events)
    card_alerts = [a for a in alerts if a.rule_id == "CARD-FRAUD"]
    assert len(card_alerts) == 2
    shared = shared_entities(card_alerts[0], card_alerts[1], events)
    assert "4111-1111-1111-1111" in shared


def test_shared_entities_unrelated_alerts_empty():
    events = generate_dataset("attack")
    alerts = run_all_rules(events)
    phi = [a for a in alerts if a.rule_id == "PHI-SNOOP"][0]
    wire = [a for a in alerts if a.rule_id == "WIRE-FRAUD"][0]
    assert shared_entities(phi, wire, events) == set()
