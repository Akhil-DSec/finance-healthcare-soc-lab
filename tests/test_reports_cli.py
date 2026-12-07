"""Tests for reports, the database layer and the CLI exit codes."""

from __future__ import annotations

import json
import sqlite3

import pytest

from src.database import (
    alert_count, connect, event_count, load_alerts, load_cases,
    load_events, store_alerts, store_case, store_events, update_alert,
)
from src.detection import run_all_rules
from src.reports import (
    EXIT_ALERTS_FOUND, EXIT_ERROR, EXIT_NO_ALERTS, alerts_to_json,
    alerts_to_markdown, case_report, console_summary, exit_code_for,
    shift_handoff,
)
from src.telemetry import generate_dataset
from src.triage import create_case
from cli import main


@pytest.fixture()
def attack_data():
    events = generate_dataset("attack")
    return events, run_all_rules(events)


# --- Reports ----------------------------------------------------------------------

def test_exit_code_for():
    assert exit_code_for([]) == EXIT_NO_ALERTS == 0
    assert exit_code_for([object()]) == EXIT_ALERTS_FOUND == 1
    assert EXIT_ERROR == 2


def test_console_summary_mentions_counts(attack_data):
    events, alerts = attack_data
    text = console_summary(events, alerts)
    assert "262" in text
    assert "7" in text
    assert "Critical" in text


def test_console_summary_empty():
    events = generate_dataset("normal")
    text = console_summary(events, [])
    assert "0 alerts" in text or "Alerts raised:   0" in text


def test_alerts_to_json_is_valid_json(attack_data):
    events, alerts = attack_data
    data = json.loads(alerts_to_json(events, alerts, dataset="attack"))
    assert data["alert_count"] == 7
    assert data["event_count"] == 262
    assert data["summary"]["by_severity"]["Critical"] == 4
    assert len(data["alerts"]) == 7


def test_alerts_to_markdown_structure(attack_data):
    events, alerts = attack_data
    md = alerts_to_markdown(events, alerts, dataset="attack")
    assert "# Detection Report" in md
    assert "PHI-SNOOP" in md
    assert "synthetic" in md.lower()


def test_alerts_to_markdown_empty():
    events = generate_dataset("normal")
    md = alerts_to_markdown(events, [], dataset="normal")
    assert "No alerts" in md


def test_case_report_contains_alerts_and_notes(attack_data):
    _events, alerts = attack_data
    case = create_case("CASE-001", "Card fraud investigation",
                       "finance", "High",
                       [a.alert_id for a in alerts
                        if a.rule_id == "CARD-FRAUD"],
                       owner="analyst.1")
    from src.triage import add_note
    add_note(case, "Card blocked with issuer.")
    md = case_report(case, alerts)
    assert "CASE-001" in md
    assert "CARD-FRAUD" in md
    assert "Card blocked" in md


def test_shift_handoff_lists_open_alerts(attack_data):
    _events, alerts = attack_data
    md = shift_handoff(alerts, cases=[])
    assert "Shift Handoff" in md
    assert "Open: 7" in md
    assert "Critical open: 4" in md
    assert "PHI-SNOOP" in md


def test_shift_handoff_empty_queue():
    md = shift_handoff([], cases=[])
    assert "Queue is clear" in md


# --- Database ----------------------------------------------------------------------

def test_database_round_trip(tmp_path, attack_data):
    events, alerts = attack_data
    db = tmp_path / "lab.db"
    conn = connect(db)
    assert store_events(conn, events) == 262
    assert store_alerts(conn, alerts) == 7
    assert event_count(conn) == 262
    assert alert_count(conn) == 7
    assert len(load_events(conn)) == 262
    loaded = load_alerts(conn)
    assert len(loaded) == 7
    assert {a.rule_id for a in loaded} == {
        "PHI-SNOOP", "RANSOM", "CARD-FRAUD", "WIRE-FRAUD",
        "CRED-STUFF", "EXFIL"}
    conn.close()


def test_database_update_alert(tmp_path, attack_data):
    events, alerts = attack_data
    conn = connect(tmp_path / "lab.db")
    store_events(conn, events)
    store_alerts(conn, alerts)
    alert = alerts[0]
    alert.status = "IN_PROGRESS"
    alert.assignee = "analyst.1"
    update_alert(conn, alert)
    reloaded = [a for a in load_alerts(conn)
                if a.alert_id == alert.alert_id][0]
    assert reloaded.status == "IN_PROGRESS"
    assert reloaded.assignee == "analyst.1"
    conn.close()


def test_database_case_round_trip(tmp_path):
    conn = connect(tmp_path / "lab.db")
    case = create_case("CASE-001", "Test case", "finance", "High",
                       ["CARD-FRAUD-card_****1111"])
    store_case(conn, case)
    loaded = load_cases(conn)
    assert len(loaded) == 1
    assert loaded[0].case_id == "CASE-001"
    assert loaded[0].alert_ids == ["CARD-FRAUD-card_****1111"]
    conn.close()


# --- CLI ---------------------------------------------------------------------------

def test_cli_normal_exit_zero(tmp_path, capsys):
    assert main(["data/normal.json"]) == 0


def test_cli_attack_exit_one(tmp_path, capsys):
    assert main(["data/attack.json"]) == 1


def test_cli_mixed_exit_one(tmp_path, capsys):
    assert main(["data/mixed.json"]) == 1


def test_cli_missing_file_exit_two(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["data/does-not-exist.json"])
    assert exc.value.code == 2


def test_cli_bad_json_exit_two(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(SystemExit) as exc:
        main([str(bad)])
    assert exc.value.code == 2


def test_cli_json_out_file(tmp_path):
    out = tmp_path / "report.json"
    assert main(["data/attack.json", "--format", "json",
                 "--out", str(out)]) == 1
    data = json.loads(out.read_text())
    assert data["alert_count"] == 7


def test_cli_markdown_out_and_handoff(tmp_path):
    out = tmp_path / "report.md"
    handoff = tmp_path / "handoff.md"
    assert main(["data/mixed.json", "--format", "md",
                 "--out", str(out), "--handoff", str(handoff)]) == 1
    assert "Detection Report" in out.read_text()
    assert "Shift Handoff" in handoff.read_text()


def test_cli_writes_to_db(tmp_path):
    db = tmp_path / "lab.db"
    assert main(["data/attack.json", "--db", str(db)]) == 1
    conn = sqlite3.connect(db)
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 262
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 7
    conn.close()
