"""SQLite storage for events, alerts and cases.

Schema is deliberately small: three tables, no migrations. The
Streamlit app and the CLI both read/write through these helpers.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import Alert, Case, Event

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    sector TEXT NOT NULL,
    event_type TEXT NOT NULL,
    user TEXT, host TEXT, ip TEXT,
    patient_id TEXT, unit TEXT, record_action TEXT,
    card_number TEXT, account_id TEXT, amount REAL,
    beneficiary TEXT, beneficiary_known INTEGER,
    dest_ip TEXT, bytes_out INTEGER, process TEXT, command TEXT,
    file_path TEXT, data_tag TEXT, success INTEGER, details TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL, rule_name TEXT NOT NULL,
    severity TEXT NOT NULL, sector TEXT NOT NULL,
    timestamp TEXT NOT NULL, entity TEXT NOT NULL,
    summary TEXT NOT NULL, mitre_technique TEXT,
    evidence TEXT NOT NULL,
    status TEXT NOT NULL, disposition TEXT, assignee TEXT, case_id TEXT
);
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL, sector TEXT NOT NULL, severity TEXT NOT NULL,
    status TEXT NOT NULL, alert_ids TEXT NOT NULL,
    notes TEXT NOT NULL, created TEXT NOT NULL, owner TEXT
);
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def store_events(conn: sqlite3.Connection, events: list[Event]) -> int:
    rows = []
    for e in events:
        rows.append((
            e.event_id, e.timestamp.isoformat(), e.source, e.sector,
            e.event_type, e.user, e.host, e.ip, e.patient_id, e.unit,
            e.record_action, e.card_number, e.account_id, e.amount,
            e.beneficiary, int(e.beneficiary_known), e.dest_ip,
            e.bytes_out, e.process, e.command, e.file_path, e.data_tag,
            int(e.success), e.details))
    conn.executemany(
        "INSERT OR REPLACE INTO events VALUES ("
        + ",".join("?" * 24) + ")", rows)
    conn.commit()
    return len(rows)


def store_alerts(conn: sqlite3.Connection, alerts: list[Alert]) -> int:
    rows = []
    for a in alerts:
        rows.append((
            a.alert_id, a.rule_id, a.rule_name, a.severity, a.sector,
            a.timestamp.isoformat(), a.entity, a.summary,
            a.mitre_technique, json.dumps(a.evidence), a.status,
            a.disposition, a.assignee, a.case_id))
    conn.executemany(
        "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        rows)
    conn.commit()
    return len(rows)


def load_events(conn: sqlite3.Connection) -> list[Event]:
    rows = conn.execute("SELECT * FROM events ORDER BY timestamp").fetchall()
    cols = [d[0] for d in conn.execute("SELECT * FROM events LIMIT 0").description]
    events = []
    for row in rows:
        data = dict(zip(cols, row))
        data["beneficiary_known"] = bool(data["beneficiary_known"])
        data["success"] = bool(data["success"])
        events.append(Event.from_dict(data))
    return events


def load_alerts(conn: sqlite3.Connection) -> list[Alert]:
    rows = conn.execute("SELECT * FROM alerts ORDER BY timestamp").fetchall()
    cols = [d[0] for d in conn.execute("SELECT * FROM alerts LIMIT 0").description]
    alerts = []
    for row in rows:
        data = dict(zip(cols, row))
        data["evidence"] = json.loads(data["evidence"])
        alerts.append(Alert.from_dict(data))
    return alerts


def update_alert(conn: sqlite3.Connection, alert: Alert) -> None:
    conn.execute(
        "UPDATE alerts SET status=?, disposition=?, assignee=?, case_id=? "
        "WHERE alert_id=?",
        (alert.status, alert.disposition, alert.assignee, alert.case_id,
         alert.alert_id))
    conn.commit()


def store_case(conn: sqlite3.Connection, case: Case) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO cases VALUES (?,?,?,?,?,?,?,?,?)",
        (case.case_id, case.title, case.sector, case.severity,
         case.status, json.dumps(case.alert_ids), json.dumps(case.notes),
         case.created.isoformat(), case.owner))
    conn.commit()


def load_cases(conn: sqlite3.Connection) -> list[Case]:
    rows = conn.execute("SELECT * FROM cases ORDER BY created").fetchall()
    cols = [d[0] for d in conn.execute("SELECT * FROM cases LIMIT 0").description]
    cases = []
    for row in rows:
        data = dict(zip(cols, row))
        data["alert_ids"] = json.loads(data["alert_ids"])
        data["notes"] = json.loads(data["notes"])
        cases.append(Case.from_dict(data))
    return cases


def update_case(conn: sqlite3.Connection, case: Case) -> None:
    store_case(conn, case)


def event_count(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]


def alert_count(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
