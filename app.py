"""Streamlit dashboard for the Healthcare & Financial Services SOC lab.

Run:  streamlit run app.py

Pages: overview KPIs, alert queue (sector / severity / status filters),
alert detail with a correlated cross-source timeline and evidence,
case management, playbook viewer, and a shift-handoff generator.

All data is synthetic. No real PHI, payment data or incidents.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from src.correlation import build_timeline  # noqa: E402
from src.database import (  # noqa: E402
    connect, load_alerts, load_cases, load_events, store_alerts,
    store_case, store_events, update_alert, update_case,
)
from src.detection import run_all_rules  # noqa: E402
from src.reports import case_report, shift_handoff  # noqa: E402
from src.telemetry import generate_dataset  # noqa: E402
from src.triage import (  # noqa: E402
    add_note, close_case, create_case, filter_alerts, transition_alert,
    triage_summary,
)

DB_PATH = ROOT / "lab.db"
PLAYBOOK_DIR = ROOT / "docs" / "playbooks"
DATASETS = ("mixed", "attack", "normal")

st.set_page_config(page_title="Finance & Healthcare SOC Lab",
                   layout="wide")
st.title("Healthcare & Financial Services Security Analyst Lab")
st.caption("Synthetic data only — no real patients, accounts, card "
           "numbers or incidents. Test card numbers are labelled TEST.")


@st.cache_resource
def _seed_db(dataset: str) -> None:
    """Seed the database once per dataset.

    The connection is deliberately NOT cached or returned: Streamlit may
    run each rerun on a different thread, and a sqlite3 connection can
    only be used in the thread that created it. Sharing the cached
    connection across reruns crashed page switches with
    sqlite3.ProgrammingError. Every rerun opens its own short-lived
    connection instead (see below).
    """
    conn = connect(DB_PATH)
    events = generate_dataset(dataset)
    alerts = run_all_rules(events)
    store_events(conn, events)
    store_alerts(conn, alerts)
    conn.close()


dataset = st.sidebar.selectbox("Dataset", DATASETS, index=0)
_seed_db(dataset)
conn = connect(DB_PATH)
events = load_events(conn)
alerts = load_alerts(conn)
cases = load_cases(conn)
summary = triage_summary(alerts)

# --- KPIs -------------------------------------------------------------------------
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Events", len(events))
col2.metric("Alerts", summary["total"])
col3.metric("Open alerts", summary["open"])
col4.metric("Critical", summary["by_severity"].get("Critical", 0))
col5.metric("Open cases", sum(1 for c in cases if c.status != "CLOSED"))

tab_queue, tab_detail, tab_cases, tab_playbooks, tab_handoff = st.tabs(
    ["Alert queue", "Alert detail", "Cases", "Playbooks", "Shift handoff"])

# --- Alert queue -------------------------------------------------------------------
with tab_queue:
    fcol1, fcol2, fcol3 = st.columns(3)
    sector = fcol1.selectbox("Sector", ["", "healthcare", "finance"])
    severity = fcol2.selectbox("Severity",
                               ["", "Critical", "High", "Medium", "Low"])
    status = fcol3.selectbox("Status",
                             ["", "NEW", "IN_PROGRESS", "ESCALATED",
                              "RESOLVED_TRUE_POSITIVE",
                              "CLOSED_FALSE_POSITIVE"])
    shown = filter_alerts(alerts, sector=sector, severity=severity,
                          status=status)
    if shown:
        df = pd.DataFrame([{
            "Alert": a.alert_id, "Rule": a.rule_id, "Severity": a.severity,
            "Sector": a.sector, "Entity": a.entity,
            "Time": a.timestamp, "Status": a.status,
            "Summary": a.summary,
        } for a in shown])
        st.dataframe(df, use_container_width=True)
        sev_counts = pd.Series([a.severity for a in shown]).value_counts()
        fig = px.bar(x=sev_counts.index, y=sev_counts.values,
                     labels={"x": "Severity", "y": "Alerts"},
                     title="Alerts by severity (filtered queue)")
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No alerts match these filters.")

# --- Alert detail --------------------------------------------------------------------
with tab_detail:
    if not alerts:
        st.info("No alerts in this dataset.")
    else:
        choice = st.selectbox(
            "Alert",
            [a.alert_id for a in alerts],
            format_func=lambda aid: next(
                f"[{a.severity}] {a.rule_id} — {a.entity}"
                for a in alerts if a.alert_id == aid))
        alert = next(a for a in alerts if a.alert_id == choice)
        st.subheader(f"{alert.rule_name} — {alert.entity}")
        st.write(f"**Severity:** {alert.severity} | "
                 f"**Sector:** {alert.sector} | "
                 f"**Status:** {alert.status} | "
                 f"**MITRE:** {alert.mitre_technique or 'n/a'}")
        st.write(alert.summary)
        st.write(f"**Evidence events:** {len(alert.evidence)}")
        timeline = build_timeline(events, alert)
        st.subheader("Correlated timeline (all sources, this entity)")
        if timeline:
            tdf = pd.DataFrame(timeline)
            st.dataframe(tdf[["timestamp", "source", "sector",
                              "event_type", "description",
                              "is_alert_evidence"]],
                         use_container_width=True)
        else:
            st.info("No other events for this entity.")
        st.subheader("Triage")
        new_status = st.selectbox(
            "Move to",
            ["IN_PROGRESS", "ESCALATED", "RESOLVED_TRUE_POSITIVE",
             "CLOSED_FALSE_POSITIVE"],
            key=f"triage-{alert.alert_id}")
        disposition = st.selectbox(
            "Disposition", ["", "TRUE_POSITIVE", "FALSE_POSITIVE",
                            "BENIGN_TRUE_POSITIVE", "INCONCLUSIVE"],
            key=f"disp-{alert.alert_id}")
        if st.button("Apply triage", key=f"apply-{alert.alert_id}"):
            try:
                transition_alert(alert, new_status,
                                 disposition=disposition)
                update_alert(conn, alert)
                st.success(f"Alert moved to {new_status}.")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))

# --- Cases -----------------------------------------------------------------------------
with tab_cases:
    st.subheader("Create a case")
    with st.form("new_case"):
        title = st.text_input("Case title")
        owner = st.text_input("Owner", value="analyst.1")
        case_alerts = st.multiselect(
            "Link alerts",
            [a.alert_id for a in alerts],
            format_func=lambda aid: next(
                f"{a.rule_id} — {a.entity}" for a in alerts
                if a.alert_id == aid))
        case_severity = st.selectbox("Severity",
                                     ["Critical", "High", "Medium", "Low"])
        case_sector = st.selectbox("Sector", ["healthcare", "finance"])
        submitted = st.form_submit_button("Create case")
        if submitted:
            try:
                case_id = f"CASE-{len(cases) + 1:03d}"
                case = create_case(case_id, title, case_sector,
                                   case_severity, case_alerts, owner=owner)
                store_case(conn, case)
                st.success(f"Created {case_id}.")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))
    st.subheader("Open cases")
    for case in cases:
        with st.expander(f"{case.case_id}: {case.title} "
                         f"[{case.severity}, {case.status}]"):
            st.write(f"Alerts: {', '.join(case.alert_ids) or 'none'}")
            st.write(f"Owner: {case.owner or 'unassigned'}")
            for note in case.notes:
                st.write(f"- {note}")
            note = st.text_input("Add a note", key=f"note-{case.case_id}")
            if st.button("Add note", key=f"addnote-{case.case_id}"):
                try:
                    add_note(case, note, author=case.owner or "analyst")
                    update_case(conn, case)
                    st.rerun()
                except ValueError as exc:
                    st.error(str(exc))
            if case.status != "CLOSED" and st.button(
                    "Close case", key=f"close-{case.case_id}"):
                close_case(case)
                update_case(conn, case)
                st.rerun()
            st.code(case_report(case, alerts), language="markdown")

# --- Playbooks ---------------------------------------------------------------------------
with tab_playbooks:
    files = sorted(PLAYBOOK_DIR.glob("*.md"))
    names = [f.stem.replace("-", " ").title() for f in files]
    pick = st.selectbox("Playbook", names)
    path = files[names.index(pick)]
    st.markdown(path.read_text())

# --- Shift handoff ----------------------------------------------------------------------------
with tab_handoff:
    outgoing = st.text_input("Outgoing shift", value="Day shift")
    incoming = st.text_input("Incoming shift", value="Night shift")
    if st.button("Generate handoff"):
        md = shift_handoff(alerts, cases, outgoing=outgoing,
                           incoming=incoming)
        st.code(md, language="markdown")
        st.download_button("Download handoff (.md)", md,
                           file_name="shift-handoff.md")
