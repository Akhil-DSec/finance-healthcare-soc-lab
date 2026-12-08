# Healthcare & Financial Services Security Analyst Lab

A Python SOC lab built around **finance and healthcare scenarios**:
alert triage on synthetic EHR access logs, payment transaction logs,
network flows, endpoint logs and login logs — with detection rules,
cross-source correlation, case management, playbooks and shift handoffs.

**This is NOT a real incident, a real breach, or real data.** Every
patient, account, card number and log line is synthetic and invented.
There is no real PHI and no real payment data anywhere in this project.
Card numbers are the well-known test values `4111-1111-1111-1111`,
`5500-0000-0000-0004` and `3782-822463-10005`, labelled TEST. I am a
beginner transitioning into cybersecurity; this is how I am learning
the security analyst workflow in two of the most regulated sectors.

## Why I built this

SOC analyst roles in healthcare and finance kept coming up in my job
search, and they ask for things a generic lab does not teach: how to
spot PHI snooping in EHR logs, what a hospital ransomware incident
looks like from the endpoint side, how card testing and wire fraud
show up in payment logs, and when a PHI incident may need a breach
assessment. I built this lab to practise that workflow end to end:
telemetry → detect → triage → correlate → case → handoff, with
playbooks for each scenario. I used AI as a tutor / pair-programmer to
help me write and debug the code, and I ran it, tested it, and can walk
through every file live.

I do not claim any prior security job, degree, or experience I do not
have. This project is the evidence of what I *can* do now.

## What it does

- Generates three synthetic datasets (seed 42, reproducible):
  `data/normal.json` (186 events, 0 alerts),
  `data/attack.json` (262 events, 7 alerts),
  `data/mixed.json` (243 events, 4 alerts)
- Runs six detection rules (`src/detection.py`), MITRE ATT&CK-mapped
  where a technique genuinely applies:
  - **PHI snooping** — T1078 / T1213: 25 distinct patient records in
    1 hour by one employee outside their unit
  - **Ransomware-style behaviour** — T1486 / T1490: shadow-copy
    deletion + 15 files encrypted in 3 minutes on `WS-HOSP-014`
  - **Payment card fraud** — card testing (8 small authorisations)
    + high-value burst (3 × $2,400+) on test card `4111-…-1111`
  - **Wire / ACH fraud** — $45,000 to a new beneficiary at 02:15
  - **Credential stuffing** — T1110.004: 20 failed logins from one IP
    across 12 accounts, then a success
  - **PHI/payment exfiltration** — T1048 / T1041: 1.2 GB PHI-tagged
    data to an external IP
- Triage queue with dispositions (`NEW → IN_PROGRESS → ESCALATED /
  RESOLVED_TRUE_POSITIVE / CLOSED_FALSE_POSITIVE`) and case management
- Cross-source correlation: one chronological timeline per entity
- Streamlit dashboard: KPIs, alert queue with sector/severity/status
  filters, alert detail with timeline and evidence, cases, playbook
  viewer, shift-handoff generator
- CLI with exit codes: `0` = no alerts, `1` = alerts found,
  `2` = usage/input error; reports in console, JSON and Markdown

## Quick start

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/generate_sample_data.py
.venv/bin/python cli.py data/mixed.json
.venv/bin/python -m pytest tests/ -q
streamlit run app.py
```

See [docs/INSTALLATION.md](docs/INSTALLATION.md) for the full steps.

## Project layout

```
app.py                  Streamlit dashboard
cli.py                  CLI (exit codes 0/1/2)
src/
  models.py             Event / Alert / Case dataclasses
  telemetry.py          Synthetic log generator (seed 42)
  detection.py          Six detection rules
  triage.py             Triage transitions, cases, filters
  correlation.py        Cross-source timelines
  database.py           SQLite storage
  reports.py            Case reports, handoffs, JSON/Markdown
data/                   normal / attack / mixed (seeded JSON)
scripts/                generate_sample_data.py, make_diagrams.py
tests/                  105 pytest tests
docs/                   architecture, playbooks, test results
reports/                CLI output for the three datasets
```

## Verification (real runs, 7 Dec 2026)

- `pytest`: **105 passed in 0.25s**
- Streamlit smoke test: **HTTP 200** on `http://localhost:8502/`
- CLI: normal 186 events / 0 alerts (exit 0); attack 262 events /
  7 alerts — 4 Critical, 3 High (exit 1); mixed 243 events / 4 alerts
  — 1 Critical, 3 High (exit 1)
- Full detail: [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md)

## Limitations

No real PHI, no real payment data, no real incidents. Test card
numbers only. Thresholds are tuned to the seeded datasets, not to a
production environment. The HIPAA breach note in the PHI snooping
playbook is general information, not legal advice. Full list:
[docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Screenshots

The architecture diagram and charts are generated from real runs
(`scripts/make_diagrams.py`). There is **no Streamlit dashboard
screenshot** in this repo: the build machine is headless, so the
screenshot has to be taken on a real machine — see
[docs/INSTALLATION.md](docs/INSTALLATION.md#dashboard-screenshot).

## Contact

Questions or opportunities: akhil.cyg@gmail.com
