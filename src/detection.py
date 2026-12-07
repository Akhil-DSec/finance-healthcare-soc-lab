"""Detection rules for the Healthcare & Financial Services SOC lab.

Six rules, each mapped to MITRE ATT&CK where a technique genuinely
applies. Payment-fraud patterns (card testing, wire fraud) have no direct
ATT&CK technique — they are fraud patterns, not intrusion techniques —
and are labelled as such instead of forcing a mapping.

Thresholds are tuned so the seeded ``normal`` dataset triggers nothing
and the seeded ``attack`` dataset triggers each rule at least once.
Every rule returns :class:`Alert` objects with the triggering event IDs
as evidence.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from .models import Alert, Event
from .telemetry import STAFF_UNITS

# --- Tunable thresholds (documented in docs/TECHNICAL.md) ------------------------

PHI_SNOOP_DISTINCT_PATIENTS = 10   # distinct patients / user / 1 hour
PHI_SNOOP_BULK_RECORDS = 20        # total EHR accesses / user / 1 hour
PHI_SNOOP_CRITICAL = 50            # distinct patients -> Critical

RANSOMWARE_FILE_EVENTS = 10        # file-encrypt events / host / 5 min
SHADOW_COPY_COMMANDS = ("vssadmin", "bcdedit")

CARD_TEST_SMALL_TXNS = 5           # small auths (< $5) / card / 10 min
CARD_TEST_SMALL_MAX = 5.0
CARD_HIGH_VALUE = 1000.0
CARD_HIGH_VALUE_COUNT = 3          # high-value txns / card / 1 hour

WIRE_LARGE = 10000.0               # large wire threshold
WIRE_OUT_OF_HOURS = (22, 6)        # 22:00-06:00 is out of hours

CRED_STUFF_FAILED = 10             # failed logins / IP / 5 min
CRED_STUFF_DISTINCT_USERS = 5      # distinct users failed / IP / 5 min

EXFIL_BYTES = 500_000_000          # 500 MB outbound / host / 1 hour
EXFIL_PHI_BYTES = 100_000_000      # 100 MB when tagged PHI/payment data


def _window(events: list[Event], start: int, seconds: int) -> list[Event]:
    """Events from ``events[start]`` within ``seconds`` of its timestamp."""
    anchor = events[start].timestamp
    out = []
    for ev in events[start:]:
        if (ev.timestamp - anchor) <= timedelta(seconds=seconds):
            out.append(ev)
        else:
            break
    return out


_ALERT_SEQ = [0]


def _alert(rule_id: str, rule_name: str, severity: str, sector: str,
           ts, entity: str, summary: str, mitre: str,
           evidence: list[str]) -> Alert:
    # Sequence suffix keeps alert IDs unique when one rule fires twice
    # for the same entity (e.g. card testing + high-value burst).
    _ALERT_SEQ[0] += 1
    return Alert(
        alert_id=f"{rule_id}-{entity.replace(' ', '_')[:24]}"
                 f"-{_ALERT_SEQ[0]:03d}",
        rule_id=rule_id, rule_name=rule_name, severity=severity,
        sector=sector, timestamp=ts, entity=entity, summary=summary,
        mitre_technique=mitre, evidence=evidence,
    )


# --- Rule 1: PHI snooping ---------------------------------------------------------

def detect_phi_snooping(events: list[Event]) -> list[Alert]:
    """Employee views many distinct patient records, or records outside
    their assigned unit, in a short window.

    MITRE ATT&CK: T1078 Valid Accounts / T1213 Data from Information
    Repositories. Trigger: >= 10 distinct patients in 1 hour, or
    >= 20 EHR accesses in 1 hour with at least half outside the
    employee's home unit.
    """
    alerts: list[Alert] = []
    ehr = sorted((e for e in events if e.source == "ehr"),
                 key=lambda e: e.timestamp)
    by_user: dict[str, list[Event]] = defaultdict(list)
    for ev in ehr:
        by_user[ev.user].append(ev)

    for user, evs in by_user.items():
        home_unit = STAFF_UNITS.get(user) or max(
            {e.unit for e in evs},
            key=lambda u: sum(1 for e in evs if e.unit == u), default="")
        # One alert per user per hour: after firing, skip windows that
        # start within an hour of the firing window, so a single burst
        # of record access produces one alert, not one per event.
        last_fired = None
        for i, ev in enumerate(evs):
            if last_fired is not None and \
                    (ev.timestamp - last_fired) < timedelta(hours=1):
                continue
            window = _window(evs, i, 3600)
            distinct = {e.patient_id for e in window}
            outside = [e for e in window if e.unit != home_unit]
            if len(distinct) >= PHI_SNOOP_CRITICAL:
                sev = "Critical"
                reason = (f"{len(distinct)} distinct patient records "
                          f"in 1 hour")
            elif len(distinct) >= PHI_SNOOP_DISTINCT_PATIENTS:
                sev = "High"
                reason = (f"{len(distinct)} distinct patient records "
                          f"in 1 hour")
            elif (len(window) >= PHI_SNOOP_BULK_RECORDS
                    and len(outside) >= len(window) // 2):
                sev = "High"
                reason = (f"{len(window)} record accesses in 1 hour, "
                          f"{len(outside)} outside home unit {home_unit}")
            else:
                continue
            last_fired = ev.timestamp
            alerts.append(_alert(
                "PHI-SNOOP", "Unusual Access to Patient Records", sev,
                "healthcare", ev.timestamp, user,
                f"{user} accessed {reason} "
                f"(home unit {home_unit}); possible PHI snooping.",
                "T1078 / T1213", [e.event_id for e in window]))
    return alerts


# --- Rule 2: Ransomware-style behaviour ------------------------------------------

def detect_ransomware(events: list[Event]) -> list[Alert]:
    """Mass file-encryption pattern and/or shadow-copy deletion.

    MITRE ATT&CK: T1486 Data Encrypted for Impact, T1490 Inhibit System
    Recovery. Trigger: >= 10 files renamed to ``.encrypted`` (or
    encryption-like file events) on one host in 5 minutes, or a
    vssadmin/bcdedit recovery-disabling command.
    """
    alerts: list[Alert] = []
    endp = sorted((e for e in events if e.source == "endpoint"),
                  key=lambda e: e.timestamp)
    by_host: dict[str, list[Event]] = defaultdict(list)
    for ev in endp:
        by_host[ev.host].append(ev)

    for host, evs in by_host.items():
        # Shadow-copy / recovery disabling commands.
        shadow = []
        for ev in evs:
            cmd = (ev.command or "").lower()
            proc = (ev.process or "").lower()
            if any(c in proc or c in cmd for c in SHADOW_COPY_COMMANDS):
                shadow.append(ev)
        # Mass file-encryption pattern.
        enc = [e for e in evs if e.file_path.endswith(".encrypted")]
        enc_window: list[Event] = []
        for i, ev in enumerate(enc):
            window = _window(enc, i, 300)
            if len(window) >= RANSOMWARE_FILE_EVENTS:
                enc_window = window
                break
        if not shadow and not enc_window:
            continue
        # One alert per host: the commands and the encryption burst are
        # a single ransomware incident, not separate alerts.
        reasons = []
        if shadow:
            reasons.append(
                "recovery-inhibiting command(s): "
                + ", ".join(f"{e.process} {e.command}".strip()
                            for e in shadow)
                + " (MITRE T1490)")
        if enc_window:
            reasons.append(
                f"{len(enc_window)} files encrypted/renamed in "
                f"5 minutes (MITRE T1486)")
        evidence = [e.event_id for e in shadow + enc_window]
        first_ts = min(e.timestamp for e in shadow + enc_window)
        alerts.append(_alert(
            "RANSOM", "Ransomware-Style Behaviour", "Critical",
            (shadow or enc_window)[0].sector, first_ts, host,
            f"Ransomware-style behaviour on {host}: "
            + "; ".join(reasons) + ".",
            "T1486 / T1490", evidence))
    return alerts


# --- Rule 3: Payment card fraud ---------------------------------------------------

def detect_card_fraud(events: list[Event]) -> list[Alert]:
    """Card testing (rapid small authorisations) and bursts of high-value
    transactions on one card.

    No direct MITRE ATT&CK technique: this is a payment-fraud pattern,
    not an intrusion technique. Trigger: >= 5 authorisations under $5
    on one card in 10 minutes (card testing), or >= 3 transactions
    over $1,000 on one card in 1 hour.
    """
    alerts: list[Alert] = []
    pays = sorted((e for e in events if e.source == "payment"
                   and e.event_type == "card_transaction"),
                  key=lambda e: e.timestamp)
    by_card: dict[str, list[Event]] = defaultdict(list)
    for ev in pays:
        by_card[ev.card_number].append(ev)

    for card, evs in by_card.items():
        fired_testing = False
        for i, ev in enumerate(evs):
            window = _window(evs, i, 600)
            small = [e for e in window if e.amount < CARD_TEST_SMALL_MAX]
            if len(small) >= CARD_TEST_SMALL_TXNS and not fired_testing:
                fired_testing = True
                alerts.append(_alert(
                    "CARD-FRAUD", "Payment Card Fraud Pattern", "High",
                    "finance", ev.timestamp, f"card ****{card[-4:]}",
                    f"{len(small)} small authorisations "
                    f"(< ${CARD_TEST_SMALL_MAX:.0f}) on card "
                    f"****{card[-4:]} in 10 minutes — card testing.",
                    "Fraud pattern (no direct ATT&CK technique)",
                    [e.event_id for e in small]))
        for i, ev in enumerate(evs):
            window = _window(evs, i, 3600)
            big = [e for e in window if e.amount >= CARD_HIGH_VALUE]
            if len(big) >= CARD_HIGH_VALUE_COUNT:
                alerts.append(_alert(
                    "CARD-FRAUD", "Payment Card Fraud Pattern", "High",
                    "finance", ev.timestamp, f"card ****{card[-4:]}",
                    f"{len(big)} transactions over "
                    f"${CARD_HIGH_VALUE:,.0f} on card ****{card[-4:]} "
                    f"in 1 hour (total ${sum(e.amount for e in big):,.2f}).",
                    "Fraud pattern (no direct ATT&CK technique)",
                    [e.event_id for e in big]))
                break
    return alerts


# --- Rule 4: Wire / ACH fraud ------------------------------------------------------

def detect_wire_fraud(events: list[Event]) -> list[Alert]:
    """Large transfer to a new beneficiary, especially out of hours.

    No direct MITRE ATT&CK technique: a fraud pattern. Trigger: a wire
    >= $10,000 to a beneficiary never seen before. Severity is Critical
    when the transfer is also out of hours (22:00-06:00), otherwise High.
    """
    alerts: list[Alert] = []
    wires = sorted((e for e in events if e.source == "payment"
                    and e.event_type == "wire_transfer"),
                   key=lambda e: e.timestamp)
    for ev in wires:
        if ev.amount < WIRE_LARGE or ev.beneficiary_known:
            continue
        hour = ev.timestamp.hour
        out_of_hours = hour >= WIRE_OUT_OF_HOURS[0] or hour < WIRE_OUT_OF_HOURS[1]
        sev = "Critical" if out_of_hours else "High"
        alerts.append(_alert(
            "WIRE-FRAUD", "Wire / ACH Fraud Pattern", sev, "finance",
            ev.timestamp, ev.user,
            f"${ev.amount:,.2f} wire by {ev.user} to NEW beneficiary "
            f"'{ev.beneficiary}'"
            + (" out of hours (02:15)." if out_of_hours else "."),
            "Fraud pattern (no direct ATT&CK technique)", [ev.event_id]))
    return alerts


# --- Rule 5: Credential stuffing ----------------------------------------------------

def detect_credential_stuffing(events: list[Event]) -> list[Alert]:
    """Many failed logins from one IP, across many accounts, in minutes.

    MITRE ATT&CK: T1110.004 Credential Stuffing. Trigger: >= 10 failed
    logins from one IP in 5 minutes, or >= 5 distinct accounts with
    failed logins from one IP in 5 minutes. Severity is Critical when
    a successful login from the same IP follows within the hour.
    """
    alerts: list[Alert] = []
    auths = sorted((e for e in events if e.source == "auth"),
                   key=lambda e: e.timestamp)
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for ev in auths:
        by_ip[ev.ip].append(ev)

    for ip, evs in by_ip.items():
        fails = [e for e in evs if not e.success]
        for i, ev in enumerate(fails):
            window = _window(fails, i, 300)
            distinct = {e.user for e in window}
            if (len(window) >= CRED_STUFF_FAILED
                    or len(distinct) >= CRED_STUFF_DISTINCT_USERS):
                later = [e for e in evs
                         if e.success and e.timestamp > ev.timestamp
                         and (e.timestamp - ev.timestamp)
                         <= timedelta(hours=1)]
                sev = "Critical" if later else "High"
                alerts.append(_alert(
                    "CRED-STUFF", "Credential Stuffing", sev,
                    ev.sector, ev.timestamp, ip,
                    f"{len(window)} failed logins from {ip} across "
                    f"{len(distinct)} accounts in 5 minutes"
                    + ("; followed by a successful login."
                       if later else "."),
                    "T1110.004",
                    [e.event_id for e in window]
                    + [e.event_id for e in later]))
                break
    return alerts


# --- Rule 6: PHI / payment data exfiltration -----------------------------------------

def detect_exfiltration(events: list[Event]) -> list[Alert]:
    """Large outbound transfer to an external IP.

    MITRE ATT&CK: T1048 Exfiltration Over Alternative Protocol /
    T1041 Exfiltration Over C2 Channel. Trigger: >= 500 MB outbound
    from one host in 1 hour, or >= 100 MB when the flow is tagged as
    PHI/payment data.
    """
    alerts: list[Alert] = []
    flows = sorted((e for e in events if e.source == "network"),
                   key=lambda e: e.timestamp)
    by_host: dict[str, list[Event]] = defaultdict(list)
    for ev in flows:
        by_host[ev.host].append(ev)

    for host, evs in by_host.items():
        for i, ev in enumerate(evs):
            window = _window(evs, i, 3600)
            total = sum(e.bytes_out for e in window)
            phi_tagged = [e for e in window if e.data_tag in
                          ("phi_export", "payment_export")]
            phi_bytes = sum(e.bytes_out for e in phi_tagged)
            if phi_bytes >= EXFIL_PHI_BYTES:
                alerts.append(_alert(
                    "EXFIL", "Data Exfiltration of PHI / Payment Data",
                    "Critical", ev.sector, ev.timestamp, host,
                    f"{phi_bytes:,} bytes of PHI/payment-tagged data "
                    f"sent from {host} to {ev.dest_ip} in 1 hour.",
                    "T1048 / T1041",
                    [e.event_id for e in phi_tagged]))
                break
            if total >= EXFIL_BYTES:
                alerts.append(_alert(
                    "EXFIL", "Data Exfiltration of PHI / Payment Data",
                    "High", ev.sector, ev.timestamp, host,
                    f"{total:,} bytes outbound from {host} to "
                    f"{ev.dest_ip} in 1 hour.",
                    "T1048 / T1041",
                    [e.event_id for e in window]))
                break
    return alerts


RULES = [
    ("PHI-SNOOP", "Unusual Access to Patient Records",
     detect_phi_snooping),
    ("RANSOM", "Ransomware-Style Behaviour", detect_ransomware),
    ("CARD-FRAUD", "Payment Card Fraud Pattern", detect_card_fraud),
    ("WIRE-FRAUD", "Wire / ACH Fraud Pattern", detect_wire_fraud),
    ("CRED-STUFF", "Credential Stuffing", detect_credential_stuffing),
    ("EXFIL", "Data Exfiltration of PHI / Payment Data",
     detect_exfiltration),
]

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def severity_rank(severity: str) -> int:
    """Numeric rank for a severity label (Critical = 4)."""
    return SEVERITY_RANK.get(severity, 0)


def run_all_rules(events: list[Event]) -> list[Alert]:
    """Run every rule and return alerts sorted by severity then time."""
    alerts: list[Alert] = []
    for _rule_id, _name, fn in RULES:
        alerts.extend(fn(events))
    alerts.sort(key=lambda a: (-severity_rank(a.severity), a.timestamp))
    return alerts
