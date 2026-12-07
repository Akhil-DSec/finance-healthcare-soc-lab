"""Synthetic telemetry generator (seed 42, deterministic).

Produces four log types for two sectors:

* healthcare — EHR access logs (who viewed which synthetic patient record,
  in which unit) and endpoint logs from hospital workstations.
* finance — payment transaction logs (synthetic test card numbers and
  synthetic accounts only) and online-banking / patient-portal auth logs.
* shared — network / firewall logs (internal and external flows).

Nothing here is real: no real patients, no real accounts, no real card
numbers, no real incident. All names, IPs (TEST-NET ranges 203.0.113.0/24
and 198.51.100.0/24 for "external"), patients, accounts and card numbers
are invented. Card numbers are the well-known test values
4111-1111-1111-1111, 5500-0000-0000-0004 and 3782-822463-10005.

Three datasets:
* ``normal``  — a quiet day; no detection rule should fire.
* ``attack``  — one instance of each of the six detection scenarios.
* ``mixed``   — a normal day plus three of the attack scenarios.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta

from .models import Event, TEST_CARDS

SEED = 42
BASE = datetime(2026, 12, 7, 8, 0, 0)

# --- Synthetic staff, units, patients, accounts --------------------------------

HEALTHCARE_STAFF = [
    ("nurse.ali", "Cardiology"),
    ("dr.patel", "Cardiology"),
    ("nurse.chen", "Oncology"),
    ("dr.okafor", "Oncology"),
    ("nurse.smith", "Emergency"),
    ("dr.lee", "Emergency"),
    ("admin.garcia", "Billing"),
    ("nurse.kim", "Pediatrics"),
]
#: Assigned home unit for every synthetic staff member, including the
#: snooping employee in the attack scenario (invented person).
STAFF_UNITS = dict(HEALTHCARE_STAFF)
STAFF_UNITS["nurse.jones"] = "Radiology"
# The snooping employee in the attack scenario (invented person).
SNOOP_USER = "nurse.jones"
SNOOP_UNIT = "Radiology"

PATIENTS = [f"PAT-{i:04d}" for i in range(1, 121)]
UNITS = ["Cardiology", "Oncology", "Emergency", "Pediatrics", "Radiology",
         "Billing"]

FINANCE_USERS = [
    "cust.1001", "cust.1002", "cust.1003", "cust.1004",
    "cust.1005", "cust.1006", "cust.1007", "cust.1008",
]
ACCOUNTS = [f"ACCT-{i:04d}" for i in range(1, 21)]

HOSPITAL_HOSTS = [f"WS-HOSP-{i:03d}" for i in range(1, 16)]
BANK_HOSTS = [f"WS-BANK-{i:03d}" for i in range(1, 9)]

INTERNAL_IPS = [f"10.20.{i}.{j}" for i in range(1, 4) for j in (11, 24, 37)]
EXTERNAL_IP = "198.51.100.23"          # TEST-NET-2, invented "external" IP
ATTACKER_IP = "203.0.113.77"           # TEST-NET-3, invented attacker IP

NORMAL_PROCESSES = [
    "outlook.exe", "chrome.exe", "epic-client.exe", "notepad.exe",
    "excel.exe", "teams.exe", "banking-portal.exe",
]
NORMAL_COMMANDS = ["", "", "", "ipconfig", "ping 10.20.1.5"]


def _eid(prefix: str, n: int) -> str:
    return f"{prefix}-{n:05d}"


def _ehr_access(rng: random.Random, n: int, ts: datetime, user: str,
                unit: str, patient_id: str, action: str = "view") -> Event:
    return Event(
        event_id=_eid("EHR", n), timestamp=ts, source="ehr",
        sector="healthcare", event_type="ehr_access", user=user,
        host=f"WS-HOSP-{rng.randint(1, 15):03d}", unit=unit,
        patient_id=patient_id, record_action=action,
        details=f"{user} {action}ed record {patient_id} in {unit}",
    )


def _payment(rng: random.Random, n: int, ts: datetime, user: str,
             card: str, amount: float, success: bool = True) -> Event:
    return Event(
        event_id=_eid("PAY", n), timestamp=ts, source="payment",
        sector="finance", event_type="card_transaction", user=user,
        card_number=card, account_id=rng.choice(ACCOUNTS), amount=amount,
        success=success,
        details=f"Card {card[-4:]} charged ${amount:.2f}",
    )


def _wire(rng: random.Random, n: int, ts: datetime, user: str,
          amount: float, beneficiary: str, known: bool) -> Event:
    return Event(
        event_id=_eid("WIRE", n), timestamp=ts, source="payment",
        sector="finance", event_type="wire_transfer", user=user,
        account_id=rng.choice(ACCOUNTS), amount=amount,
        beneficiary=beneficiary, beneficiary_known=known,
        details=f"Wire ${amount:,.2f} to {beneficiary} "
                f"({'known' if known else 'NEW'} beneficiary)",
    )


def _auth(rng: random.Random, n: int, ts: datetime, user: str, ip: str,
          success: bool, system: str = "patient_portal") -> Event:
    sector = "healthcare" if system == "patient_portal" else "finance"
    return Event(
        event_id=_eid("AUTH", n), timestamp=ts, source="auth",
        sector=sector, event_type="login", user=user, ip=ip,
        success=success,
        details=f"{'Successful' if success else 'Failed'} login to "
                f"{system} for {user} from {ip}",
    )


def _endpoint(rng: random.Random, n: int, ts: datetime, host: str,
              process: str, command: str = "", file_path: str = "",
              sector: str = "healthcare") -> Event:
    return Event(
        event_id=_eid("END", n), timestamp=ts, source="endpoint",
        sector=sector, event_type="process_exec", host=host,
        process=process, command=command, file_path=file_path,
        details=f"{process} {command} on {host}".strip(),
    )


def _network(rng: random.Random, n: int, ts: datetime, host: str,
             dest_ip: str, bytes_out: int, data_tag: str = "",
             sector: str = "healthcare") -> Event:
    return Event(
        event_id=_eid("NET", n), timestamp=ts, source="network",
        sector=sector, event_type="net_flow", host=host,
        dest_ip=dest_ip, bytes_out=bytes_out, data_tag=data_tag,
        details=f"{bytes_out:,} bytes out from {host} to {dest_ip}",
    )


# --- Normal (baseline) traffic ---------------------------------------------------

def _normal_day(rng: random.Random) -> list[Event]:
    """A quiet day. Deliberately kept below every detection threshold."""
    events: list[Event] = []
    n = 0

    def nxt() -> int:
        nonlocal n
        n += 1
        return n

    # EHR access: each staff member views a few records in their own unit.
    # Max ~4 distinct patients per user per hour: well under the snooping
    # threshold of 10 distinct patients in 1 hour.
    for hour in range(8, 17):
        for user, unit in rng.sample(HEALTHCARE_STAFF, 5):
            for _ in range(rng.randint(1, 3)):
                ts = BASE + timedelta(hours=hour - 8,
                                      minutes=rng.randint(0, 59))
                events.append(_ehr_access(
                    rng, nxt(), ts, user, unit,
                    rng.choice(PATIENTS[:60])))

    # Payment transactions: ordinary amounts, at most one high-value
    # transaction per card per day.
    for i in range(30):
        ts = BASE + timedelta(minutes=rng.randint(0, 540))
        card = TEST_CARDS[i % len(TEST_CARDS)]
        amount = round(rng.uniform(5, 180), 2)
        events.append(_payment(rng, nxt(), ts,
                               FINANCE_USERS[i % len(FINANCE_USERS)],
                               card, amount))
    # One legitimate high-value purchase.
    events.append(_payment(rng, nxt(), BASE + timedelta(hours=3),
                           "cust.1002", TEST_CARDS[0], 1450.00))

    # One legitimate wire to a known beneficiary, during business hours.
    events.append(_wire(rng, nxt(), BASE + timedelta(hours=5),
                        "cust.1003", 8500.00, "City General Hospital",
                        known=True))

    # Auth: mostly successful; a few isolated failures (<=2 per IP).
    for i in range(24):
        ts = BASE + timedelta(minutes=rng.randint(0, 540))
        events.append(_auth(rng, nxt(), ts,
                            rng.choice(FINANCE_USERS + ["patient.01",
                                                        "patient.02"]),
                            rng.choice(INTERNAL_IPS), success=True))
    for i in range(3):
        ts = BASE + timedelta(hours=2 + i, minutes=10 * i)
        events.append(_auth(rng, nxt(), ts, "cust.1004",
                            INTERNAL_IPS[i], success=False))

    # Endpoint: normal processes on hospital and bank hosts.
    for i in range(20):
        ts = BASE + timedelta(minutes=rng.randint(0, 540))
        events.append(_endpoint(rng, nxt(), ts,
                                rng.choice(HOSPITAL_HOSTS),
                                rng.choice(NORMAL_PROCESSES),
                                rng.choice(NORMAL_COMMANDS)))

    # Network: small internal flows; one modest external backup (40 MB).
    for i in range(15):
        ts = BASE + timedelta(minutes=rng.randint(0, 540))
        events.append(_network(rng, nxt(), ts,
                               rng.choice(HOSPITAL_HOSTS + BANK_HOSTS),
                               rng.choice(INTERNAL_IPS),
                               rng.randint(1_000, 5_000_000)))
    events.append(_network(rng, nxt(), BASE + timedelta(hours=6),
                           "WS-HOSP-003", "198.51.100.10",
                           40_000_000, data_tag="backup",
                           sector="healthcare"))

    events.sort(key=lambda e: e.timestamp)
    return events


# --- Attack scenarios ------------------------------------------------------------

def _scenario_phi_snooping(rng: random.Random, start_id: int,
                           base_ts: datetime) -> list[Event]:
    """nurse.jones (Radiology) views 25 records outside their unit in
    ~40 minutes, including 18 patients from other units."""
    events = []
    patients = rng.sample(PATIENTS, 25)
    for i, patient in enumerate(patients):
        unit = rng.choice([u for u in UNITS if u != SNOOP_UNIT])
        events.append(_ehr_access(
            rng, start_id + i, base_ts + timedelta(minutes=i * 2),
            SNOOP_USER, unit, patient))
    return events


def _scenario_ransomware(rng: random.Random, start_id: int,
                         base_ts: datetime) -> list[Event]:
    """Mass file-encryption pattern on WS-HOSP-014 plus a shadow-copy
    deletion command (vssadmin)."""
    events = []
    host = "WS-HOSP-014"
    events.append(_endpoint(rng, start_id, base_ts, host,
                            "vssadmin.exe",
                            "delete shadows /all /quiet",
                            sector="healthcare"))
    events.append(_endpoint(rng, start_id + 1, base_ts, host,
                            "bcdedit.exe",
                            "/set {default} recoveryenabled No",
                            sector="healthcare"))
    for i in range(15):
        events.append(_endpoint(
            rng, start_id + 2 + i,
            base_ts + timedelta(seconds=30 + i * 12), host,
            "ransomware-sim.exe", "",
            file_path=f"C:\\PatientData\\file_{i:03d}.docx.encrypted",
            sector="healthcare"))
    return events


def _scenario_card_fraud(rng: random.Random, start_id: int,
                         base_ts: datetime) -> list[Event]:
    """Card testing: 8 rapid small authorisations ($1-$4) on the test
    card 4111-1111-1111-1111, then 3 high-value transactions ($2,400+)
    within 30 minutes."""
    events = []
    card = TEST_CARDS[0]
    for i in range(8):
        events.append(_payment(rng, start_id + i,
                               base_ts + timedelta(minutes=i),
                               "cust.1001", card,
                               round(rng.uniform(1, 4), 2)))
    for i in range(3):
        events.append(_payment(rng, start_id + 8 + i,
                               base_ts + timedelta(minutes=12 + i * 9),
                               "cust.1001", card,
                               round(rng.uniform(2400, 2900), 2)))
    return events


def _scenario_wire_fraud(rng: random.Random, start_id: int,
                         base_ts: datetime) -> list[Event]:
    """$45,000 wire at 02:15 to a brand-new beneficiary."""
    return [_wire(rng, start_id, base_ts, "cust.1005", 45000.00,
                   "Offshore Holdings LLC (NEW)", known=False)]


def _scenario_credential_stuffing(rng: random.Random, start_id: int,
                                  base_ts: datetime) -> list[Event]:
    """20 failed logins from one external IP across 12 accounts in
    4 minutes, followed by one successful login."""
    events = []
    users = [f"cust.100{i}" for i in range(1, 9)] + \
            [f"patient.0{i}" for i in range(1, 5)]
    for i in range(20):
        events.append(_auth(rng, start_id + i,
                            base_ts + timedelta(seconds=i * 12),
                            users[i % len(users)], ATTACKER_IP,
                            success=False,
                            system="online_banking"
                            if i % 2 == 0 else "patient_portal"))
    events.append(_auth(rng, start_id + 20, base_ts + timedelta(minutes=5),
                        "cust.1007", ATTACKER_IP, success=True,
                        system="online_banking"))
    return events


def _scenario_exfiltration(rng: random.Random, start_id: int,
                           base_ts: datetime) -> list[Event]:
    """1.2 GB outbound to an external IP, tagged as PHI/payment data,
    from a hospital workstation."""
    return [_network(rng, start_id, base_ts, "WS-HOSP-007", EXTERNAL_IP,
                     1_200_000_000, data_tag="phi_export",
                     sector="healthcare")]


SCENARIO_BUILDERS = {
    "phi_snooping": _scenario_phi_snooping,
    "ransomware": _scenario_ransomware,
    "card_fraud": _scenario_card_fraud,
    "wire_fraud": _scenario_wire_fraud,
    "credential_stuffing": _scenario_credential_stuffing,
    "exfiltration": _scenario_exfiltration,
}


def _attack_day(rng: random.Random, scenarios: list[str]) -> list[Event]:
    """Normal baseline plus the requested attack scenarios."""
    events = _normal_day(rng)
    next_id = 90000
    # Stagger scenario start times through the day.
    starts = {
        "phi_snooping": BASE + timedelta(hours=2),
        "ransomware": BASE + timedelta(hours=4),
        "card_fraud": BASE + timedelta(hours=5),
        "wire_fraud": BASE.replace(hour=2, minute=15),
        "credential_stuffing": BASE + timedelta(hours=6),
        "exfiltration": BASE + timedelta(hours=7),
    }
    for name in scenarios:
        chunk = SCENARIO_BUILDERS[name](rng, next_id, starts[name])
        next_id += len(chunk) + 100
        events.extend(chunk)
    events.sort(key=lambda e: e.timestamp)
    # Re-number sequentially for a clean, stable dataset.
    for i, ev in enumerate(events, start=1):
        prefix = ev.event_id.split("-")[0]
        ev.event_id = f"{prefix}-{i:05d}"
    return events


def generate_dataset(kind: str) -> list[Event]:
    """Generate one of ``normal``, ``attack`` or ``mixed``."""
    if kind not in ("normal", "attack", "mixed"):
        raise ValueError(f"unknown dataset kind: {kind!r}")
    rng = random.Random(SEED)
    if kind == "normal":
        return _normal_day(rng)
    if kind == "attack":
        return _attack_day(rng, list(SCENARIO_BUILDERS))
    return _attack_day(rng, ["phi_snooping", "card_fraud",
                             "credential_stuffing"])


def events_to_json(events: list[Event]) -> str:
    return json.dumps([e.to_dict() for e in events], indent=2)


def events_from_json(text: str) -> list[Event]:
    from .models import Event as _Event
    return [_Event.from_dict(d) for d in json.loads(text)]
