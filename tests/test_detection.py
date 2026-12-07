"""Tests for the six detection rules: trigger, non-trigger, boundary."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from src.detection import (
    CARD_HIGH_VALUE, CARD_HIGH_VALUE_COUNT, CARD_TEST_SMALL_MAX,
    CARD_TEST_SMALL_TXNS, CRED_STUFF_DISTINCT_USERS, CRED_STUFF_FAILED,
    EXFIL_BYTES, EXFIL_PHI_BYTES, PHI_SNOOP_DISTINCT_PATIENTS,
    RANSOMWARE_FILE_EVENTS, WIRE_LARGE, detect_card_fraud,
    detect_credential_stuffing, detect_exfiltration, detect_phi_snooping,
    detect_ransomware, detect_wire_fraud, run_all_rules,
    severity_rank,
)
from src.models import Event
from src.telemetry import generate_dataset

T0 = datetime(2026, 12, 7, 9, 0, 0)


def _ev(n, **kw):
    base = dict(event_id=f"T-{n:05d}", timestamp=T0, source="ehr",
                sector="healthcare", event_type="ehr_access")
    base.update(kw)
    return Event(**base)


def _ehr(n, user, patient, unit="Cardiology", minutes=0):
    return _ev(n, user=user, patient_id=patient,
               unit=unit, timestamp=T0 + timedelta(minutes=minutes))


# --- PHI snooping ---------------------------------------------------------------

def test_phi_snooping_triggers_on_bulk_distinct_patients():
    events = [_ehr(i, "nurse.jones", f"PAT-{i:04d}",
                   unit="Oncology", minutes=i)
              for i in range(PHI_SNOOP_DISTINCT_PATIENTS + 2)]
    alerts = detect_phi_snooping(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "PHI-SNOOP"
    assert alerts[0].severity == "High"
    assert alerts[0].entity == "nurse.jones"


def test_phi_snooping_no_trigger_below_threshold():
    events = [_ehr(i, "nurse.ali", f"PAT-{i:04d}", minutes=i * 5)
              for i in range(PHI_SNOOP_DISTINCT_PATIENTS - 1)]
    assert detect_phi_snooping(events) == []


def test_phi_snooping_boundary_exactly_at_threshold():
    events = [_ehr(i, "nurse.ali", f"PAT-{i:04d}", minutes=i)
              for i in range(PHI_SNOOP_DISTINCT_PATIENTS)]
    alerts = detect_phi_snooping(events)
    assert len(alerts) == 1


def test_phi_snooping_one_alert_per_burst_not_per_event():
    events = [_ehr(i, "nurse.jones", f"PAT-{i:04d}", minutes=i)
              for i in range(25)]
    assert len(detect_phi_snooping(events)) == 1


def test_phi_snooping_critical_at_fifty():
    events = [_ehr(i, "nurse.jones", f"PAT-{i:04d}", minutes=i)
              for i in range(50)]
    alerts = detect_phi_snooping(events)
    assert alerts[0].severity == "Critical"


def test_phi_snooping_window_expiry():
    """Same user, 10 patients spread over 3 hours: no single 1h window
    reaches the threshold."""
    events = [_ehr(i, "nurse.ali", f"PAT-{i:04d}", minutes=i * 20)
              for i in range(10)]
    assert detect_phi_snooping(events) == []


# --- Ransomware -----------------------------------------------------------------

def _enc(n, host, minutes=0, seconds=0):
    return _ev(n, source="endpoint", sector="healthcare",
               event_type="process_exec", host=host,
               process="ransomware-sim.exe",
               file_path=f"C:\\Data\\f{n}.docx.encrypted",
               timestamp=T0 + timedelta(minutes=minutes, seconds=seconds))


def test_ransomware_triggers_on_mass_encryption():
    events = [_enc(i, "WS-HOSP-014", seconds=i * 10)
              for i in range(RANSOMWARE_FILE_EVENTS)]
    alerts = detect_ransomware(events)
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"
    assert "T1486" in alerts[0].mitre_technique


def test_ransomware_no_trigger_below_threshold():
    events = [_enc(i, "WS-HOSP-014", seconds=i * 10)
              for i in range(RANSOMWARE_FILE_EVENTS - 1)]
    assert detect_ransomware(events) == []


def test_ransomware_shadow_copy_command_triggers():
    events = [_ev(1, source="endpoint", event_type="process_exec",
                  host="WS-HOSP-002", process="vssadmin.exe",
                  command="delete shadows /all /quiet")]
    alerts = detect_ransomware(events)
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"
    assert "T1490" in alerts[0].mitre_technique


def test_ransomware_bcdedit_triggers():
    events = [_ev(1, source="endpoint", event_type="process_exec",
                  host="WS-HOSP-002", process="bcdedit.exe",
                  command="/set {default} recoveryenabled No")]
    assert len(detect_ransomware(events)) == 1


def test_ransomware_normal_process_no_trigger():
    events = [_ev(1, source="endpoint", event_type="process_exec",
                  host="WS-HOSP-002", process="outlook.exe")]
    assert detect_ransomware(events) == []


def test_ransomware_one_alert_per_host():
    events = [_enc(i, "WS-HOSP-014", seconds=i * 10) for i in range(15)]
    events.append(_ev(99, source="endpoint", event_type="process_exec",
                      host="WS-HOSP-014", process="vssadmin.exe",
                      command="delete shadows /all /quiet"))
    assert len(detect_ransomware(events)) == 1


# --- Card fraud -----------------------------------------------------------------

def _pay(n, card, amount, minutes=0):
    return _ev(n, source="payment", sector="finance",
               event_type="card_transaction", user="cust.1001",
               card_number=card, amount=amount,
               timestamp=T0 + timedelta(minutes=minutes))


def test_card_testing_triggers():
    events = [_pay(i, "4111-1111-1111-1111", 2.50, minutes=i)
              for i in range(CARD_TEST_SMALL_TXNS)]
    alerts = detect_card_fraud(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "CARD-FRAUD"


def test_card_testing_boundary_below_threshold():
    events = [_pay(i, "4111-1111-1111-1111", 2.50, minutes=i)
              for i in range(CARD_TEST_SMALL_TXNS - 1)]
    assert detect_card_fraud(events) == []


def test_card_testing_small_amount_boundary():
    """Authorisations at exactly $5 are not 'small' (strictly < $5)."""
    events = [_pay(i, "4111-1111-1111-1111", CARD_TEST_SMALL_MAX,
                   minutes=i) for i in range(CARD_TEST_SMALL_TXNS)]
    assert detect_card_fraud(events) == []


def test_card_high_value_burst_triggers():
    events = [_pay(i, "4111-1111-1111-1111", 2500.00, minutes=i * 10)
              for i in range(CARD_HIGH_VALUE_COUNT)]
    alerts = detect_card_fraud(events)
    assert len(alerts) == 1
    assert "$7,500.00" in alerts[0].summary  # 3 x $2,500


def test_card_high_value_below_threshold():
    events = [_pay(i, "4111-1111-1111-1111", CARD_HIGH_VALUE - 1,
                   minutes=i * 10) for i in range(CARD_HIGH_VALUE_COUNT)]
    assert detect_card_fraud(events) == []


def test_card_normal_spending_no_trigger():
    events = [_pay(i, "4111-1111-1111-1111", 45.00, minutes=i * 60)
              for i in range(5)]
    assert detect_card_fraud(events) == []


# --- Wire fraud -----------------------------------------------------------------

def _wire(n, amount, known, hour=10):
    return _ev(n, source="payment", sector="finance",
               event_type="wire_transfer", user="cust.1005",
               amount=amount, beneficiary="New Vendor LLC",
               beneficiary_known=known,
               timestamp=T0.replace(hour=hour))


def test_wire_fraud_triggers_new_beneficiary_large():
    alerts = detect_wire_fraud([_wire(1, 45000.00, known=False, hour=10)])
    assert len(alerts) == 1
    assert alerts[0].severity == "High"


def test_wire_fraud_critical_out_of_hours():
    alerts = detect_wire_fraud([_wire(1, 45000.00, known=False, hour=2)])
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"


def test_wire_fraud_no_trigger_known_beneficiary():
    assert detect_wire_fraud([_wire(1, 45000.00, known=True)]) == []


def test_wire_fraud_no_trigger_below_amount():
    assert detect_wire_fraud(
        [_wire(1, WIRE_LARGE - 1, known=False)]) == []


def test_wire_fraud_boundary_exactly_at_amount():
    alerts = detect_wire_fraud([_wire(1, WIRE_LARGE, known=False)])
    assert len(alerts) == 1


# --- Credential stuffing --------------------------------------------------------

def _auth(n, user, ip, success, seconds=0):
    return _ev(n, source="auth", sector="finance", event_type="login",
               user=user, ip=ip, success=success,
               timestamp=T0 + timedelta(seconds=seconds))


def test_cred_stuffing_triggers_many_failures():
    events = [_auth(i, f"cust.100{i % 8 + 1}", "203.0.113.77", False,
                    seconds=i * 10) for i in range(CRED_STUFF_FAILED)]
    alerts = detect_credential_stuffing(events)
    assert len(alerts) == 1
    assert alerts[0].mitre_technique == "T1110.004"


def test_cred_stuffing_critical_when_success_follows():
    events = [_auth(i, f"cust.100{i % 8 + 1}", "203.0.113.77", False,
                    seconds=i * 10) for i in range(CRED_STUFF_FAILED)]
    events.append(_auth(99, "cust.1007", "203.0.113.77", True,
                        seconds=400))
    alerts = detect_credential_stuffing(events)
    assert alerts[0].severity == "Critical"


def test_cred_stuffing_no_trigger_below_threshold():
    events = [_auth(i, "cust.1001", "203.0.113.77", False, seconds=i * 10)
              for i in range(CRED_STUFF_FAILED - 1)]
    assert detect_credential_stuffing(events) == []


def test_cred_stuffing_distinct_users_trigger():
    """5 distinct accounts failing from one IP also triggers."""
    events = [_auth(i, f"cust.100{i + 1}", "203.0.113.77", False,
                    seconds=i * 10)
              for i in range(CRED_STUFF_DISTINCT_USERS)]
    assert len(detect_credential_stuffing(events)) == 1


def test_cred_stuffing_spread_over_time_no_trigger():
    events = [_auth(i, f"cust.100{i % 8 + 1}", "203.0.113.77", False,
                    seconds=i * 120) for i in range(CRED_STUFF_FAILED)]
    assert detect_credential_stuffing(events) == []


# --- Exfiltration ---------------------------------------------------------------

def _flow(n, host, dest, bytes_out, tag="", minutes=0):
    return _ev(n, source="network", sector="healthcare",
               event_type="net_flow", host=host, dest_ip=dest,
               bytes_out=bytes_out, data_tag=tag,
               timestamp=T0 + timedelta(minutes=minutes))


def test_exfiltration_triggers_large_outbound():
    events = [_flow(1, "WS-HOSP-007", "198.51.100.23", EXFIL_BYTES)]
    alerts = detect_exfiltration(events)
    assert len(alerts) == 1
    assert alerts[0].severity == "High"


def test_exfiltration_phi_tag_lower_threshold():
    events = [_flow(1, "WS-HOSP-007", "198.51.100.23",
                    EXFIL_PHI_BYTES, tag="phi_export")]
    alerts = detect_exfiltration(events)
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"


def test_exfiltration_no_trigger_small_flow():
    events = [_flow(1, "WS-HOSP-007", "198.51.100.23", 40_000_000)]
    assert detect_exfiltration(events) == []


def test_exfiltration_phi_below_tagged_threshold_no_trigger():
    events = [_flow(1, "WS-HOSP-007", "198.51.100.23",
                    EXFIL_PHI_BYTES - 1, tag="phi_export")]
    assert detect_exfiltration(events) == []


# --- Whole-run behaviour --------------------------------------------------------

def test_run_all_rules_normal_zero_alerts():
    assert run_all_rules(generate_dataset("normal")) == []


def test_run_all_rules_attack_all_six_rules_fire():
    alerts = run_all_rules(generate_dataset("attack"))
    fired = {a.rule_id for a in alerts}
    assert fired == {"PHI-SNOOP", "RANSOM", "CARD-FRAUD", "WIRE-FRAUD",
                     "CRED-STUFF", "EXFIL"}
    assert len(alerts) == 7  # CARD-FRAUD fires twice (testing + burst)


def test_run_all_rules_mixed_subset():
    alerts = run_all_rules(generate_dataset("mixed"))
    fired = {a.rule_id for a in alerts}
    assert fired == {"PHI-SNOOP", "CARD-FRAUD", "CRED-STUFF"}
    assert len(alerts) == 4


def test_run_all_rules_sorted_by_severity_then_time():
    alerts = run_all_rules(generate_dataset("attack"))
    ranks = [severity_rank(a.severity) for a in alerts]
    assert ranks == sorted(ranks, reverse=True)
    assert alerts[0].severity == "Critical"


def test_severity_rank_ordering():
    assert severity_rank("Critical") > severity_rank("High")
    assert severity_rank("High") > severity_rank("Medium")
    assert severity_rank("Medium") > severity_rank("Low")
    assert severity_rank("Unknown") == 0


def test_alert_evidence_references_real_events():
    events = generate_dataset("attack")
    ids = {e.event_id for e in events}
    for alert in run_all_rules(events):
        assert len(alert.evidence) >= 1
        assert set(alert.evidence) <= ids
