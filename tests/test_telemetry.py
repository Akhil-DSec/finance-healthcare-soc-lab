"""Tests for telemetry generation and event parsing."""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from src.models import Event
from src.telemetry import (
    events_from_json, events_to_json, generate_dataset,
    SCENARIO_BUILDERS,
)


def test_generate_dataset_kinds():
    for kind in ("normal", "attack", "mixed"):
        events = generate_dataset(kind)
        assert len(events) > 0


def test_generate_dataset_unknown_kind():
    with pytest.raises(ValueError):
        generate_dataset("nope")


def test_generate_dataset_deterministic():
    a = generate_dataset("mixed")
    b = generate_dataset("mixed")
    assert [e.to_dict() for e in a] == [e.to_dict() for e in b]


def test_events_sorted_by_timestamp():
    events = generate_dataset("attack")
    stamps = [e.timestamp for e in events]
    assert stamps == sorted(stamps)


def test_event_ids_unique():
    events = generate_dataset("attack")
    ids = [e.event_id for e in events]
    assert len(ids) == len(set(ids))


def test_normal_day_event_counts():
    events = generate_dataset("normal")
    assert len(events) == 186


def test_attack_has_more_events_than_normal():
    assert len(generate_dataset("attack")) > len(generate_dataset("normal"))
    assert len(generate_dataset("mixed")) > len(generate_dataset("normal"))


def test_all_sources_present():
    events = generate_dataset("attack")
    sources = {e.source for e in events}
    assert {"ehr", "payment", "network", "endpoint", "auth"} <= sources


def test_both_sectors_present():
    events = generate_dataset("attack")
    sectors = {e.sector for e in events}
    assert sectors == {"healthcare", "finance"}


def test_event_round_trip_json():
    events = generate_dataset("normal")[:10]
    restored = events_from_json(events_to_json(events))
    assert [e.to_dict() for e in restored] == [e.to_dict() for e in events]


def test_event_from_dict_parses_timestamp():
    ev = Event.from_dict({
        "event_id": "EHR-00001",
        "timestamp": "2026-12-07T08:00:00",
        "source": "ehr", "sector": "healthcare",
        "event_type": "ehr_access", "user": "nurse.ali",
        "patient_id": "PAT-0001", "unit": "Cardiology",
    })
    assert isinstance(ev.timestamp, datetime)
    assert ev.patient_id == "PAT-0001"


def test_card_numbers_are_test_values_only():
    events = generate_dataset("attack")
    cards = {e.card_number for e in events if e.card_number}
    assert cards <= {"4111-1111-1111-1111", "5500-0000-0000-0004",
                     "3782-822463-10005"}


def test_no_real_phi_markers():
    """Synthetic patient IDs follow the PAT-#### pattern only."""
    events = generate_dataset("attack")
    for e in events:
        if e.patient_id:
            assert e.patient_id.startswith("PAT-")
            assert e.patient_id[4:].isdigit()


def test_all_scenario_builders_exist():
    assert set(SCENARIO_BUILDERS) == {
        "phi_snooping", "ransomware", "card_fraud", "wire_fraud",
        "credential_stuffing", "exfiltration"}


def test_each_scenario_produces_events():
    import random
    from datetime import datetime as dt
    rng = random.Random(42)
    for name, builder in SCENARIO_BUILDERS.items():
        chunk = builder(rng, 1, dt(2026, 12, 7, 10, 0, 0))
        assert len(chunk) >= 1, name


def test_normal_ehr_access_within_home_unit():
    """Normal EHR access is by staff in their own unit (mostly)."""
    from src.telemetry import STAFF_UNITS
    events = generate_dataset("normal")
    ehr = [e for e in events if e.source == "ehr"]
    assert len(ehr) > 0
    # In the normal day every EHR access is in the user's home unit.
    for e in ehr:
        assert e.unit == STAFF_UNITS[e.user]


def test_json_file_loads():
    import pathlib
    data = json.loads(pathlib.Path("data/normal.json").read_text())
    assert isinstance(data, list) and len(data) == 186
