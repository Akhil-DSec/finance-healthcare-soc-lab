"""Cross-source correlation: one timeline per entity.

An analyst investigating an alert needs everything about the entity
(a user, a host, a card, an account or an IP) from every source, in
time order — EHR accesses next to endpoint activity next to network
flows next to logins. That is what this module builds.
"""

from __future__ import annotations

from .models import Alert, Event

# Which event fields can identify an entity, by field name.
ENTITY_FIELDS = ("user", "host", "ip", "card_number", "account_id",
                 "patient_id", "dest_ip")


def entity_events(events: list[Event], entity: str) -> list[Event]:
    """All events mentioning ``entity`` in any identifying field,
    sorted by timestamp."""
    matches = []
    for ev in events:
        values = [getattr(ev, f) for f in ENTITY_FIELDS]
        if entity in values:
            matches.append(ev)
        # A card entity may be written as "card ****1111" in an alert.
        elif entity.startswith("card ****") and ev.card_number \
                and ev.card_number.endswith(entity[-4:]):
            matches.append(ev)
    matches.sort(key=lambda e: e.timestamp)
    return matches


def build_timeline(events: list[Event], alert: Alert) -> list[dict]:
    """Chronological timeline for an alert's entity.

    Returns dicts with timestamp, source, sector, event_type and a
    short human-readable description. The alert itself is flagged in
    the timeline at its timestamp.
    """
    related = entity_events(events, alert.entity)
    timeline = []
    for ev in related:
        timeline.append({
            "timestamp": ev.timestamp.isoformat(),
            "source": ev.source,
            "sector": ev.sector,
            "event_type": ev.event_type,
            "event_id": ev.event_id,
            "description": ev.details,
            "is_alert_evidence": ev.event_id in set(alert.evidence),
        })
    return timeline


def correlate_alert(events: list[Event], alert: Alert) -> dict:
    """Full correlation package for one alert: the alert, its evidence
    events, and the cross-source timeline for its entity."""
    evidence_events = [e for e in events if e.event_id in set(alert.evidence)]
    evidence_events.sort(key=lambda e: e.timestamp)
    timeline = build_timeline(events, alert)
    sources = sorted({e.source for e in timeline and
                      entity_events(events, alert.entity)})
    return {
        "alert": alert.to_dict(),
        "evidence_count": len(evidence_events),
        "evidence": [e.to_dict() for e in evidence_events],
        "timeline": timeline,
        "timeline_count": len(timeline),
        "sources_seen": sources,
    }


def shared_entities(a: Alert, b: Alert, events: list[Event]) -> set[str]:
    """Entity values that appear in the evidence of both alerts —
    a quick way to spot alerts that belong in the same case."""
    def entities(alert: Alert) -> set[str]:
        out = {alert.entity}
        for ev in events:
            if ev.event_id in set(alert.evidence):
                for f in ENTITY_FIELDS:
                    v = getattr(ev, f)
                    if v:
                        out.add(v)
        return out
    return entities(a) & entities(b)
