"""Healthcare & Financial Services Security Analyst Lab.

Synthetic SOC lab: EHR / payment / network / endpoint / auth telemetry,
six detection rules, triage, correlation, cases and shift handoffs.
All data is invented; no real PHI, payment data or incidents.
"""

from .models import Alert, Case, Event
from .detection import run_all_rules
from .telemetry import generate_dataset

__all__ = ["Alert", "Case", "Event", "generate_dataset", "run_all_rules"]
