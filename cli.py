"""Command-line interface.

Usage::

    python cli.py data/mixed.json
    python cli.py data/attack.json --format md --out reports/attack.md
    python cli.py data/normal.json --db lab.db --handoff reports/handoff.md

Exit codes: 0 = no alerts, 1 = alerts found, 2 = usage/input error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.database import connect, store_alerts, store_events  # noqa: E402
from src.detection import run_all_rules  # noqa: E402
from src.models import Event  # noqa: E402
from src.reports import (  # noqa: E402
    EXIT_ALERTS_FOUND, EXIT_ERROR, EXIT_NO_ALERTS,
    alerts_to_json, alerts_to_markdown, console_summary,
    exit_code_for, shift_handoff,
)
from src.telemetry import events_from_json  # noqa: E402
from src.triage import triage_summary  # noqa: E402


def load_input(path: Path) -> list[Event]:
    try:
        return events_from_json(path.read_text())
    except FileNotFoundError:
        print(f"error: file not found: {path}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR)
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        print(f"error: could not parse {path}: {exc}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Run detection rules over a synthetic dataset.")
    p.add_argument("input", help="Path to a JSON event file "
                   "(see data/*.json)")
    p.add_argument("--format", choices=("console", "json", "md"),
                   default="console", help="Report format")
    p.add_argument("--out", help="Write the report to this file")
    p.add_argument("--db", help="SQLite DB to store events/alerts in")
    p.add_argument("--handoff", help="Also write a shift-handoff "
                   "Markdown file to this path")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    events = load_input(Path(args.input))
    alerts = run_all_rules(events)

    if args.db:
        conn = connect(args.db)
        store_events(conn, events)
        store_alerts(conn, alerts)
        conn.close()

    if args.format == "json":
        report = alerts_to_json(events, alerts, dataset=args.input)
    elif args.format == "md":
        report = alerts_to_markdown(events, alerts, dataset=args.input)
    else:
        report = console_summary(events, alerts)

    if args.out:
        Path(args.out).write_text(report)
        print(f"wrote {args.out}")
    else:
        print(report)

    if args.handoff:
        Path(args.handoff).write_text(
            shift_handoff(alerts, cases=[]))
        print(f"wrote {args.handoff}")

    summary = triage_summary(alerts)
    print(f"\n{len(events)} events, {summary['total']} alerts "
          f"({summary['open']} open) — exit code "
          f"{exit_code_for(alerts)}")
    return exit_code_for(alerts)


if __name__ == "__main__":
    raise SystemExit(main())
