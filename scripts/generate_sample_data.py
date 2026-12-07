"""Generate the three seeded datasets in data/.

Run:  python scripts/generate_sample_data.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.telemetry import events_to_json, generate_dataset  # noqa: E402

DATA_DIR = Path(__file__).resolve().parents[1] / "data"


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for kind in ("normal", "attack", "mixed"):
        events = generate_dataset(kind)
        path = DATA_DIR / f"{kind}.json"
        path.write_text(events_to_json(events))
        print(f"wrote {path} ({len(events)} events)")


if __name__ == "__main__":
    main()
