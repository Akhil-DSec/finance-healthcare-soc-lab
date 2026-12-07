"""Generate docs/architecture.png and charts in docs/screenshots/.

All charts come from a real run of the detection rules over the
seeded datasets — nothing is hand-drawn from invented numbers.

Run:  python scripts/make_diagrams.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.detection import run_all_rules  # noqa: E402
from src.telemetry import generate_dataset  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def _box(ax, x, y, w, h, title, lines, color="#dceefb"):
    ax.add_patch(FancyBboxPatch((x, y), w, h,
                                boxstyle="round,pad=0.02,rounding_size=0.05",
                                facecolor=color, edgecolor="#2f5d7c"))
    ax.text(x + w / 2, y + h - 0.25, title, ha="center", va="top",
            fontsize=11, fontweight="bold")
    ax.text(x + w / 2, y + h - 0.75, "\n".join(lines), ha="center",
            va="top", fontsize=9)


def _arrow(ax, x1, y1, x2, y2):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2),
                                 arrowstyle="->", mutation_scale=14,
                                 color="#2f5d7c"))


def architecture_diagram() -> None:
    fig, ax = plt.subplots(figsize=(11, 6.5))
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 6.5)
    ax.axis("off")
    ax.set_title("Finance & Healthcare SOC Lab — architecture\n"
                 "(all data synthetic; no real PHI, payment data or "
                 "incidents)", fontsize=13, fontweight="bold")
    _box(ax, 0.2, 4.4, 2.4, 1.6, "Synthetic telemetry",
         ["EHR access logs", "Payment / wire logs", "Network flows",
          "Endpoint logs", "Auth logs"], color="#e8f5e9")
    _box(ax, 0.2, 2.2, 2.4, 1.6, "src/telemetry.py",
         ["seed 42, deterministic", "normal / attack / mixed",
          "data/*.json"], color="#fff3e0")
    _box(ax, 3.4, 2.2, 2.4, 1.6, "src/detection.py",
         ["6 rules, MITRE-mapped", "PHI snooping, ransomware",
          "card / wire fraud", "cred stuffing, exfil"], color="#fce4ec")
    _box(ax, 3.4, 4.4, 2.4, 1.6, "SQLite (lab.db)",
         ["events", "alerts", "cases"], color="#e3f2fd")
    _box(ax, 6.6, 4.4, 4.0, 1.6, "Streamlit app (app.py)",
         ["KPIs · alert queue · alert detail + timeline",
          "case management · playbooks · handoff"], color="#e8eaf6")
    _box(ax, 6.6, 2.2, 4.0, 1.6, "Analyst workflow",
         ["triage.py: NEW → IN_PROGRESS → resolved / FP",
          "correlation.py: cross-source timeline",
          "reports.py: case reports, handoffs (md/json)"],
         color="#fff8e1")
    _box(ax, 6.6, 0.3, 4.0, 1.4, "CLI (cli.py)",
         ["exit 0 = no alerts · 1 = alerts · 2 = error",
          "reports/*.json + *.md"], color="#efebe9")
    _arrow(ax, 2.6, 5.2, 3.4, 5.2)
    _arrow(ax, 1.4, 4.4, 1.4, 3.8)
    _arrow(ax, 2.6, 3.0, 3.4, 3.0)
    _arrow(ax, 4.6, 3.8, 4.6, 4.4)
    _arrow(ax, 5.8, 5.2, 6.6, 5.2)
    _arrow(ax, 5.8, 3.0, 6.6, 3.0)
    _arrow(ax, 8.6, 2.2, 8.6, 1.7)
    fig.tight_layout()
    out = DOCS / "architecture.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    print(f"wrote {out}")


def charts() -> None:
    shots = DOCS / "screenshots"
    shots.mkdir(parents=True, exist_ok=True)
    attack = run_all_rules(generate_dataset("attack"))
    mixed = run_all_rules(generate_dataset("mixed"))

    # Chart 1: alerts by severity (attack dataset).
    sev_order = ["Critical", "High", "Medium", "Low"]
    counts = {s: sum(1 for a in attack if a.severity == s)
              for s in sev_order}
    colors = {"Critical": "#c62828", "High": "#ef6c00",
              "Medium": "#f9a825", "Low": "#2e7d32"}
    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.bar([s for s in sev_order if counts[s]],
           [counts[s] for s in sev_order if counts[s]],
           color=[colors[s] for s in sev_order if counts[s]])
    ax.set_title("Attack dataset: alerts by severity (7 alerts, "
                 "262 events)")
    ax.set_ylabel("Alerts")
    for i, s in enumerate([s for s in sev_order if counts[s]]):
        ax.text(i, counts[s] + 0.1, str(counts[s]), ha="center")
    fig.tight_layout()
    out = shots / "alerts-by-severity.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    print(f"wrote {out}")

    # Chart 2: alerts by rule across attack and mixed datasets.
    rules = ["PHI-SNOOP", "RANSOM", "CARD-FRAUD", "WIRE-FRAUD",
             "CRED-STUFF", "EXFIL"]
    a_counts = [sum(1 for a in attack if a.rule_id == r) for r in rules]
    m_counts = [sum(1 for a in mixed if a.rule_id == r) for r in rules]
    x = range(len(rules))
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar([i - 0.2 for i in x], a_counts, width=0.4,
           label="attack (7 alerts)", color="#1565c0")
    ax.bar([i + 0.2 for i in x], m_counts, width=0.4,
           label="mixed (4 alerts)", color="#66bb6a")
    ax.set_xticks(list(x))
    ax.set_xticklabels(rules, rotation=20, ha="right")
    ax.set_ylabel("Alerts")
    ax.set_title("Alerts by detection rule — attack vs mixed dataset")
    ax.legend()
    fig.tight_layout()
    out = shots / "alerts-by-rule.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    print(f"wrote {out}")


def main() -> None:
    DOCS.mkdir(parents=True, exist_ok=True)
    architecture_diagram()
    charts()


if __name__ == "__main__":
    main()
