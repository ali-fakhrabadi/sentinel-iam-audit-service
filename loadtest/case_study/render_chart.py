"""Draw the case study's before/after chart as a self-contained HTML page (inline SVG).

    python loadtest/case_study/render_chart.py [results-dir] [output.html]

Reads ``v1-schema-v1-code.json`` (first release: its indexes and its SQL) and
``v3-schema-current-code.json`` (current code and schema) and plots, per query, the summed
median ``Execution Time`` of the statements the API sends for one page, on a log scale. The
PNG in ``docs/images/`` is a 1600 x 1000 screenshot of this page. Plain Python.
"""

from __future__ import annotations

import html
import json
import math
import sys
from pathlib import Path
from typing import Any

RESULTS = Path(sys.argv[1] if len(sys.argv) > 1 else "loadtest/results/case-study")
OUTPUT = Path(sys.argv[2] if len(sys.argv) > 2 else RESULTS / "chart.html")

# Reference dark palette, categorical slots 2 (orange) and 1 (blue).
BEFORE, AFTER = "#d95926", "#3987e5"
SURFACE, PANEL, LINE = "#0D1117", "#161B22", "#30363D"
TEXT, MUTED, DIM = "#F0F6FC", "#9DA7B3", "#6E7681"

WIDTH, LEFT, RIGHT = 1600, 560, 250
TOP, ROW = 210, 38
LOW, HIGH = 0.1, 10_000.0  # ms, log axis


def load(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((RESULTS / f"{name}.json").read_text(encoding="utf-8"))
    return data


def x(ms: float) -> float:
    span = math.log10(HIGH) - math.log10(LOW)
    fraction = (math.log10(max(ms, LOW)) - math.log10(LOW)) / span
    return LEFT + fraction * (WIDTH - LEFT - RIGHT)


def fmt(ms: float) -> str:
    if ms >= 100:
        return f"{ms:,.0f}"
    return f"{ms:.2f}" if ms < 10 else f"{ms:.1f}"


def main() -> None:
    before = load("v1-schema-v1-code")
    after = load("v3-schema-current-code")
    rows = sorted(
        zip(before["cases"], after["cases"], strict=True),
        key=lambda pair: pair[0]["execution_ms_total"],
        reverse=True,
    )
    height = TOP + ROW * len(rows) + 106
    plot_bottom = TOP + ROW * len(rows)
    svg: list[str] = []
    for tick in (0.1, 1, 10, 100, 1000, 10_000):
        tx = x(tick)
        label = f"{tick:g} ms" if tick < 1000 else f"{tick / 1000:g} s"
        svg.append(
            f'<line x1="{tx:.1f}" y1="{TOP - 14}" x2="{tx:.1f}" y2="{plot_bottom}" '
            f'stroke="{LINE}" stroke-width="1"/>'
            f'<text x="{tx:.1f}" y="{plot_bottom + 30}" fill="{DIM}" font-size="18" '
            f'text-anchor="middle">{label}</text>'
        )
    for index, (old, new) in enumerate(rows):
        cy = TOP + ROW * index + ROW / 2
        old_ms, new_ms = old["execution_ms_total"], new["execution_ms_total"]
        x1, x2 = x(old_ms), x(new_ms)
        svg.append(
            f'<text x="{LEFT - 28}" y="{cy + 6}" fill="{MUTED}" font-size="19" '
            f'text-anchor="end">{html.escape(old["name"])}</text>'
            f'<line x1="{min(x1, x2):.1f}" y1="{cy}" x2="{max(x1, x2):.1f}" y2="{cy}" '
            f'stroke="{DIM}" stroke-width="2"/>'
            f'<circle cx="{x1:.1f}" cy="{cy}" r="8" fill="{BEFORE}" stroke="{SURFACE}" '
            f'stroke-width="2"/>'
            f'<circle cx="{x2:.1f}" cy="{cy}" r="8" fill="{AFTER}" stroke="{SURFACE}" '
            f'stroke-width="2"/>'
            f'<text x="{WIDTH - RIGHT + 30}" y="{cy + 6}" fill="{TEXT}" font-size="19" '
            f'class="mono">{fmt(old_ms)} → {fmt(new_ms)} ms</text>'
        )
    title = "Same API queries, same 2.7 million rows: before and after"
    sub = (
        f"PostgreSQL 16, EXPLAIN (ANALYZE, BUFFERS): median of {before['repeats']} runs, "
        f"summed over the statements one page sends · page of {before['page_size']} · "
        "log scale"
    )
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Case study chart</title>
<style>
  html, body {{ margin: 0; background: {SURFACE}; }}
  body {{ width: {WIDTH}px; font-family: "Inter", "Segoe UI", sans-serif; }}
  .mono {{ font-family: "JetBrains Mono", "Cascadia Code", Consolas, monospace; }}
</style></head><body>
<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}"
     viewBox="0 0 {WIDTH} {height}" role="img" aria-label="{html.escape(title)}">
  <rect width="{WIDTH}" height="{height}" fill="{SURFACE}"/>
  <text x="64" y="78" fill="{TEXT}" font-size="40" font-weight="700">{html.escape(title)}</text>
  <text x="64" y="122" fill="{MUTED}" font-size="21">{html.escape(sub)}</text>
  <circle cx="72" cy="163" r="8" fill="{BEFORE}"/>
  <text x="90" y="170" fill="{TEXT}" font-size="20">First release: its indexes and its SQL</text>
  <circle cx="512" cy="163" r="8" fill="{AFTER}"/>
  <text x="530" y="170" fill="{TEXT}" font-size="20">Now: filter indexes ending in (created_at, id),
    pinned filters, bounded probes, "C" collation on action</text>
  {"".join(svg)}
  <rect x="0" y="{height - 46}" width="{WIDTH}" height="46" fill="{PANEL}"/>
  <text x="64" y="{height - 16}" fill="{DIM}" font-size="18">Every page returned the same rows
    in both states. Data and scripts: loadtest/case_study/ in sentinel-iam-audit-service</text>
</svg></body></html>
"""
    OUTPUT.write_text(page, encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT} ({WIDTH} x {height})")


main()
