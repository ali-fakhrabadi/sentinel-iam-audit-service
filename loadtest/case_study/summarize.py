"""Turn the case study's JSON results into the Markdown tables of the case study document.

    python loadtest/case_study/summarize.py [loadtest/results/case-study]

Writes ``summary.md`` next to the results. Plain Python, no Django needed.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

RESULTS = Path(sys.argv[1] if len(sys.argv) > 1 else "loadtest/results/case-study")
STATES = [
    ("v1-schema-v1-code", "v1 indexes, v1 SQL"),
    ("v2-schema-v1-code", "v2 indexes, v1 SQL"),
    ("v2-schema-current-code", "v2 indexes, v2 SQL"),
    ("v3-schema-current-code", "v3 (C collation), v2 SQL"),
]


def load(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((RESULTS / f"{name}.json").read_text(encoding="utf-8"))
    return data


def ms(value: float) -> str:
    if value >= 1000:
        return f"{value:,.0f}"
    if value >= 100:
        return f"{value:.0f}"
    return f"{value:.2f}"


def paths(case: dict[str, Any]) -> str:
    found: list[str] = []
    for statement in case["statements"]:
        found.extend(p for p in statement["access_paths"] if p not in found)
    return "; ".join(found) or "-"


def buffers(case: dict[str, Any]) -> int:
    return sum(
        (s["shared_hit_blocks"] or 0) + (s["shared_read_blocks"] or 0) for s in case["statements"]
    )


def main() -> None:
    runs = {name: load(name) for name, _ in STATES}
    first = runs[STATES[0][0]]
    lines = [
        "# Case study results",
        "",
        f"Dataset: {first['dataset_rows']:,} audit events, {first['window_rows']:,} of them in "
        "the 30-day window every query uses. Times are the median `Execution Time` of "
        f"{first['repeats']} `EXPLAIN (ANALYZE, BUFFERS)` runs after one warm-up, summed over "
        "the statements the API sends for the page.",
        "",
        "## Execution time per page (ms)",
        "",
        "| Query | " + " | ".join(label for _, label in STATES) + " | Same page |",
        "|---|" + "---:|" * len(STATES) + "---|",
    ]
    for index, case in enumerate(first["cases"]):
        cells = [ms(runs[name]["cases"][index]["execution_ms_total"]) for name, _ in STATES]
        hashes = {runs[name]["cases"][index]["page_hash"] for name, _ in STATES}
        lines.append(
            f"| {case['name']} | "
            + " | ".join(cells)
            + f" | {'yes' if len(hashes) == 1 else 'NO'} |"
        )

    lines += [
        "",
        "## Statements, wall time and buffers per page",
        "",
        "| Query | State | Statements | Execution ms | Wall ms (no EXPLAIN) | Buffers "
        "| Access path |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for index, case in enumerate(first["cases"]):
        for name, label in STATES:
            row = runs[name]["cases"][index]
            lines.append(
                f"| {case['name']} | {label} | {len(row['statements'])} | "
                f"{ms(row['execution_ms_total'])} | {ms(row['wall_ms_total'])} | "
                f"{buffers(row):,} | {paths(row)} |"
            )

    lines += ["", "## Audit table size per schema state", ""]
    lines += [
        "| State | Heap | All indexes | Indexes | `action` collation |",
        "|---|---:|---:|---:|---|",
    ]
    for name, label in STATES:
        schema = runs[name]["schema"]
        index_bytes = sum(item["bytes"] for item in schema["indexes"])
        lines.append(
            f"| {label} | {schema['heap_bytes'] / 2**20:,.0f} MiB | "
            f"{index_bytes / 2**20:,.0f} MiB | "
            f"{len(schema['indexes'])} | {schema['action_collation'] or 'default'} |"
        )

    lines += ["", "## Bulk ingestion, database side (one client, no HTTP)", ""]
    lines += [
        "| Run | Indexes | Events/request | Requests | Events/s | Request p50 ms | "
        "Request p95 ms | DB p50 ms | INSERT events | Read back IDs | INSERT outbox | COMMIT |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    ingest_runs = sorted(
        (load(path.stem) for path in RESULTS.glob("ingest-*.json")),
        key=lambda run: run["finished_at"],
    )
    for run in ingest_runs:
        mean = run["statements_mean_ms"]
        lines.append(
            f"| {run['label'].removeprefix('ingest-')} | {run['audit_table_indexes']} | "
            f"{run['events_per_request']} | {run['requests']:,} | "
            f"{run['events_per_second_one_client']:,.0f} | {run['request_ms']['p50']:.2f} | "
            f"{run['request_ms']['p95']:.2f} | {run['database_ms']['p50']:.2f} | "
            f"{mean.get('insert audit_logs_auditevent', 0):.2f} | "
            f"{mean.get('select inserted ids', 0):.2f} | "
            f"{mean.get('insert audit_logs_outboxmessage', 0):.2f} | {mean.get('commit', 0):.2f} |"
        )

    log = (RESULTS / "run.log").read_text(encoding="utf-8")
    lines += ["", "## Migrations (from run.log): total, then each DDL statement", "", "```text"]
    lines += re.findall(r"^migrate audit_logs \d{4}: .*$|^ {4}.*ms  .*$", log, flags=re.MULTILINE)
    lines += ["```"]
    (RESULTS / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))


main()
