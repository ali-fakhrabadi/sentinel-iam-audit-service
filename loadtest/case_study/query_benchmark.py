"""Measure the SQL behind ``GET /api/v1/audit/events/`` with EXPLAIN (ANALYZE, BUFFERS).

Used by ``run_case_study.sh``; see ``loadtest/case_study/README.md``. For every case the
page is fetched once through the selector code under test while Django records the SQL it
sends (one statement, or up to three for a page with a recent probe). Each statement is then
measured exactly as sent:

* ``EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)``: one warm-up, then ``BENCH_REPEATS`` runs;
  the median execution time, planning time and buffer counts are reported;
* the same statement without EXPLAIN, timed in this process (``BENCH_REPEATS`` runs), so the
  instrumentation overhead of EXPLAIN ANALYZE is visible;
* one text-format plan is written to ``<label>-plans.txt``.

``BENCH_SELECTOR`` picks the code: ``current`` is ``apps.audit_logs.selectors.search_events``;
``v1`` is the selector of the first release (commit d19eeb5), reproduced below line for line.
Query values (actor, cursors, the reference time) are chosen once and stored in
``params.json``, so every schema state runs the same queries on the same rows. Each case also
records a hash of the IDs on the page, which shows whether two states returned the same page.

Run inside the dev container::

    BENCH_LABEL=v1-indexes BENCH_SELECTOR=v1 python manage.py shell \
        -c "exec(open('loadtest/case_study/query_benchmark.py').read())"
"""

from __future__ import annotations

import hashlib
import json
import os
import statistics
import time
import uuid
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from django.db import connection
from django.db.models import Count, Q, QuerySet
from django.test.utils import CaptureQueriesContext

from apps.accounts.models import ServiceAccount
from apps.audit_logs import selectors
from apps.audit_logs.models import AuditEvent
from apps.audit_logs.pagination import Cursor
from apps.audit_logs.selectors import EventQuery

LABEL = os.environ["BENCH_LABEL"]
SELECTOR = os.environ.get("BENCH_SELECTOR", "current")
REPEATS = int(os.environ.get("BENCH_REPEATS", "5"))
OUT = Path(os.environ.get("BENCH_OUT", "loadtest/results/case-study"))
PAGE_SIZE = 50  # the API default
TABLE = AuditEvent._meta.db_table


# --------------------------------------------------------------------------------------
# The first release's selector (commit d19eeb5), the "before" of the query rewrites.
# --------------------------------------------------------------------------------------
def v1_older_than(cursor: Cursor) -> Q:
    return Q(created_at__lt=cursor.created_at) | Q(created_at=cursor.created_at, id__lt=cursor.id)


def v1_search_events(
    query: EventQuery, *, scope: ServiceAccount | None, cursor: Cursor | None, page_size: int
) -> tuple[list[AuditEvent], Cursor | None]:
    queryset: QuerySet[AuditEvent] = AuditEvent.objects.select_related(
        "producer_service_account", "producer_user"
    )
    if scope is not None:
        queryset = queryset.filter(producer_service_account=scope)
    queryset = queryset.filter(
        created_at__gte=query.created_after, created_at__lt=query.created_before
    )
    exact_filters = {
        "actor_id": query.actor_id,
        "action": query.action,
        "resource_type": query.resource_type,
        "resource_id": query.resource_id,
        "ip_address": query.ip_address,
    }
    queryset = queryset.filter(
        **{name: value for name, value in exact_filters.items() if value is not None}
    )
    if query.action_prefix:
        queryset = queryset.filter(action__startswith=query.action_prefix)
    if query.severities:
        queryset = queryset.filter(severity__in=query.severities)
    if query.metadata_contains:
        queryset = queryset.filter(metadata__contains=query.metadata_contains)
    if cursor is not None:
        queryset = queryset.filter(v1_older_than(cursor))
    rows = list(queryset.order_by("-created_at", "-id")[: page_size + 1])
    if len(rows) <= page_size:
        return rows, None
    page = rows[:page_size]
    return page, Cursor(created_at=page[-1].created_at, id=page[-1].id)


SEARCH = {"v1": v1_search_events, "current": selectors.search_events}[SELECTOR]


# --------------------------------------------------------------------------------------
# Query values, chosen once per dataset
# --------------------------------------------------------------------------------------
def choose_params() -> dict[str, Any]:
    now = AuditEvent.objects.order_by("-created_at").values_list("created_at", flat=True).first()
    if now is None:
        raise SystemExit("The audit table is empty: seed the database first.")
    reference = now + timedelta(seconds=1)
    start = reference - timedelta(days=30)
    window = AuditEvent.objects.filter(created_at__gte=start, created_at__lt=reference)
    newest_first = window.order_by("-created_at", "-id").values_list("created_at", "id")
    deep = newest_first[5000]
    oldest_first = window.order_by("created_at", "id").values_list("created_at", "id")
    last_page = oldest_first[PAGE_SIZE]
    busiest = (
        AuditEvent.objects.filter(actor_id__isnull=False)
        .values("actor_id")
        .annotate(n=Count("id"))
        .order_by("-n")
        .first()
    )
    producers = (
        AuditEvent.objects.filter(producer_service_account__isnull=False)
        .values("producer_service_account")
        .annotate(n=Count("id"))
        .order_by("n")
    )
    smallest = producers.first()
    largest = producers.last()
    if busiest is None or smallest is None or largest is None:
        raise SystemExit("The dataset needs events with actors and service-account producers.")
    return {
        "reference_now": reference.isoformat(),
        "deep_cursor": [deep[0].isoformat(), str(deep[1])],
        "last_page_cursor": [last_page[0].isoformat(), str(last_page[1])],
        "rows_newer_than_last_page_cursor": window.filter(created_at__gt=last_page[0]).count(),
        "busiest_actor": busiest["actor_id"],
        "busiest_actor_events": busiest["n"],
        "smallest_producer": str(smallest["producer_service_account"]),
        "smallest_producer_events": smallest["n"],
        "largest_producer": str(largest["producer_service_account"]),
        "largest_producer_events": largest["n"],
    }


def load_params() -> dict[str, Any]:
    path = OUT / "params.json"
    if not path.exists():
        OUT.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(choose_params(), indent=2) + "\n", encoding="utf-8")
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def cursor_from(pair: list[str]) -> Cursor:
    return Cursor(created_at=datetime.fromisoformat(pair[0]), id=uuid.UUID(pair[1]))


# --------------------------------------------------------------------------------------
# Measurement
# --------------------------------------------------------------------------------------
def walk(node: dict[str, Any]) -> list[dict[str, Any]]:
    nodes = [node]
    for child in node.get("Plans", []):
        nodes.extend(walk(child))
    return nodes


def access_paths(plan: dict[str, Any]) -> list[str]:
    paths = []
    for node in walk(plan):
        relation = node.get("Relation Name")
        index = node.get("Index Name")
        kind = node["Node Type"]
        if kind == "Index Scan" and node.get("Scan Direction") == "Backward":
            kind = "Index Scan Backward"
        if index and index.startswith(("audit_", "audit_logs_")):
            paths.append(f"{kind} {index}")
        elif relation == TABLE and kind == "Seq Scan":
            paths.append(f"Seq Scan {relation}")
    return sorted(set(paths))


def median(values: list[float]) -> float:
    return round(statistics.median(values), 3)


def measure(sql: str) -> dict[str, Any]:
    with connection.cursor() as cursor:
        cursor.execute(sql)  # warm-up
        cursor.fetchall()
        runs = []
        for _ in range(REPEATS):
            cursor.execute(f"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql}")
            runs.append(cursor.fetchone()[0][0])
        wall = []
        for _ in range(REPEATS):
            started = time.perf_counter()
            cursor.execute(sql)
            cursor.fetchall()
            wall.append((time.perf_counter() - started) * 1000)
        cursor.execute(f"EXPLAIN (ANALYZE, BUFFERS) {sql}")
        text_plan = "\n".join(row[0] for row in cursor.fetchall())
    top = runs[-1]["Plan"]
    return {
        "sql": sql,
        "execution_ms": [round(run["Execution Time"], 3) for run in runs],
        "planning_ms": [round(run["Planning Time"], 3) for run in runs],
        "execution_ms_median": median([run["Execution Time"] for run in runs]),
        "planning_ms_median": median([run["Planning Time"] for run in runs]),
        "wall_ms": [round(value, 3) for value in wall],
        "wall_ms_median": median(wall),
        "shared_hit_blocks": top.get("Shared Hit Blocks"),
        "shared_read_blocks": top.get("Shared Read Blocks"),
        "rows": top.get("Actual Rows"),
        "access_paths": access_paths(top),
        "text_plan": text_plan,
    }


def run_case(
    name: str, query: EventQuery, *, cursor: Cursor | None, scope: ServiceAccount | None
) -> dict[str, Any]:
    with CaptureQueriesContext(connection) as captured:
        page, _ = SEARCH(query, scope=scope, cursor=cursor, page_size=PAGE_SIZE)
    statements = [measure(item["sql"]) for item in captured.captured_queries]
    ids = ",".join(str(event.id) for event in page)
    return {
        "name": name,
        "page_rows": len(page),
        "page_hash": hashlib.sha256(ids.encode()).hexdigest()[:16],
        "statements": statements,
        "execution_ms_total": round(sum(s["execution_ms_median"] for s in statements), 3),
        "planning_ms_total": round(sum(s["planning_ms_median"] for s in statements), 3),
        "wall_ms_total": round(sum(s["wall_ms_median"] for s in statements), 3),
    }


def schema_snapshot() -> dict[str, Any]:
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT i.indexrelid::regclass::text, pg_relation_size(i.indexrelid), "
            "pg_get_indexdef(i.indexrelid) FROM pg_index i "
            "WHERE i.indrelid = %s::regclass ORDER BY 1",
            [TABLE],
        )
        indexes = [{"name": n, "bytes": b, "definition": d} for n, b, d in cursor.fetchall()]
        cursor.execute(
            "SELECT pg_relation_size(%s::regclass), pg_total_relation_size(%s::regclass), "
            "(SELECT collation_name FROM information_schema.columns "
            " WHERE table_name = %s AND column_name = 'action')",
            [TABLE, TABLE, TABLE],
        )
        heap, total, action_collation = cursor.fetchone()
        cursor.execute("SELECT version()")
        version = cursor.fetchone()[0]
    return {
        "heap_bytes": heap,
        "total_bytes": total,
        "action_collation": action_collation,
        "indexes": indexes,
        "postgres": version,
    }


def main() -> None:
    params = load_params()
    now = datetime.fromisoformat(params["reference_now"])
    base = EventQuery(created_after=now - timedelta(days=30), created_before=now)
    smallest = ServiceAccount.objects.get(pk=params["smallest_producer"])
    largest = ServiceAccount.objects.get(pk=params["largest_producer"])
    cases: list[tuple[str, EventQuery, Cursor | None, ServiceAccount | None]] = [
        ("Newest page", base, None, None),
        ("Cursor page 5,000 rows deep", base, cursor_from(params["deep_cursor"]), None),
        (
            "Cursor at the end of the 30-day window",
            base,
            cursor_from(params["last_page_cursor"]),
            None,
        ),
        (
            "Time range: one hour, ten days ago",
            replace(
                base,
                created_after=now - timedelta(days=10, hours=1),
                created_before=now - timedelta(days=10),
            ),
            None,
            None,
        ),
        (
            "Actor: busiest actor (only in older rows)",
            replace(base, actor_id=params["busiest_actor"]),
            None,
            None,
        ),
        ("Actor: active in recent rows (user-17)", replace(base, actor_id="user-17"), None, None),
        (
            "Target: resource storage.bucket/bucket-42",
            replace(base, resource_type="storage.bucket", resource_id="bucket-42"),
            None,
            None,
        ),
        ("Action: auth.login.failed", replace(base, action="auth.login.failed"), None, None),
        (
            "Action: auth.token.refreshed (only in older rows)",
            replace(base, action="auth.token.refreshed"),
            None,
            None,
        ),
        ("Action prefix: auth.", replace(base, action_prefix="auth."), None, None),
        (
            "Action prefix: admin. (rare, only in older rows)",
            replace(base, action_prefix="admin."),
            None,
            None,
        ),
        ("Severity: CRITICAL", replace(base, severities=("CRITICAL",)), None, None),
        ("Source IP: 203.0.113.77", replace(base, ip_address="203.0.113.77"), None, None),
        (
            "Source IP with no events: 192.0.2.200",
            replace(base, ip_address="192.0.2.200"),
            None,
            None,
        ),
        (
            'Metadata: {"mfa": true} (common)',
            replace(base, metadata_contains={"mfa": True}),
            None,
            None,
        ),
        (
            'Metadata: {"rule_id": "R-2518"} (rare)',
            replace(base, metadata_contains={"rule_id": "R-2518"}),
            None,
            None,
        ),
        ("API key scope: smallest producer", base, None, smallest),
        ("API key scope: largest producer", base, None, largest),
    ]
    with connection.cursor() as db:
        # Measure the full cost of slow plans; the API itself stops at its 5 s timeout.
        db.execute("SET statement_timeout = '300s'")
    result: dict[str, Any] = {
        "label": LABEL,
        "selector": SELECTOR,
        "repeats": REPEATS,
        "page_size": PAGE_SIZE,
        "dataset_rows": AuditEvent.objects.count(),
        "window_rows": AuditEvent.objects.filter(
            created_at__gte=base.created_after, created_at__lt=base.created_before
        ).count(),
        "schema": schema_snapshot(),
        "cases": [],
    }
    for name, query, page_cursor, scope in cases:
        started = time.perf_counter()
        case = run_case(name, query, cursor=page_cursor, scope=scope)
        result["cases"].append(case)
        print(
            f"{LABEL:>16} | {name:<52} {case['execution_ms_total']:>10.2f} ms "
            f"({len(case['statements'])} stmt, {time.perf_counter() - started:5.1f}s)",
            flush=True,
        )
    OUT.mkdir(parents=True, exist_ok=True)
    plans = [f"# {LABEL} (selector: {SELECTOR}, {result['dataset_rows']:,} rows)\n"]
    for case in result["cases"]:
        for index, statement in enumerate(case["statements"], start=1):
            plans.append(f"\n## {case['name']}: statement {index} of {len(case['statements'])}")
            plans.append(f"\n{statement['sql']}\n\n{statement.pop('text_plan')}\n")
    (OUT / f"{LABEL}-plans.txt").write_text("".join(plans), encoding="utf-8", newline="\n")
    (OUT / f"{LABEL}.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


main()
