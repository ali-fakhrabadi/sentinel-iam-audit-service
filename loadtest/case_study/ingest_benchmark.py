"""Database cost of the bulk ingestion path, per set of indexes.

Calls ``apps.audit_logs.services.ingest_events`` (the code behind
``POST /api/v1/audit/events/bulk/``) directly, without HTTP, authentication or JSON, so the
result isolates what PostgreSQL and the ORM spend on one request: the multi-row
``INSERT ... ON CONFLICT DO NOTHING``, the read-back of inserted IDs, and the outbox
``INSERT`` for WARN and CRITICAL events, all in one transaction with a real commit.

Events have the shape the k6 bulk test sends (``loadtest/k6/lib.js``), 100 per request,
each with a unique idempotency key. Statement times are taken with a Django execute
wrapper; ``BENCH_WARMUP`` requests are discarded first. The post-commit outbox dispatch
(Redis and Celery) is replaced by a no-op, because it does not touch PostgreSQL.

Run inside the dev container::

    BENCH_LABEL=ingest-v1 python manage.py shell \
        -c "exec(open('loadtest/case_study/ingest_benchmark.py').read())"
"""

from __future__ import annotations

import json
import os
import random
import re
import statistics
import time
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import Any

from django.db import connection
from django.utils import timezone

from apps.accounts.models import ServiceAccount
from apps.audit_logs import services
from apps.audit_logs.models import AuditEvent
from apps.audit_logs.services import EventInput

LABEL = os.environ["BENCH_LABEL"]
REQUESTS = int(os.environ.get("BENCH_REQUESTS", "300"))
WARMUP = int(os.environ.get("BENCH_WARMUP", "20"))
BATCH = int(os.environ.get("BENCH_BATCH", "100"))
OUT = Path(os.environ.get("BENCH_OUT", "loadtest/results/case-study"))
rng = random.Random(f"ingest-{LABEL}")

ACTIONS = [
    ("auth.login.succeeded", "iam.user"),
    ("auth.login.failed", "iam.user"),
    ("storage.object.read", "storage.object"),
    ("storage.object.deleted", "storage.object"),
    ("edr.process.blocked", "host"),
]


def severity() -> str:
    roll = rng.random()
    return "CRITICAL" if roll < 0.03 else "WARN" if roll < 0.15 else "INFO"


def request_items(request_no: int) -> list[tuple[int, EventInput]]:
    items = []
    for index in range(BATCH):
        action, resource_type = ACTIONS[index % len(ACTIONS)]
        items.append(
            (
                index,
                EventInput(
                    action=action,
                    resource_type=resource_type,
                    severity=severity(),
                    resource_id=f"res-{rng.randrange(20000)}",
                    actor_id=f"user-{rng.randrange(5000)}",
                    ip_address=f"203.0.113.{rng.randint(1, 254)}",
                    user_agent="k6-loadtest",
                    metadata={"country": "DE", "mfa": rng.random() < 0.8, "rule_id": f"R-{index}"},
                    idempotency_key=f"{LABEL}-{request_no}-{index}-{time.time_ns()}",
                ),
            )
        )
    return items


def statement_kind(sql: str) -> str:
    text = " ".join(sql.split())[:200]
    if text.startswith(("SAVEPOINT", "RELEASE SAVEPOINT")):
        return "savepoint"
    if text.startswith("INSERT"):
        table = re.search(r'INSERT INTO "(\w+)"', text)
        return f"insert {table.group(1) if table else '?'}"
    if text.startswith("SELECT"):
        return "select inserted ids" if '"id" IN' in text else "select existing keys"
    return text.split(" ")[0].lower()


class Timer:
    def __init__(self) -> None:
        self.current: dict[str, float] = defaultdict(float)

    def __call__(
        self, execute: Callable[..., Any], sql: str, params: Any, many: bool, context: Any
    ) -> Any:
        started = time.perf_counter()
        try:
            return execute(sql, params, many, context)
        finally:
            self.current[statement_kind(sql)] += (time.perf_counter() - started) * 1000


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, round(fraction * (len(ordered) - 1)))], 3)


def main() -> None:
    services._enqueue_outbox_dispatch = lambda: None  # no broker: dispatch is not measured
    producer, _ = ServiceAccount.objects.get_or_create(
        name="bench-ingest", defaults={"description": "Benchmark data producer"}
    )
    rows_before = AuditEvent.objects.count()
    timer = Timer()
    original_commit = connection.commit

    def timed_commit() -> None:
        started = time.perf_counter()
        original_commit()
        timer.current["commit"] += (time.perf_counter() - started) * 1000

    connection.commit = timed_commit  # type: ignore[method-assign]
    request_ms: list[float] = []
    db_ms: list[float] = []
    per_kind: dict[str, list[float]] = defaultdict(list)
    accepted = 0
    started_all = 0.0
    with connection.execute_wrapper(timer):
        for request_no in range(WARMUP + REQUESTS):
            if request_no == WARMUP:
                started_all = time.perf_counter()
            items = request_items(request_no)
            timer.current = defaultdict(float)
            started = time.perf_counter()
            results = services.ingest_events(
                producer=producer, items=items, received_at=timezone.now()
            )
            elapsed = (time.perf_counter() - started) * 1000
            if request_no < WARMUP:
                continue
            accepted += sum(result.status == "accepted" for result in results)
            request_ms.append(elapsed)
            db_ms.append(sum(timer.current.values()))
            for kind, value in timer.current.items():
                per_kind[kind].append(value)
    total_seconds = time.perf_counter() - started_all
    connection.commit = original_commit  # type: ignore[method-assign]

    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT count(*) FROM pg_index WHERE indrelid = %s::regclass",
            [AuditEvent._meta.db_table],
        )
        index_count = cursor.fetchone()[0]
    result = {
        "label": LABEL,
        "finished_at": timezone.now().isoformat(),
        "requests": REQUESTS,
        "events_per_request": BATCH,
        "accepted_events": accepted,
        "audit_table_indexes": index_count,
        "rows_before": rows_before,
        "rows_after": AuditEvent.objects.count(),
        "seconds": round(total_seconds, 3),
        "events_per_second_one_client": round(accepted / total_seconds, 1),
        "request_ms": {
            "p50": percentile(request_ms, 0.5),
            "p95": percentile(request_ms, 0.95),
            "mean": round(statistics.fmean(request_ms), 3),
        },
        "database_ms": {
            "p50": percentile(db_ms, 0.5),
            "p95": percentile(db_ms, 0.95),
            "mean": round(statistics.fmean(db_ms), 3),
        },
        "statements_mean_ms": {
            kind: round(statistics.fmean(values), 3) for kind, values in sorted(per_kind.items())
        },
        "statements_p50_ms": {
            kind: percentile(values, 0.5) for kind, values in sorted(per_kind.items())
        },
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{LABEL}.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(json.dumps(result, indent=2))


main()
