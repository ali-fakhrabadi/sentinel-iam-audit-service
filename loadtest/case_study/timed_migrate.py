"""Run ``migrate audit_logs <MIGRATE_TARGET>`` and print how long it and each statement took.

Times inside the process, so container start-up is not included. Every DDL statement is
listed with its duration, which shows how long each lock was held (an ``ALTER TABLE`` holds
ACCESS EXCLUSIVE until it finishes; ``CONCURRENTLY`` builds and ``VALIDATE CONSTRAINT`` do
not block reads and writes). Used by ``run_case_study.sh``.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from django.core.management import call_command
from django.db import connection

DDL = ("CREATE", "DROP", "ALTER", "COMMENT")
target = os.environ["MIGRATE_TARGET"]
statements: list[tuple[float, str]] = []


def timed(execute: Callable[..., Any], sql: str, params: Any, many: bool, context: Any) -> Any:
    started = time.perf_counter()
    try:
        return execute(sql, params, many, context)
    finally:
        text = " ".join(str(sql).split())
        if text.upper().startswith(DDL) and "django_migrations" not in text:
            statements.append(((time.perf_counter() - started) * 1000, text))


started = time.perf_counter()
with connection.execute_wrapper(timed):
    call_command("migrate", "audit_logs", target, verbosity=1)
print(f"migrate audit_logs {target}: {time.perf_counter() - started:.2f} s")
for duration, text in statements:
    print(f"    {duration:10.1f} ms  {text[:150]}")
