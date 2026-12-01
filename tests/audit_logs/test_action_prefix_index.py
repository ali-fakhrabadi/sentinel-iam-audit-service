"""The action index serves prefix filters (migration 0004, "C" collation on ``action``)."""

from __future__ import annotations

import pytest
from django.db import connection

from apps.audit_logs.models import AuditEvent
from tests.factories import create_event, create_service_account

pytestmark = pytest.mark.django_db


def test_action_column_uses_the_c_collation() -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT collation_name FROM information_schema.columns "
            "WHERE table_name = %s AND column_name = 'action'",
            [AuditEvent._meta.db_table],
        )
        assert cursor.fetchone() == ("C",)


def test_action_format_check_is_validated_after_the_collation_change() -> None:
    """Migration 0004 re-adds the check as NOT VALID; its last step must validate it."""
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT convalidated FROM pg_constraint WHERE conname = 'audit_action_format'"
        )
        assert cursor.fetchone() == (True,)


def test_prefix_filter_is_an_index_range_on_the_action_index() -> None:
    queryset = AuditEvent.objects.filter(action__startswith="admin.").values("id")
    with connection.cursor() as cursor:
        # The test table is tiny, so a sequential scan would win on cost; rule it out to see
        # whether the action index can take the prefix as a range condition.
        cursor.execute("SET LOCAL enable_seqscan = off")
    plan = queryset.explain()

    index_conditions = [line for line in plan.splitlines() if "Index Cond" in line]
    assert "audit_action_created_id_idx" in plan
    assert any(">= 'admin.'" in line and "< 'admin/'" in line for line in index_conditions)


@pytest.mark.parametrize(
    ("prefix", "expected"),
    [
        ("auth.", {"auth.login.failed", "auth.login_x.ok"}),
        ("auth.login_", {"auth.login_x.ok"}),  # "_" is literal, not a LIKE wildcard
        ("adm", {"admin.settings.changed"}),
        ("b", set()),
    ],
)
def test_prefix_results_are_unchanged_by_the_byte_order_collation(
    prefix: str, expected: set[str]
) -> None:
    producer = create_service_account(name="prefix-producer")
    actions = ("auth.login.failed", "auth.login_x.ok", "authz.check.done", "admin.settings.changed")
    for action in actions:
        create_event(producer=producer, action=action)

    found = set(
        AuditEvent.objects.filter(action__startswith=prefix).values_list("action", flat=True)
    )

    assert found == expected
