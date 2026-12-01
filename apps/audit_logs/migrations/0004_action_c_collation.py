"""Declare ``action`` with the "C" collation so its index also serves prefix filters.

With the database default collation (``en_US.utf8``) a B-tree index cannot answer
``action LIKE 'prefix%'``: PostgreSQL only turns a LIKE prefix into an index range when the
index's collation is "C" (or it uses a pattern operator class, which in turn cannot provide
the ORDER BY of pinned equality filters). Actions are restricted to lowercase ASCII letters,
digits, dots and underscores (``audit_action_format``), so the byte order changes no equality
result, and nothing sorts by action alone.

A plain ``ALTER COLUMN ... COLLATE "C"`` rebuilds the action index and re-checks
``audit_action_format`` while holding an ACCESS EXCLUSIVE lock: on the 2.7 million-row case
study dataset that blocked reads and writes for 16 seconds. The steps below keep the lock
short:

1. build the "C" index CONCURRENTLY and swap it in for the old one (no blocking lock);
2. one ``ALTER TABLE`` drops the check, changes the collation and re-adds the check as
   ``NOT VALID``; PostgreSQL reuses the index built in step 1, so nothing is rebuilt or
   scanned (21 ms on the same dataset);
3. ``VALIDATE CONSTRAINT`` scans the table under SHARE UPDATE EXCLUSIVE, which lets reads
   and writes continue.

Concurrent index builds cannot run inside a transaction, hence ``atomic = False``. If a build
is interrupted it leaves an INVALID index behind; drop it and run ``migrate`` again. The
reverse migration uses a plain ``ALTER COLUMN`` (blocking) and recreates the old index.
Measurements: ``docs/postgresql-performance-case-study.md``.
"""

from django.db import migrations, models

TABLE = "audit_logs_auditevent"
INDEX = "audit_action_created_id_idx"
NEW_INDEX = "audit_action_c_created_id_idx"
CHECK = r"""CHECK (("action"::text ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,5}$'))"""


class Migration(migrations.Migration):
    atomic = False

    dependencies = [
        ("audit_logs", "0003_filter_indexes_cover_sort_key"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            state_operations=[
                migrations.AlterField(
                    model_name="auditevent",
                    name="action",
                    field=models.CharField(
                        db_collation="C",
                        help_text="Dotted, lowercase, e.g. auth.login.failed",
                        max_length=128,
                    ),
                ),
            ],
            database_operations=[
                migrations.RunSQL(
                    f'CREATE INDEX CONCURRENTLY IF NOT EXISTS "{NEW_INDEX}" ON "{TABLE}" '
                    '("action" COLLATE "C", "created_at", "id")',
                    reverse_sql=f'DROP INDEX CONCURRENTLY IF EXISTS "{NEW_INDEX}"',
                ),
                migrations.RunSQL(
                    f'DROP INDEX CONCURRENTLY IF EXISTS "{INDEX}"',
                    reverse_sql=(
                        f'CREATE INDEX CONCURRENTLY IF NOT EXISTS "{INDEX}" ON "{TABLE}" '
                        '("action", "created_at", "id")'
                    ),
                ),
                migrations.RunSQL(
                    f'ALTER INDEX "{NEW_INDEX}" RENAME TO "{INDEX}"',
                    reverse_sql=f'ALTER INDEX "{INDEX}" RENAME TO "{NEW_INDEX}"',
                ),
                migrations.RunSQL(
                    f'ALTER TABLE "{TABLE}" DROP CONSTRAINT "audit_action_format", '
                    'ALTER COLUMN "action" TYPE varchar(128) COLLATE "C", '
                    f'ADD CONSTRAINT "audit_action_format" {CHECK} NOT VALID',
                    reverse_sql=(
                        f'ALTER TABLE "{TABLE}" '
                        'ALTER COLUMN "action" TYPE varchar(128) COLLATE "default"'
                    ),
                ),
                migrations.RunSQL(
                    f'ALTER TABLE "{TABLE}" VALIDATE CONSTRAINT "audit_action_format"',
                    reverse_sql=migrations.RunSQL.noop,
                ),
            ],
        ),
    ]
