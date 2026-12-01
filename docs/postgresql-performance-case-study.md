# PostgreSQL performance case study: audit log queries and ingestion

Sentinel stores security audit events in one append-only PostgreSQL table and serves them
through a filtered, cursor-paginated API. Under the k6 load tests the service ingested
**1,760 events/s** in bulk with zero errors ([performance.md](performance.md)). This case study
looks at the database underneath: the same API queries and the same ingestion code, measured
with `EXPLAIN (ANALYZE, BUFFERS)` on one 2.7-million-row dataset, before and after each tuning
step.

![Before and after per query](images/postgresql-case-study.png)

| Worst cases, one page of 50 events | First release | Now | Main change |
|---|---:|---:|---|
| Cursor at the far end of the 30-day window | 5,850 ms | 0.51 ms | Cursor predicate the index can use as a bound |
| Source IP with no events | 5,807 ms | 0.12 ms | Index for the filter, ending in `(created_at, id)` |
| Rare action prefix (`admin.`) | 165 ms | 52.1 ms | `C` collation, so the action index serves `LIKE 'prefix%'` |
| Source IP with events | 11.5 ms | 0.44 ms | Same IP index |
| API key scope (a producer with no recent events) | 8.17 ms | 0.41 ms | Composite producer index |
| Cursor 5,000 rows deep | 5.85 ms | 0.40 ms | Cursor predicate |

Every one of the 18 queries returned the same page, row for row, in every state. The `C`
collation change came out of this study and ships as migration
[`0004`](../apps/audit_logs/migrations/0004_action_c_collation.py). Building it in the usual way
locked the table for 16 s, so it builds the index concurrently first and holds its blocking
lock for 21 ms on 2.7 million rows. The other changes were made during the benchmark runs
described in [performance.md](performance.md#how-the-numbers-changed-the-code). This document
re-measures all of them side by side on one dataset.

## The workload

The API ([`apps/audit_logs/`](../apps/audit_logs/)) has two hot paths:

* **Reads**: `GET /api/v1/audit/events/` returns one page (default 50) newest first,
  `ORDER BY created_at DESC, id DESC`. The default window is the last 30 days, and a keyset
  cursor `(created_at, id)` moves to the next page. Filters: actor, target resource
  (`resource_type` + `resource_id`), exact action or action prefix, severity, source IP, JSON
  metadata containment, and the time range. A service account's API key only sees the events
  it produced, which adds a producer filter to every machine read.
* **Writes**: `POST /api/v1/audit/events/bulk/` takes up to 500 events. Valid ones are written
  in one transaction: a multi-row `INSERT ... ON CONFLICT DO NOTHING` (idempotency keys), a
  read-back of the inserted IDs, and an outbox row for each WARN/CRITICAL event, which drives
  the webhooks.

## Method

| | |
|---|---|
| Date | 2026-12-01 |
| Host | VMware VM, 10 vCPU (Intel Xeon Gold 6138 @ 2.00 GHz), 9 GiB RAM, Debian 12; other, unrelated Docker stacks were running on the same VM |
| PostgreSQL | 16.15 in Docker with the `docker-compose.yml` defaults: 2 vCPU / 1 GiB, `shared_buffers` 256 MB, `work_mem` 4 MB, JIT on, database collation `en_US.utf8` |
| Dataset | 2,700,000 events: 2,200,000 over 60 days with the seed script's distribution (85 % INFO, 15 actions, 5,000 long-tail actors, 5 producers), plus 500,000 recent events over the last 12 hours shaped like the k6 test traffic (5 actions, different actor IDs, one producer). The 30-day window holds 1,601,194 of them. Table 620 MiB, indexes 827 to 1,132 MiB |
| Queries | 18 cases covering every filter, cursor depth and the API key scope (list below) |
| Measurement | Django records the SQL that one API page actually sends (1 statement, or up to 3 for pages with a recent probe). Each statement gets one warm-up run, then 5 runs of `EXPLAIN (ANALYZE, BUFFERS)`. Reported: the median `Execution Time`, summed over the page's statements. The same statements are also timed without EXPLAIN from the client |
| Correctness | A hash of the IDs on each returned page; all 18 pages are identical in all four states |

The recent block matters. Recent rows whose actors, actions and producers differ from the
history are what made PostgreSQL's default plans slow in the benchmark runs. Seeding only
uniform history would hide most of the problems.

Four states of the same database, one after another. The `audit_logs` migrations move the
schema between them, and `VACUUM (ANALYZE)` runs before each:

| State | Indexes | SQL |
|---|---|---|
| **v1** | First release (migration 0002): `(filter, created_at)` indexes for actor, resource, action, severity; a plain foreign-key index on the producer; no IP index | First release's selector (commit `d19eeb5`): `col = value` filters, cursor as `created_at < c OR (created_at = c AND id < i)` |
| **v2 indexes, v1 SQL** | Migration 0003: every filter index ends in `(created_at, id)`, new IP and producer indexes | First release's selector |
| **v2** | Migration 0003 | Current selector: pinned filters, bounded recent probe, cursor with an index bound |
| **v3 (now)** | Migration 0004: `C` collation on `action` | Current selector |

Everything is reproducible with one command:
[`loadtest/case_study/run_case_study.sh`](../loadtest/case_study/run_case_study.sh). It runs
under its own Compose project, so it never touches the main stack's data. The raw results,
every plan in full and the generated tables are in
[`loadtest/results/case-study/`](../loadtest/results/case-study/). The reference run took 31
minutes, 16.5 of them seeding.

## Results

Median execution time per page in ms (sum of the page's statements):

| Query | v1 | v2 indexes, v1 SQL | v2 | v3 (now) |
|---|---:|---:|---:|---:|
| Newest page | 0.34 | 0.29 | 0.49 | 0.51 |
| Cursor 5,000 rows deep | 5.85 | 6.20 | 0.29 | 0.40 |
| **Cursor at the end of the 30-day window** (1,601,143 newer rows) | **5,850** | 5,792 | 0.59 | **0.51** |
| Time range: one hour, ten days ago | 0.37 | 0.31 | 0.36 | 0.48 |
| Actor: busiest actor (1,241,325 events, none recent) | 0.58 | 0.34 | 0.36 | 0.33 |
| Actor: active in recent rows | 0.48 | 0.31 | 0.46 | 0.35 |
| Target resource `storage.bucket/bucket-42` | 0.22 | 0.20 | 0.25 | 0.26 |
| Action `auth.login.failed` | 0.62 | 0.31 | 0.42 | 0.33 |
| Action `auth.token.refreshed` (none recent) | 0.54 | 0.35 | 0.35 | 0.44 |
| Action prefix `auth.` | 0.58 | 0.42 | 2.51 | 2.89 |
| **Action prefix `admin.`** (rare, none recent) | **165** | 160 | 623 | **52.1** |
| Severity CRITICAL | 0.60 | 0.36 | 0.32 | 0.31 |
| **Source IP** `203.0.113.77` | **11.5** | 0.59 | 0.30 | **0.44** |
| **Source IP with no events** | **5,807** | 0.21 | 0.13 | **0.12** |
| Metadata `{"mfa": true}` (80 % of rows) | 0.46 | 0.49 | 3.57 | 2.73 |
| Metadata `{"rule_id": "R-2518"}` (rare) | 2.57 | 2.13 | 7.91 | 8.65 |
| **API key scope**, producer with 438,922 events, none recent | **8.17** | 0.44 | 0.49 | **0.41** |
| API key scope, producer of the recent block | 0.30 | 0.55 | 0.41 | 0.46 |

Timed from the client without EXPLAIN, the slow cases look the same: the end-of-window cursor
took 6,177 ms in v1 and 5.5 ms now. Most of that 5.5 ms is the round trip and fetching 50
rows. Single numbers are noisy at the sub-millisecond level: the "newest page" moved between
0.29 and 0.51 ms across states that run the same plan. The first full run of the script, on
an identically seeded dataset, gave the same picture: for example 5,649 → 0.47 ms for the
end-of-window cursor, and 627 → 47.7 ms for the `admin.` prefix from v2 to v3.

## What made the difference

### 1. A cursor predicate the index can use

The first release expressed "older than the cursor" as one OR:

```sql
WHERE created_at >= :window_start AND created_at < :window_end
  AND (created_at < :c OR (created_at = :c AND id < :i))
ORDER BY created_at DESC, id DESC LIMIT 51
```

PostgreSQL cannot turn an OR into an index bound, so it walks the time index from the newest
row and discards everything newer than the cursor:

```text
Index Scan Backward using audit_created_id_idx  (actual time=5784.592..5784.766 rows=50)
  Index Cond: ((created_at >= '2026-11-01 ...') AND (created_at < '2026-12-01 ...'))
  Filter: ((created_at < '2026-11-01 21:04:02...') OR ((created_at = ...) AND (id < ...)))
  Rows Removed by Filter: 1601144
  Buffers: shared hit=1014348 read=606946
```

The current code adds the implied `created_at <= :c` on its own. That AND becomes part of the
`Index Cond`, the scan starts at the cursor, and the same page needs 56 buffers instead of
1,621,304: **5,850 ms → 0.59 ms** ([`pagination.py`](../apps/audit_logs/pagination.py)). The
index alone does not help: with the v2 indexes and the old SQL it still took 5,792 ms.

### 2. Every filter index ends in the sort key

Without an IP index, the planner has one option for `ip_address = :ip`: walk the window
newest first and filter. When the IP is rare or absent, that means the whole window
(1,601,194 rows removed by filter, **5,807 ms**). An index on `(ip_address, created_at, id)`
returns the matching rows already in page order and stops after 50:
`Index Scan Backward using audit_ip_created_id_idx`, 3 buffers, **0.21 ms** with the old SQL
and 0.12 ms now. The same applies to the API key scope: the first release's plain
foreign-key index on the producer could not provide the order, so the planner walked the
time index past the 500,000 recent rows of another producer (6,635 buffers, 8.17 ms). The
composite `(producer, created_at, id)` index takes 0.41 ms.

The current selector also writes the most selective filter as `col = ANY(ARRAY[:v])` and puts
it first in the `ORDER BY`. With plain `=`, PostgreSQL treats the column as a constant and may
still pick the time index when its row estimate says the value is common. In this dataset the
default plans for the busiest actor and for `auth.token.refreshed` were already fast (0.5 to
0.6 ms in v1). The 3.3 to 3.6 s plan flips that earlier benchmark runs saw for these filters
([performance.md](performance.md#how-the-numbers-changed-the-code)) did not reproduce here, so
this study does not show a measured gain for pinning on its own.

### 3. Action prefixes: the `C` collation (new in this study)

Filters that no index returns in time order (action prefix, metadata containment, several
severities) first read the newest 10,000 rows. If that fills the page, the result is exact.
Otherwise a second query sorts the matches by an expression no index provides, so PostgreSQL
reads the matches through the filter's own index. This bounds the worst case for metadata
(GIN index). For action prefixes, though, the database collation (`en_US.utf8`) stops a
B-tree index from serving `LIKE 'admin.%'`. With nothing better, the planner read the whole
table in parallel:

```text
v2, statement 3 of 3: Gather Merge -> Sort -> ... Parallel Seq Scan  (Rows Removed by Filter: 896294 per worker)
  Buffers: shared hit=21874 read=57699        Execution Time: 583.955 ms
```

Actions are lowercase ASCII by a CHECK constraint, so declaring the column with the `C`
collation changes no result (a test checks `_` and similar prefixes) and lets the existing
`(action, created_at, id)` index serve both equality and prefix ranges:

```text
v3, statement 3 of 3:
  Bitmap Index Scan on audit_action_created_id_idx  (actual rows=11118)
    Index Cond: (((action)::text >= 'admin.'::text) AND ((action)::text < 'admin/'::text)
                 AND (created_at >= '2026-11-01 ...') AND (created_at < '2026-12-01 ...'))
  Buffers: shared hit=10462        Execution Time: 47.257 ms
```

The whole page (probe boundary, probe, selective query) went from **623 ms to 52.1 ms**, and
from 165 ms in v1. Tests check the collation, that the index takes the prefix as an
`Index Cond`, and that prefix results are unchanged
([`test_action_prefix_index.py`](../tests/audit_logs/test_action_prefix_index.py)).

### 4. Changing a collation without locking the table

The obvious migration, `ALTER COLUMN action TYPE varchar(128) COLLATE "C"`, rebuilds the action
index and re-checks the `audit_action_format` constraint under an ACCESS EXCLUSIVE lock, which
blocks reads and writes. On this dataset it took **16.39 s**, long enough for every API request
to hit the 5-second statement timeout. Measured alternatives
([`migration-0004-experiments.txt`](../loadtest/results/case-study/migration-0004-experiments.txt)):

| Approach | Blocking `ALTER TABLE` |
|---|---:|
| Plain `ALTER COLUMN ... COLLATE "C"` | 16.39 s (20.5 s on 3.1 M rows) |
| Build the `C` index concurrently first; PostgreSQL reuses it (same filenode) | 8.27 s, the CHECK re-validation |
| Also re-add the CHECK as `NOT VALID` in the same `ALTER`, then `VALIDATE` separately | **14 ms** |

Migration 0004 uses the last approach. In the reference run on 2.7 million rows (statement
times from `timed_migrate.py`):

| Step | Lock | Time |
|---|---|---:|
| `CREATE INDEX CONCURRENTLY ... (action COLLATE "C", created_at, id)` | none that blocks DML | 12,146 ms |
| `DROP INDEX CONCURRENTLY` old index, `ALTER INDEX ... RENAME` | brief | 32 + 3 ms |
| `ALTER TABLE` drop check, change collation, add check `NOT VALID` | ACCESS EXCLUSIVE | **21 ms** |
| `ALTER TABLE ... VALIDATE CONSTRAINT` | SHARE UPDATE EXCLUSIVE (reads and writes continue) | 5,471 ms |

## What it costs

* **Index storage.** Indexes grew from 827 MiB to 1,132 MiB (+305 MiB) on a 620 MiB table:
  longer composite keys plus the new IP and producer indexes.
* **A fixed price for bounded worst cases.** The recent probe first finds the boundary of the
  newest 10,000 rows (2.0 to 3.1 ms, 1,411 buffers, in this run). Pages that the old single query
  answered quickly now pay it: `auth.` 0.58 → 2.89 ms, `{"mfa": true}` 0.46 → 2.73 ms,
  a rare metadata value 2.57 → 8.65 ms. In this dataset the old plans for these happened to
  be fast. In the earlier benchmark runs, the same unbounded plans were the ones that reached
  the 5-second timeout.
* **Ingestion.** See the next section: in these runs the extra index did not show up as a
  separable cost.

## Bulk ingestion

`ingest_events` (the bulk endpoint's code) was called directly, without HTTP, JSON or auth, by
one client. Each request held 100 events shaped like the k6 test's, and each run was 300
requests after 20 warm-up requests, with real commits. Three runs per group:

| Schema | Runs | Events/s per client | DB time per request, p50 | Of which `INSERT` events / read-back IDs / outbox `INSERT` / `COMMIT` (means) |
|---|---|---|---|---|
| Now (12 indexes) | 6 | 1,180 to 1,621 | 43.3 to 54.8 ms | 29.7–51.4 / 3.1 / 2.35–2.53 / 9.3–11.7 ms |
| First release (11 indexes) | 3 | 1,387 to 1,696 | 41.0 to 49.9 ms | 27.8–39.6 / 3.0 / 2.26–2.34 / 8.9–10.5 ms |
| Now, **one event per request** | 1 (3,000 requests) | **108** | 6.21 ms | 1.55 / 0.81 / 0.84 / 4.08 ms |

* **Batching is the bulk path's main win.** One event per transaction costs a commit (4.08 ms
  of WAL flush on this VM) per event. With 100 per transaction, one client writes 1,180 to
  1,696 events/s instead of 108.
* **The index cost does not separate from noise here.** The two ranges overlap. The first run
  of each group was the slowest of its group, which points to cache state after migrations.
  The latest schema has one more index and 37 % more index data, and its median run was lower
  in this test (1,490 vs 1,678 events/s), so some write cost is plausible. These runs cannot
  size it.
* **The database is not the end-to-end limit.** One client alone wrote about as fast as the
  whole service did under k6 with 10 clients (1,760 events/s). In that k6 run, the web
  container sat at its 2-CPU limit while PostgreSQL used 116 % of its 200 %
  ([performance.md](performance.md#ingestion-throughput)).
* **Options measured but not taken.** Returning the inserted IDs from the `INSERT` would save
  the read-back, about 3.1 ms of a 41 to 55 ms request. Django's `bulk_create` does not return
  IDs with `ignore_conflicts`, so this would need hand-written SQL for a 6 % gain on a tier that
  is not the bottleneck. `synchronous_commit = off` would cut the commit time, but an audit log
  must not lose acknowledged events.

## Limits

* **Synthetic data, one host.** The dataset is seeded, not production traffic. The VM is
  shared with other stacks, and earlier CPU-bound runs on it varied by up to about 20 %. Query
  states ran once each in the reference run; the first full run was consistent with it (see
  Results).
* **Warm cache.** Each statement ran once before measurement, and most buffers were cache
  hits. The slow v1 plans also read about 607,000 blocks from outside `shared_buffers`. Cold
  caches would make the slow cases slower, not the fast ones.
* **Remaining slow shapes.** A filter with no index in time order still reads all its matches
  when they are missing from the newest 10,000 rows. The rare `admin.` prefix (11,118
  matches) now takes 52 ms. A prefix or metadata value that is common overall but absent from
  recent rows would read many more: [performance.md](performance.md#limitations) measured
  3.3 s for such a metadata value. The 5-second statement timeout bounds all of them, and the
  API answers `503`. Combining such a filter with an indexed one, or a shorter time window,
  avoids them.
* **Pinned filters.** The planner flips that the pinning protects against were not reproduced
  in this dataset (see section 2), so their gain is not measured here.
* **Reverse migration.** Migration 0004's reverse uses a plain, blocking `ALTER COLUMN`
  (18.2 s in the reference run).
* **EXPLAIN overhead.** `EXPLAIN ANALYZE` adds timing overhead. The client-side timings without
  EXPLAIN are in [`summary.md`](../loadtest/results/case-study/summary.md) and agree on every
  conclusion above.

## Reproduce

```bash
make env                                    # once
docker compose --profile dev build dev
bash loadtest/case_study/run_case_study.sh  # 31 min in the reference run
python3 loadtest/case_study/summarize.py    # tables -> loadtest/results/case-study/summary.md
python3 loadtest/case_study/render_chart.py # chart -> loadtest/results/case-study/chart.html
```

Details and options: [loadtest/case_study/README.md](../loadtest/case_study/README.md).
