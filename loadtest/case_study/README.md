# PostgreSQL case study scripts

Reproduce the numbers in
[docs/postgresql-performance-case-study.md](../../docs/postgresql-performance-case-study.md):
the same audit queries and the same bulk-ingestion code, measured on one seeded dataset
under each schema state of the audit table.

| File | Purpose |
|---|---|
| `run_case_study.sh` | Runs everything below in order and writes `loadtest/results/case-study/` |
| `query_benchmark.py` | Captures the SQL one API page sends (first-release or current selector) and measures each statement with `EXPLAIN (ANALYZE, BUFFERS)` |
| `ingest_benchmark.py` | Database cost of `ingest_events` (the bulk endpoint's code) per request, split by statement |
| `timed_migrate.py` | Moves the audit table between schema states and prints how long each change took |
| `summarize.py` | Builds `summary.md` (the tables in the case study) from the JSON results |
| `render_chart.py` | Draws the before/after chart (`chart.html`) from the JSON results |
| `../seed_audit_events.py` | The dataset: seeded history plus a block of recent k6-shaped traffic |

## Running

```bash
make env                                   # once, if there is no .env yet
docker compose --profile dev build dev     # the dev image runs the scripts
bash loadtest/case_study/run_case_study.sh # 31 min in the reference run (16.5 seeding)
python3 loadtest/case_study/summarize.py
```

The script starts PostgreSQL and Redis under its own Compose project
(`COMPOSE_PROJECT_NAME`, default `sentinel-casestudy`), so the main stack's volume is never
touched. Remove it afterwards with
`COMPOSE_PROJECT_NAME=sentinel-casestudy docker compose --profile dev down -v`.

Dataset size is set with `SEED_EVENTS` (history over 60 days, default 2,200,000),
`SEED_RECENT_EVENTS` (default 500,000) and `SEED_RECENT_HOURS` (default 12).

## What runs, in order

1. Migrate the audit app to `0002` (the first release's indexes), seed, `VACUUM (ANALYZE)`.
2. **v1 indexes, v1 SQL**: the first release's selector (commit `d19eeb5`, reproduced in
   `query_benchmark.py`).
3. Migrate to `0003` (filter indexes that end in `created_at, id`), then the v1 SQL again
   and the current selector (`apps/audit_logs/selectors.py`).
4. Migrate to `0004` (`C` collation on `action`), then the current selector.
5. Bulk ingestion after all query runs, so every query state saw the same rows: three runs on
   the latest schema, one run with one event per request, three on the first release's
   indexes (migration `0002`), three on the latest schema again.
6. Migrate back to the latest schema.

`timed_migrate.py` prints every DDL statement with its duration, so `run.log` shows how long
each migration step held its lock. `render_chart.py` draws `chart.html`, the source of
`docs/images/postgresql-case-study.png` (a 1600 x 1000 screenshot).

Query values (busiest actor, cursor positions, reference time) are picked once and stored
in `params.json`; every state runs the same queries. Each result records a hash of the IDs
on the returned page, so the summary shows whether a rewrite returned the same page.
