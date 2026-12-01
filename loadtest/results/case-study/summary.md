# Case study results

Dataset: 2,700,000 audit events, 1,601,194 of them in the 30-day window every query uses. Times are the median `Execution Time` of 5 `EXPLAIN (ANALYZE, BUFFERS)` runs after one warm-up, summed over the statements the API sends for the page.

## Execution time per page (ms)

| Query | v1 indexes, v1 SQL | v2 indexes, v1 SQL | v2 indexes, v2 SQL | v3 (C collation), v2 SQL | Same page |
|---|---:|---:|---:|---:|---|
| Newest page | 0.34 | 0.29 | 0.49 | 0.51 | yes |
| Cursor page 5,000 rows deep | 5.85 | 6.20 | 0.29 | 0.40 | yes |
| Cursor at the end of the 30-day window | 5,850 | 5,792 | 0.59 | 0.51 | yes |
| Time range: one hour, ten days ago | 0.37 | 0.31 | 0.36 | 0.48 | yes |
| Actor: busiest actor (only in older rows) | 0.58 | 0.34 | 0.36 | 0.33 | yes |
| Actor: active in recent rows (user-17) | 0.48 | 0.31 | 0.46 | 0.35 | yes |
| Target: resource storage.bucket/bucket-42 | 0.22 | 0.20 | 0.25 | 0.26 | yes |
| Action: auth.login.failed | 0.62 | 0.31 | 0.42 | 0.33 | yes |
| Action: auth.token.refreshed (only in older rows) | 0.54 | 0.35 | 0.35 | 0.44 | yes |
| Action prefix: auth. | 0.58 | 0.42 | 2.51 | 2.89 | yes |
| Action prefix: admin. (rare, only in older rows) | 165 | 160 | 623 | 52.07 | yes |
| Severity: CRITICAL | 0.60 | 0.36 | 0.32 | 0.31 | yes |
| Source IP: 203.0.113.77 | 11.52 | 0.59 | 0.30 | 0.44 | yes |
| Source IP with no events: 192.0.2.200 | 5,807 | 0.21 | 0.13 | 0.12 | yes |
| Metadata: {"mfa": true} (common) | 0.46 | 0.49 | 3.57 | 2.73 | yes |
| Metadata: {"rule_id": "R-2518"} (rare) | 2.57 | 2.13 | 7.91 | 8.65 | yes |
| API key scope: smallest producer | 8.17 | 0.44 | 0.49 | 0.41 | yes |
| API key scope: largest producer | 0.30 | 0.55 | 0.41 | 0.46 | yes |

## Statements, wall time and buffers per page

| Query | State | Statements | Execution ms | Wall ms (no EXPLAIN) | Buffers | Access path |
|---|---|---:|---:|---:|---:|---|
| Newest page | v1 indexes, v1 SQL | 1 | 0.34 | 3.64 | 58 | Index Scan Backward audit_created_id_idx |
| Newest page | v2 indexes, v1 SQL | 1 | 0.29 | 4.29 | 58 | Index Scan Backward audit_created_id_idx |
| Newest page | v2 indexes, v2 SQL | 1 | 0.49 | 4.68 | 58 | Index Scan Backward audit_created_id_idx |
| Newest page | v3 (C collation), v2 SQL | 1 | 0.51 | 4.35 | 58 | Index Scan Backward audit_created_id_idx |
| Cursor page 5,000 rows deep | v1 indexes, v1 SQL | 1 | 5.85 | 10.73 | 5,117 | Index Scan Backward audit_created_id_idx |
| Cursor page 5,000 rows deep | v2 indexes, v1 SQL | 1 | 6.20 | 12.27 | 5,117 | Index Scan Backward audit_created_id_idx |
| Cursor page 5,000 rows deep | v2 indexes, v2 SQL | 1 | 0.29 | 3.83 | 59 | Index Scan Backward audit_created_id_idx |
| Cursor page 5,000 rows deep | v3 (C collation), v2 SQL | 1 | 0.40 | 4.73 | 59 | Index Scan Backward audit_created_id_idx |
| Cursor at the end of the 30-day window | v1 indexes, v1 SQL | 1 | 5,850 | 6,177 | 1,621,304 | Index Scan Backward audit_created_id_idx |
| Cursor at the end of the 30-day window | v2 indexes, v1 SQL | 1 | 5,792 | 5,889 | 1,621,304 | Index Scan Backward audit_created_id_idx |
| Cursor at the end of the 30-day window | v2 indexes, v2 SQL | 1 | 0.59 | 5.07 | 56 | Index Scan Backward audit_created_id_idx |
| Cursor at the end of the 30-day window | v3 (C collation), v2 SQL | 1 | 0.51 | 5.54 | 56 | Index Scan Backward audit_created_id_idx |
| Time range: one hour, ten days ago | v1 indexes, v1 SQL | 1 | 0.37 | 4.47 | 66 | Index Scan Backward audit_created_id_idx |
| Time range: one hour, ten days ago | v2 indexes, v1 SQL | 1 | 0.31 | 4.23 | 66 | Index Scan Backward audit_created_id_idx |
| Time range: one hour, ten days ago | v2 indexes, v2 SQL | 1 | 0.36 | 4.03 | 66 | Index Scan Backward audit_created_id_idx |
| Time range: one hour, ten days ago | v3 (C collation), v2 SQL | 1 | 0.48 | 4.83 | 66 | Index Scan Backward audit_created_id_idx |
| Actor: busiest actor (only in older rows) | v1 indexes, v1 SQL | 1 | 0.58 | 5.42 | 66 | Index Scan Backward audit_actor_created_idx |
| Actor: busiest actor (only in older rows) | v2 indexes, v1 SQL | 1 | 0.34 | 4.28 | 66 | Index Scan Backward audit_actor_created_id_idx |
| Actor: busiest actor (only in older rows) | v2 indexes, v2 SQL | 1 | 0.36 | 4.81 | 66 | Index Scan Backward audit_actor_created_id_idx |
| Actor: busiest actor (only in older rows) | v3 (C collation), v2 SQL | 1 | 0.33 | 4.78 | 66 | Index Scan Backward audit_actor_created_id_idx |
| Actor: active in recent rows (user-17) | v1 indexes, v1 SQL | 1 | 0.48 | 5.23 | 57 | Index Scan Backward audit_actor_created_idx |
| Actor: active in recent rows (user-17) | v2 indexes, v1 SQL | 1 | 0.31 | 4.68 | 56 | Index Scan Backward audit_actor_created_id_idx |
| Actor: active in recent rows (user-17) | v2 indexes, v2 SQL | 1 | 0.46 | 5.26 | 56 | Index Scan Backward audit_actor_created_id_idx |
| Actor: active in recent rows (user-17) | v3 (C collation), v2 SQL | 1 | 0.35 | 5.14 | 56 | Index Scan Backward audit_actor_created_id_idx |
| Target: resource storage.bucket/bucket-42 | v1 indexes, v1 SQL | 1 | 0.22 | 1.23 | 3 | Index Scan Backward audit_resource_created_idx |
| Target: resource storage.bucket/bucket-42 | v2 indexes, v1 SQL | 1 | 0.20 | 1.21 | 4 | Index Scan Backward audit_resource_created_id_idx |
| Target: resource storage.bucket/bucket-42 | v2 indexes, v2 SQL | 1 | 0.25 | 1.66 | 4 | Index Scan Backward audit_resource_created_id_idx |
| Target: resource storage.bucket/bucket-42 | v3 (C collation), v2 SQL | 1 | 0.26 | 1.27 | 4 | Index Scan Backward audit_resource_created_id_idx |
| Action: auth.login.failed | v1 indexes, v1 SQL | 1 | 0.62 | 5.88 | 57 | Index Scan Backward audit_action_created_idx |
| Action: auth.login.failed | v2 indexes, v1 SQL | 1 | 0.31 | 3.56 | 57 | Index Scan Backward audit_action_created_id_idx |
| Action: auth.login.failed | v2 indexes, v2 SQL | 1 | 0.42 | 6.30 | 57 | Index Scan Backward audit_action_created_id_idx |
| Action: auth.login.failed | v3 (C collation), v2 SQL | 1 | 0.33 | 4.60 | 57 | Index Scan Backward audit_action_created_id_idx |
| Action: auth.token.refreshed (only in older rows) | v1 indexes, v1 SQL | 1 | 0.54 | 6.43 | 65 | Index Scan Backward audit_action_created_idx |
| Action: auth.token.refreshed (only in older rows) | v2 indexes, v1 SQL | 1 | 0.35 | 4.96 | 65 | Index Scan Backward audit_action_created_id_idx |
| Action: auth.token.refreshed (only in older rows) | v2 indexes, v2 SQL | 1 | 0.35 | 4.18 | 65 | Index Scan Backward audit_action_created_id_idx |
| Action: auth.token.refreshed (only in older rows) | v3 (C collation), v2 SQL | 1 | 0.44 | 5.55 | 65 | Index Scan Backward audit_action_created_id_idx |
| Action prefix: auth. | v1 indexes, v1 SQL | 1 | 0.58 | 5.32 | 148 | Index Scan Backward audit_created_id_idx |
| Action prefix: auth. | v2 indexes, v1 SQL | 1 | 0.42 | 5.23 | 148 | Index Scan Backward audit_created_id_idx |
| Action prefix: auth. | v2 indexes, v2 SQL | 2 | 2.51 | 7.48 | 1,559 | Index Only Scan audit_created_id_idx; Index Scan Backward audit_created_id_idx |
| Action prefix: auth. | v3 (C collation), v2 SQL | 2 | 2.89 | 8.53 | 1,559 | Index Only Scan audit_created_id_idx; Index Scan Backward audit_created_id_idx |
| Action prefix: admin. (rare, only in older rows) | v1 indexes, v1 SQL | 1 | 165 | 189 | 154,348 | Index Scan Backward audit_created_id_idx |
| Action prefix: admin. (rare, only in older rows) | v2 indexes, v1 SQL | 1 | 160 | 175 | 154,348 | Index Scan Backward audit_created_id_idx |
| Action prefix: admin. (rare, only in older rows) | v2 indexes, v2 SQL | 3 | 623 | 639 | 91,112 | Index Only Scan audit_created_id_idx; Index Scan Backward audit_created_id_idx; Seq Scan audit_logs_auditevent |
| Action prefix: admin. (rare, only in older rows) | v3 (C collation), v2 SQL | 3 | 52.07 | 57.78 | 12,064 | Index Only Scan audit_created_id_idx; Index Scan audit_action_created_id_idx; Bitmap Index Scan audit_action_created_id_idx |
| Severity: CRITICAL | v1 indexes, v1 SQL | 1 | 0.60 | 4.24 | 61 | Index Scan Backward audit_severity_created_idx |
| Severity: CRITICAL | v2 indexes, v1 SQL | 1 | 0.36 | 3.94 | 60 | Index Scan Backward audit_severity_created_id_idx |
| Severity: CRITICAL | v2 indexes, v2 SQL | 1 | 0.32 | 3.50 | 60 | Index Scan Backward audit_severity_created_id_idx |
| Severity: CRITICAL | v3 (C collation), v2 SQL | 1 | 0.31 | 4.93 | 60 | Index Scan Backward audit_severity_created_id_idx |
| Source IP: 203.0.113.77 | v1 indexes, v1 SQL | 1 | 11.52 | 18.93 | 10,781 | Index Scan Backward audit_created_id_idx |
| Source IP: 203.0.113.77 | v2 indexes, v1 SQL | 1 | 0.59 | 6.37 | 58 | Index Scan Backward audit_ip_created_id_idx |
| Source IP: 203.0.113.77 | v2 indexes, v2 SQL | 1 | 0.30 | 5.22 | 58 | Index Scan Backward audit_ip_created_id_idx |
| Source IP: 203.0.113.77 | v3 (C collation), v2 SQL | 1 | 0.44 | 4.37 | 58 | Index Scan Backward audit_ip_created_id_idx |
| Source IP with no events: 192.0.2.200 | v1 indexes, v1 SQL | 1 | 5,807 | 5,783 | 1,621,294 | Index Scan Backward audit_created_id_idx |
| Source IP with no events: 192.0.2.200 | v2 indexes, v1 SQL | 1 | 0.21 | 1.53 | 3 | Index Scan Backward audit_ip_created_id_idx |
| Source IP with no events: 192.0.2.200 | v2 indexes, v2 SQL | 1 | 0.13 | 1.08 | 3 | Index Scan Backward audit_ip_created_id_idx |
| Source IP with no events: 192.0.2.200 | v3 (C collation), v2 SQL | 1 | 0.12 | 0.99 | 3 | Index Scan Backward audit_ip_created_id_idx |
| Metadata: {"mfa": true} (common) | v1 indexes, v1 SQL | 1 | 0.46 | 4.79 | 77 | Index Scan Backward audit_created_id_idx |
| Metadata: {"mfa": true} (common) | v2 indexes, v1 SQL | 1 | 0.49 | 5.41 | 77 | Index Scan Backward audit_created_id_idx |
| Metadata: {"mfa": true} (common) | v2 indexes, v2 SQL | 2 | 3.57 | 7.52 | 1,488 | Index Only Scan audit_created_id_idx; Index Scan Backward audit_created_id_idx |
| Metadata: {"mfa": true} (common) | v3 (C collation), v2 SQL | 2 | 2.73 | 6.12 | 1,488 | Index Only Scan audit_created_id_idx; Index Scan Backward audit_created_id_idx |
| Metadata: {"rule_id": "R-2518"} (rare) | v1 indexes, v1 SQL | 1 | 2.57 | 7.59 | 495 | Bitmap Index Scan audit_metadata_gin |
| Metadata: {"rule_id": "R-2518"} (rare) | v2 indexes, v1 SQL | 1 | 2.13 | 5.57 | 495 | Bitmap Index Scan audit_metadata_gin |
| Metadata: {"rule_id": "R-2518"} (rare) | v2 indexes, v2 SQL | 3 | 7.91 | 16.50 | 1,975 | Index Only Scan audit_created_id_idx; Bitmap Index Scan audit_created_id_idx; Bitmap Index Scan audit_metadata_gin |
| Metadata: {"rule_id": "R-2518"} (rare) | v3 (C collation), v2 SQL | 3 | 8.65 | 16.53 | 1,975 | Index Only Scan audit_created_id_idx; Bitmap Index Scan audit_created_id_idx; Bitmap Index Scan audit_metadata_gin |
| API key scope: smallest producer | v1 indexes, v1 SQL | 1 | 8.17 | 13.78 | 6,635 | Index Scan Backward audit_created_id_idx |
| API key scope: smallest producer | v2 indexes, v1 SQL | 1 | 0.44 | 4.49 | 58 | Index Scan Backward audit_producer_created_id_idx |
| API key scope: smallest producer | v2 indexes, v2 SQL | 1 | 0.49 | 4.42 | 58 | Index Scan Backward audit_producer_created_id_idx |
| API key scope: smallest producer | v3 (C collation), v2 SQL | 1 | 0.41 | 4.65 | 58 | Index Scan Backward audit_producer_created_id_idx |
| API key scope: largest producer | v1 indexes, v1 SQL | 1 | 0.30 | 4.91 | 58 | Index Scan Backward audit_created_id_idx |
| API key scope: largest producer | v2 indexes, v1 SQL | 1 | 0.55 | 3.97 | 58 | Index Scan Backward audit_producer_created_id_idx |
| API key scope: largest producer | v2 indexes, v2 SQL | 1 | 0.41 | 4.23 | 58 | Index Scan Backward audit_producer_created_id_idx |
| API key scope: largest producer | v3 (C collation), v2 SQL | 1 | 0.46 | 6.26 | 58 | Index Scan Backward audit_producer_created_id_idx |

## Audit table size per schema state

| State | Heap | All indexes | Indexes | `action` collation |
|---|---:|---:|---:|---|
| v1 indexes, v1 SQL | 620 MiB | 827 MiB | 11 | default |
| v2 indexes, v1 SQL | 620 MiB | 1,132 MiB | 12 | default |
| v2 indexes, v2 SQL | 620 MiB | 1,132 MiB | 12 | default |
| v3 (C collation), v2 SQL | 620 MiB | 1,132 MiB | 12 | C |

## Bulk ingestion, database side (one client, no HTTP)

| Run | Indexes | Events/request | Requests | Events/s | Request p50 ms | Request p95 ms | DB p50 ms | INSERT events | Read back IDs | INSERT outbox | COMMIT |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| v3-schema-1 | 12 | 100 | 300 | 1,278 | 66.40 | 132.15 | 50.62 | 45.12 | 3.14 | 2.35 | 10.59 |
| v3-schema-2 | 12 | 100 | 300 | 1,621 | 57.93 | 82.43 | 43.37 | 29.67 | 3.06 | 2.35 | 9.88 |
| v3-schema-3 | 12 | 100 | 300 | 1,619 | 58.73 | 73.43 | 43.33 | 30.04 | 3.09 | 2.40 | 9.28 |
| v3-schema-single-events | 12 | 1 | 3,000 | 108 | 8.89 | 13.31 | 6.21 | 1.55 | 0.81 | 0.84 | 4.08 |
| v1-schema-1 | 11 | 100 | 300 | 1,387 | 64.84 | 104.53 | 49.88 | 39.62 | 3.04 | 2.32 | 10.49 |
| v1-schema-2 | 11 | 100 | 300 | 1,696 | 56.14 | 69.28 | 41.57 | 27.91 | 3.03 | 2.34 | 8.93 |
| v1-schema-3 | 11 | 100 | 300 | 1,678 | 56.60 | 76.01 | 41.02 | 27.76 | 3.01 | 2.26 | 9.79 |
| v3-schema-4 | 12 | 100 | 300 | 1,180 | 71.20 | 137.85 | 54.84 | 51.41 | 3.12 | 2.53 | 10.64 |
| v3-schema-5 | 12 | 100 | 300 | 1,519 | 61.52 | 89.16 | 45.57 | 31.27 | 3.14 | 2.37 | 11.74 |
| v3-schema-6 | 12 | 100 | 300 | 1,460 | 63.63 | 87.85 | 48.27 | 35.16 | 3.10 | 2.44 | 10.46 |

## Migrations (from run.log): total, then each DDL statement

```text
migrate audit_logs 0002: 0.19 s
migrate audit_logs 0003: 68.55 s
       14750.6 ms  CREATE INDEX CONCURRENTLY "audit_actor_created_id_idx" ON "audit_logs_auditevent" ("actor_id", "created_at", "id") WHERE "actor_id" IS NOT NULL
       16030.5 ms  CREATE INDEX CONCURRENTLY "audit_resource_created_id_idx" ON "audit_logs_auditevent" ("resource_type", "resource_id", "created_at", "id")
       12598.6 ms  CREATE INDEX CONCURRENTLY "audit_action_created_id_idx" ON "audit_logs_auditevent" ("action", "created_at", "id")
       11254.9 ms  CREATE INDEX CONCURRENTLY "audit_ip_created_id_idx" ON "audit_logs_auditevent" ("ip_address", "created_at", "id") WHERE "ip_address" IS NOT NULL
       10777.1 ms  CREATE INDEX CONCURRENTLY "audit_producer_created_id_idx" ON "audit_logs_auditevent" ("producer_service_account_id", "created_at", "id") WHERE "produc
        2576.9 ms  CREATE INDEX CONCURRENTLY "audit_severity_created_id_idx" ON "audit_logs_auditevent" ("severity", "created_at", "id") WHERE NOT ("severity" = 'INFO')
          36.5 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_actor_created_idx"
          27.9 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_resource_created_idx"
          22.9 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_action_created_idx"
          14.3 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_severity_created_idx"
          10.7 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_logs_auditevent_producer_service_account_id_b29284cc"
migrate audit_logs 0004: 18.04 s
       12146.1 ms  CREATE INDEX CONCURRENTLY IF NOT EXISTS "audit_action_c_created_id_idx" ON "audit_logs_auditevent" ("action" COLLATE "C", "created_at", "id")
          31.8 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_action_created_id_idx"
           2.9 ms  ALTER INDEX "audit_action_c_created_id_idx" RENAME TO "audit_action_created_id_idx"
          21.4 ms  ALTER TABLE "audit_logs_auditevent" DROP CONSTRAINT "audit_action_format", ALTER COLUMN "action" TYPE varchar(128) COLLATE "C", ADD CONSTRAINT "audit_
        5470.8 ms  ALTER TABLE "audit_logs_auditevent" VALIDATE CONSTRAINT "audit_action_format"
migrate audit_logs 0002: 81.73 s
       18233.5 ms  ALTER TABLE "audit_logs_auditevent" ALTER COLUMN "action" TYPE varchar(128) COLLATE "default"
           5.3 ms  ALTER INDEX "audit_action_created_id_idx" RENAME TO "audit_action_c_created_id_idx"
       15514.6 ms  CREATE INDEX CONCURRENTLY IF NOT EXISTS "audit_action_created_id_idx" ON "audit_logs_auditevent" ("action", "created_at", "id")
          23.4 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_action_c_created_id_idx"
        5623.9 ms  CREATE INDEX CONCURRENTLY IF NOT EXISTS "audit_logs_auditevent_producer_service_account_id_b29284cc" ON "audit_logs_auditevent" ("producer_service_acc
        2488.0 ms  CREATE INDEX CONCURRENTLY "audit_severity_created_idx" ON "audit_logs_auditevent" ("severity", "created_at") WHERE NOT ("severity" = 'INFO')
       12038.4 ms  CREATE INDEX CONCURRENTLY "audit_action_created_idx" ON "audit_logs_auditevent" ("action", "created_at")
       15860.8 ms  CREATE INDEX CONCURRENTLY "audit_resource_created_idx" ON "audit_logs_auditevent" ("resource_type", "resource_id", "created_at")
       11080.2 ms  CREATE INDEX CONCURRENTLY "audit_actor_created_idx" ON "audit_logs_auditevent" ("actor_id", "created_at") WHERE "actor_id" IS NOT NULL
          22.4 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_severity_created_id_idx"
          29.0 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_producer_created_id_idx"
          29.0 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_ip_created_id_idx"
          24.9 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_action_created_id_idx"
          33.4 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_resource_created_id_idx"
          28.7 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_actor_created_id_idx"
migrate audit_logs 0004: 102.18 s
       15241.3 ms  CREATE INDEX CONCURRENTLY "audit_actor_created_id_idx" ON "audit_logs_auditevent" ("actor_id", "created_at", "id") WHERE "actor_id" IS NOT NULL
       19825.4 ms  CREATE INDEX CONCURRENTLY "audit_resource_created_id_idx" ON "audit_logs_auditevent" ("resource_type", "resource_id", "created_at", "id")
       17816.0 ms  CREATE INDEX CONCURRENTLY "audit_action_created_id_idx" ON "audit_logs_auditevent" ("action", "created_at", "id")
       11714.3 ms  CREATE INDEX CONCURRENTLY "audit_ip_created_id_idx" ON "audit_logs_auditevent" ("ip_address", "created_at", "id") WHERE "ip_address" IS NOT NULL
       12739.2 ms  CREATE INDEX CONCURRENTLY "audit_producer_created_id_idx" ON "audit_logs_auditevent" ("producer_service_account_id", "created_at", "id") WHERE "produc
        2980.5 ms  CREATE INDEX CONCURRENTLY "audit_severity_created_id_idx" ON "audit_logs_auditevent" ("severity", "created_at", "id") WHERE NOT ("severity" = 'INFO')
          32.1 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_actor_created_idx"
          24.7 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_resource_created_idx"
          19.8 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_action_created_idx"
          14.0 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_severity_created_idx"
          14.5 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_logs_auditevent_producer_service_account_id_b29284cc"
       15713.8 ms  CREATE INDEX CONCURRENTLY IF NOT EXISTS "audit_action_c_created_id_idx" ON "audit_logs_auditevent" ("action" COLLATE "C", "created_at", "id")
          21.8 ms  DROP INDEX CONCURRENTLY IF EXISTS "audit_action_created_id_idx"
           6.2 ms  ALTER INDEX "audit_action_c_created_id_idx" RENAME TO "audit_action_created_id_idx"
          30.8 ms  ALTER TABLE "audit_logs_auditevent" DROP CONSTRAINT "audit_action_format", ALTER COLUMN "action" TYPE varchar(128) COLLATE "C", ADD CONSTRAINT "audit_
        5524.5 ms  ALTER TABLE "audit_logs_auditevent" VALIDATE CONSTRAINT "audit_action_format"
```
