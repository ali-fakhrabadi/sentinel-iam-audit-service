#!/usr/bin/env bash
# PostgreSQL case study: the same queries and the same bulk-ingest code measured on one
# seeded dataset under each schema state of the audit table.
#
#   bash loadtest/case_study/run_case_study.sh
#
# Uses its own Compose project (default "sentinel-casestudy"), so it never touches the
# volume of the main stack. Needs Docker, the dev image (make build) and a .env (make env).
# Results go to loadtest/results/case-study/. See loadtest/case_study/README.md.
set -euo pipefail
cd "$(dirname "$0")/../.."

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-sentinel-casestudy}"
export DEV_UID="${DEV_UID:-$(id -u)}" DEV_GID="${DEV_GID:-$(id -g)}"
HISTORY="${SEED_EVENTS:-2200000}"
RECENT="${SEED_RECENT_EVENTS:-500000}"
RECENT_HOURS="${SEED_RECENT_HOURS:-12}"
OUT=loadtest/results/case-study
mkdir -p "$OUT"
LOG="$OUT/run.log"

stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }
log() { echo "$(stamp) $*" | tee -a "$LOG"; }
psql() { docker compose exec -T postgres psql -U postgres -d sentinel -tAc "$1"; }
dev() {
  docker compose --profile dev run --rm --no-deps -e DB_STATEMENT_TIMEOUT_MS=0 \
    -e BENCH_LABEL -e BENCH_SELECTOR -e BENCH_REPEATS -e BENCH_BATCH -e BENCH_REQUESTS \
    -e BENCH_WARMUP -e MIGRATE_TARGET \
    -e SEED_EVENTS -e SEED_RECENT_EVENTS -e SEED_RECENT_HOURS dev "$@"
}
script() { dev python manage.py shell -c "exec(open('$1').read())"; }
migrate_to() { MIGRATE_TARGET="$1" script loadtest/case_study/timed_migrate.py | tee -a "$LOG"; }
analyze() { psql "VACUUM (ANALYZE) audit_logs_auditevent" > /dev/null; }
queries() {
  log "queries: $1 ($2 selector)"
  BENCH_LABEL="$1" BENCH_SELECTOR="$2" script loadtest/case_study/query_benchmark.py | tee -a "$LOG"
}
ingest() {
  log "ingest: $1"
  BENCH_LABEL="$1" script loadtest/case_study/ingest_benchmark.py > /dev/null
}
ingest_single() {
  # The same events, one per request and transaction (single-event endpoint).
  log "ingest: $1 (one event per request)"
  BENCH_LABEL="$1" BENCH_BATCH=1 BENCH_REQUESTS=3000 BENCH_WARMUP=200 \
    script loadtest/case_study/ingest_benchmark.py > /dev/null
}

log "start postgres and redis (project $COMPOSE_PROJECT_NAME)"
docker compose up --detach --wait postgres redis

if [[ "$(psql "SELECT to_regclass('audit_logs_auditevent') IS NOT NULL")" != "t" ]]; then
  log "migrate to the first release's indexes (audit_logs 0002) and seed"
  dev python manage.py migrate audit_logs 0002 --noinput > /dev/null
  SEED_EVENTS="$HISTORY" SEED_RECENT_EVENTS="$RECENT" SEED_RECENT_HOURS="$RECENT_HOURS" \
    script loadtest/seed_audit_events.py | tee -a "$LOG"
  analyze
fi

{
  echo "date: $(stamp)"
  echo "host: $(nproc) vCPU, $(free -g | awk '/Mem:/{print $2}') GiB RAM, $(. /etc/os-release; echo "$PRETTY_NAME")"
  echo "cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
  echo "postgres container limits: 2 vCPU / 1 GiB (docker-compose.yml defaults)"
  echo "postgres: $(psql 'SHOW server_version'), shared_buffers $(psql 'SHOW shared_buffers'), work_mem $(psql 'SHOW work_mem'), effective_cache_size $(psql 'SHOW effective_cache_size'), jit $(psql 'SHOW jit')"
  echo "collation: $(psql "SELECT datcollate FROM pg_database WHERE datname = 'sentinel'")"
  echo "audit events: $(psql 'SELECT count(*) FROM audit_logs_auditevent')"
  echo "seed: SEED_EVENTS=$HISTORY over 60 days, SEED_RECENT_EVENTS=$RECENT over the last $RECENT_HOURS h"
} | tee "$OUT/environment.txt"

# Query plans: v1 indexes + v1 code, v2 indexes + both codes, v3 schema + current code.
migrate_to 0002
analyze
queries v1-schema-v1-code v1
migrate_to 0003
analyze
queries v2-schema-v1-code v1
queries v2-schema-current-code current
migrate_to 0004
analyze
queries v3-schema-current-code current

# Ingestion after all query runs, so every query state saw the same rows. Three runs per
# group show the run-to-run variation; v2 and v3 have the same indexes, so only the latest
# schema and the first release's indexes are compared.
for run in 1 2 3; do ingest "ingest-v3-schema-$run"; done
ingest_single ingest-v3-schema-single-events
migrate_to 0002
analyze
for run in 1 2 3; do ingest "ingest-v1-schema-$run"; done
migrate_to 0004
analyze
for run in 4 5 6; do ingest "ingest-v3-schema-$run"; done

log "restore the latest schema"
dev python manage.py migrate --noinput | tee -a "$LOG"
log "done"
