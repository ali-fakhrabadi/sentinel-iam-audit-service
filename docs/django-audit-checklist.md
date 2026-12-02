# Django code and security audit checklist

A pre-launch checklist for Django and Django REST Framework services, so a review covers the
same ground every time instead of depending on the reviewer's taste. Each check says what to
look for and how to verify it; the last two columns are the result of applying it to Sentinel
on 2026-12-02 (baseline `f1ed542`), with a link to the code or test that proves the result.

The checklist is generic: copy the first three columns into a new review and fill in the
rest. It complements the [ASVS review](security-review.md), which maps the same work to OWASP
requirement IDs; findings F-01 to F-09 are described there.

Result: **Pass** (met at the baseline), **Fixed** (gap found and fixed in this review, with a
regression test), **Accepted** (not met; the reason is linked).

## Summary

<!-- counts:start -->
**58 checks in 10 categories. On Sentinel: 46 pass, 9 fixed, 3 accepted.**

| Category | Checks | Pass | Fixed | Accepted |
|---|---|---|---|---|
| Authentication | 11 | 5 | 5 | 1 |
| Permissions | 7 | 6 | 1 | 0 |
| Settings | 7 | 7 | 0 | 0 |
| Secrets | 5 | 3 | 1 | 1 |
| Input handling | 5 | 4 | 1 | 0 |
| Queries | 6 | 6 | 0 | 0 |
| Dependencies | 5 | 4 | 0 | 1 |
| Tests | 4 | 4 | 0 | 0 |
| Failure handling | 4 | 4 | 0 | 0 |
| Logging | 4 | 3 | 1 | 0 |
| **Total** | **58** | **46** | **9** | **3** |
<!-- counts:end -->

## 1. Authentication

| ID | Check | How to verify | Sentinel | Evidence |
|---|---|---|---|---|
| AU-01 | Password validators enforce a length of at least 12 and reject common and all-numeric passwords, without composition rules | Read `AUTH_PASSWORD_VALIDATORS`; try a weak password through the API | Pass | [settings.py](../config/settings.py); `test_password_change_validates_input` |
| AU-02 | A memory-hard hasher (Argon2id or scrypt) comes first in `PASSWORD_HASHERS`; others only verify and upgrade | Read `PASSWORD_HASHERS` | Pass | Argon2 first ([settings.py](../config/settings.py)) |
| AU-03 | Every login path (API token view, admin form, any custom view) goes through `authenticate()` and gets the same brute-force limit, per account as well as per IP | List login entry points; check `AUTHENTICATION_BACKENDS` and throttles; test the admin form, which DRF throttles never cover | Fixed (F-02) | [backends.py](../apps/accounts/backends.py); [test_login_guard.py](../tests/accounts/test_login_guard.py) |
| AU-04 | Successful, failed and blocked logins leave a security record | Log in wrongly and check the audit trail | Fixed (F-03) | `test_failed_login_on_an_existing_account_is_audited_without_an_actor` |
| AU-05 | Login failures look the same for unknown users, wrong passwords, inactive accounts and rate limits | Compare status, body and timing class of each case | Pass | `test_bad_credentials_are_rejected_uniformly` |
| AU-06 | Password inputs are not modified: DRF `CharField` strips whitespace unless `trim_whitespace=False`, including in third-party serializers | Grep password fields in your serializers **and** in SimpleJWT / dj-rest-auth; log in with a password that ends in a space | Fixed (F-09) | [tokens.py](../apps/accounts/tokens.py); `test_passwords_are_verified_exactly_as_typed` |
| AU-07 | Tokens: short-lived access tokens, single-use refresh tokens, logout revocation, and an absolute session limit that rotation cannot extend | Refresh repeatedly past the intended session length | Fixed (F-08) | `test_refresh_stops_at_the_absolute_session_lifetime` |
| AU-08 | JWTs name an issuer and an audience, and verification requires both | Decode a token; send one with another `aud` | Fixed (F-07) | `test_tokens_for_another_audience_are_rejected` |
| AU-09 | Deactivating a user or changing a password revokes existing tokens at once | Keep a token, deactivate the user, call the API | Pass | `test_deactivation_revokes_access_and_refresh_tokens`, `test_password_change_revokes_existing_tokens` |
| AU-10 | Machine credentials are separate from user credentials and cannot be used on each other's endpoints | Call a user endpoint with an API key and the reverse | Pass | `test_api_keys_and_jwts_do_not_unlock_each_others_endpoints` |
| AU-11 | MFA is available for human users, or delegated to an identity provider that enforces it | Product decision | Accepted | [A2](security-review.md#accepted-risks) |

## 2. Permissions

| ID | Check | How to verify | Sentinel | Evidence |
|---|---|---|---|---|
| PE-01 | `DEFAULT_PERMISSION_CLASSES` denies anonymous access; `AllowAny` appears only on deliberate public views | Read settings; grep `AllowAny` | Pass | `test_api_is_deny_by_default`; only health probes and the OpenAPI schema and docs are public |
| PE-02 | Every view states what each HTTP method requires; methods without a rule are denied | Read the permission classes; call an unmapped method | Pass | [permissions.py](../apps/accounts/permissions.py); `test_methods_missing_from_the_mapping_are_denied` |
| PE-03 | Querysets are scoped to the caller (no IDOR) | For each detail and list view, read `get_queryset`; request another principal's object | Pass | `test_service_accounts_only_see_events_they_produced`, `test_reading_another_user_needs_permission_not_just_a_valid_id` |
| PE-04 | Indirect read paths (exports, webhooks, e-mail notifications, reports) require the same permission as reading the data directly | List every feature that sends data somewhere; compare its permission with the read endpoint's | Fixed (F-01) | `test_creating_or_redirecting_an_endpoint_requires_audit_read` |
| PE-05 | Privilege changes cannot escalate: no granting what the actor lacks, no self-assignment, superusers managed only by superusers | Try each as a role manager | Pass | `test_role_managers_cannot_grant_permissions_they_lack`, `test_role_managers_cannot_assign_roles_to_themselves`, `test_managers_cannot_manage_more_privileged_users` |
| PE-06 | Authorization data is read per request, not cached in tokens or sessions | Remove a role and retry with the same token | Pass | Permissions read from PostgreSQL per request ([selectors.py](../apps/accounts/selectors.py)); `test_inactive_users_hold_no_permissions` |
| PE-07 | Django admin is staff-only and cannot create objects whose secrets must be shown once | Open the admin "add" pages | Pass | `test_keys_and_catalog_cannot_be_created_in_admin` |

## 3. Settings

| ID | Check | How to verify | Sentinel | Evidence |
|---|---|---|---|---|
| SE-01 | `DEBUG` is off unless explicitly enabled, and `manage.py check --deploy` passes in CI | Run `check --deploy --fail-level WARNING` | Pass | CI job "Tests" ([ci.yml](../.github/workflows/ci.yml)); no issues, one documented silence (HSTS preload) |
| SE-02 | `ALLOWED_HOSTS` is an explicit list | Read settings | Pass | `DJANGO_ALLOWED_HOSTS`, no wildcard default |
| SE-03 | HTTPS redirect, HSTS, secure and HttpOnly cookies, `SameSite`, `nosniff`, `X-Frame-Options: DENY` | Read the security block; `check --deploy` | Pass | [settings.py](../config/settings.py) |
| SE-04 | CORS uses an explicit origin list and only covers API routes | Preflight from an unknown origin | Pass | `test_unknown_origin_gets_no_cors_headers`, `test_cors_is_limited_to_api_routes` |
| SE-05 | Proxy headers (`X-Forwarded-For`, `X-Forwarded-Proto`) are trusted only from known proxies | Check `SECURE_PROXY_SSL_HEADER`, `NUM_PROXIES`, Gunicorn `forwarded_allow_ips` | Pass | `test_client_ip_is_not_taken_from_spoofable_headers_by_default` |
| SE-06 | The browsable API and debug tooling are off in production | Request an endpoint with `Accept: text/html` | Pass | Browsable renderer only with `DEBUG` ([settings.py](../config/settings.py)) |
| SE-07 | The admin URL is configurable | Read `urls.py` | Pass | `DJANGO_ADMIN_URL` |

## 4. Secrets

| ID | Check | How to verify | Sentinel | Evidence |
|---|---|---|---|---|
| SC-01 | No secrets in the repository or image; settings fail fast when one is missing | Grep history and Dockerfile; start without the variable | Pass | `env_required` ([env.py](../config/env.py)); `.env.example` has placeholders only; Compose `${VAR:?}` |
| SC-02 | Signing keys have a minimum length enforced at start-up, and the JWT key is separate from `SECRET_KEY` | Start with a 10-character key | Fixed (F-05) | `test_env_secret_enforces_a_minimum_length`, `test_jwt_signing_key_is_independent_of_secret_key` |
| SC-03 | Credentials the service verifies are stored hashed; secrets it must reuse are encrypted with a rotation path | Inspect the tables | Pass | API keys SHA-256 (`test_issued_key_is_returned_once_and_stored_hashed`); webhook secrets Fernet with `reencrypt_webhook_secrets` (`test_encryption_keys_can_be_rotated`) |
| SC-04 | Secrets are returned once, with `Cache-Control: no-store` | Create a key and read it back | Pass | `test_creation_returns_the_secret_once_and_stores_it_encrypted` |
| SC-05 | Secrets come from a secrets manager | Deployment decision | Accepted | [A8](security-review.md#accepted-risks) |

## 5. Input handling

| ID | Check | How to verify | Sentinel | Evidence |
|---|---|---|---|---|
| IN-01 | Write serializers reject unknown fields (mass assignment) | Send `is_superuser: true` | Pass | `StrictInputSerializer`; `test_privileged_fields_cannot_be_mass_assigned` |
| IN-02 | Free-form JSON is bounded (size, depth, keys, string length) and credential-like content is rejected | Send deep, large and secret-looking metadata | Pass | [validators.py](../apps/audit_logs/validators.py); `test_unsafe_or_unbounded_metadata_is_rejected` |
| IN-03 | Body size is limited before DRF parses it (`DATA_UPLOAD_MAX_MEMORY_SIZE` does not protect DRF parsers) | Send a body over the limit | Pass | `RequestSizeLimitMiddleware`; `test_oversized_bodies_are_rejected_before_parsing` |
| IN-04 | Only the parsers the API needs are enabled | Read `DEFAULT_PARSER_CLASSES` | Pass | JSON only; `test_unsupported_media_type` |
| IN-05 | User-supplied URLs fetched by the server pass SSRF checks on every resolved address (IPv4 and every IPv6 form), are pinned to that address and never follow redirects | Try loopback, metadata, private, NAT64 and site-local targets | Fixed (F-06) | [test_ssrf.py](../tests/webhooks/test_ssrf.py), `test_dns_rebinding_is_caught_at_delivery_time` |

## 6. Queries

| ID | Check | How to verify | Sentinel | Evidence |
|---|---|---|---|---|
| QU-01 | No SQL built with string formatting from input; raw SQL is constant or parameterized | Grep `raw(`, `extra(`, `cursor.execute`, `RawSQL` | Pass | Only constant statements (`SELECT 1`, `SET LOCAL` in the purge command) and identifiers quoted with `quote_name` in migrations |
| QU-02 | Every statement has a timeout | Read `DATABASES.OPTIONS` | Pass | `test_every_sql_statement_is_time_bounded` |
| QU-03 | Lists are paginated with a maximum page size and bounded filters | Request `page_size=100000` and a 10-year range | Pass | `test_query_time_windows_are_bounded`, `test_invalid_query_parameters_are_rejected` |
| QU-04 | Hot paths have a bounded number of queries (no N+1) | `django_assert_max_num_queries` | Pass | `test_bulk_ingestion_uses_a_bounded_number_of_queries` |
| QU-05 | The runtime database role has only the privileges it needs; migrations run as another role | Inspect grants | Pass | [10-create-roles.sh](../docker/postgres/initdb/10-create-roles.sh), `test_migration_revokes_mutation_privileges_from_the_app_role` |
| QU-06 | Races are settled by the database (unique constraints, `select_for_update(skip_locked=True)`), not by check-then-insert | Read the write paths | Pass | `test_retrying_a_batch_with_idempotency_keys_creates_no_duplicates`, `test_dispatch_is_idempotent` |

## 7. Dependencies

| ID | Check | How to verify | Sentinel | Evidence |
|---|---|---|---|---|
| DE-01 | Dependencies are pinned with hashes | `pip install --require-hashes` | Pass | `requirements*.txt` |
| DE-02 | A vulnerability audit fails CI | Read the pipeline | Pass | `pip-audit --strict` job; no known vulnerabilities on 2026-12-02 |
| DE-03 | The container image is scanned and the build fails on HIGH/CRITICAL | Read the pipeline | Pass | Trivy step in [ci.yml](../.github/workflows/ci.yml) |
| DE-04 | Django is a supported (LTS) release; updates arrive automatically | Check the version and Dependabot | Pass | Django 5.2 LTS; [dependabot.yml](../.github/dependabot.yml) |
| DE-05 | An SBOM is published | Look for CycloneDX/SPDX output | Accepted | [A9](security-review.md#accepted-risks) |

## 8. Tests

| ID | Check | How to verify | Sentinel | Evidence |
|---|---|---|---|---|
| TE-01 | Tests run against the production database engine, not SQLite | Read the test settings | Pass | PostgreSQL 16 and Redis 7 in CI ([conftest.py](../tests/conftest.py)) |
| TE-02 | A coverage threshold is enforced | Read `pyproject.toml` and CI | Pass | 95 % gate; 95.9 % after the review |
| TE-03 | Security-relevant settings have guard tests, so a refactor cannot silently weaken them | Look for tests on settings | Pass | [test_settings.py](../tests/config/test_settings.py) |
| TE-04 | Every permission rule has a negative test (403), not only the happy path | Pick three endpoints; find their 403 tests | Pass | `test_listing_users_requires_users_read`, `test_reading_requires_audit_read`, `test_webhook_permissions` |

## 9. Failure handling

| ID | Check | How to verify | Sentinel | Evidence |
|---|---|---|---|---|
| FA-01 | Unhandled errors return a generic message with a request ID; details go only to the log | Force an exception | Pass | `test_unexpected_errors_are_logged_but_not_exposed` |
| FA-02 | Django's own `handler400/403/404/500` use the same error format as the API | Request an unknown URL | Pass | `test_django_error_handlers_render_problems` |
| FA-03 | Multi-step writes are atomic; a database failure stores nothing and says so | Break the database mid-request | Pass | `test_database_failure_stores_nothing_and_says_so`, `test_database_timeouts_become_503_and_are_logged` |
| FA-04 | Dependency outages degrade safely: readiness reports them, queued work is replayed | Stop Redis | Pass | `test_readiness_returns_503_when_redis_is_unreachable`, outbox reconciliation (`test_reconciliation_requeues_due_and_abandoned_deliveries`) |

## 10. Logging

| ID | Check | How to verify | Sentinel | Evidence |
|---|---|---|---|---|
| LO-01 | Logs are structured, carry a request ID, never include query strings, and redact secrets | Read a log line for a request with a token in the query | Pass | `test_access_log_has_structured_fields_and_no_query_string`, `test_sensitive_keys_are_redacted_at_any_depth` |
| LO-02 | Security-relevant changes are recorded with who, what, when and from where | Make an IAM change from a known address | Fixed (F-04) | `test_iam_changes_record_where_the_request_came_from` |
| LO-03 | SQL logging is off outside local debugging | Read `LOGGING` | Pass | `django.db.backends` at WARNING |
| LO-04 | Denied requests are logged with the caller | Trigger a 403 | Pass | `test_denied_requests_are_logged_with_the_caller` |
