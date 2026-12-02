# Security review: OWASP ASVS 5.0

A review of Sentinel against selected requirements of the
[OWASP Application Security Verification Standard 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0),
driven by the [threat model](threat-model.md). Every requirement has a status and a link to
the code or test that proves it. Gaps found during the review were fixed in this branch, each
with a regression test; the risks I chose to accept are listed with the reason.

| | |
|---|---|
| Scope | This repository: Django API, admin, Celery worker, settings, container and Helm packaging |
| Baseline | `main` at `f1ed542` (2026-12-02) |
| Method | Threat model first, then a manual code review of every authentication, authorization, input, outbound-request, logging and configuration path against the requirements below; each claim checked with a test |
| Requirements | Chapters V1, V2, V6, V7, V8, V9, V11, V13, V14, V15 and V16, selected for an API with no browser UI of its own (no V3 front-end, V5 file, V10 OAuth or V17 WebRTC requirements) |
| Not in scope | Edge TLS and WAF, Kubernetes control plane, hosts, webhook receivers |

## Summary

![Results by area and the nine fixes](images/security-review.png)

<!-- counts:start -->
**74 ASVS 5.0 requirements reviewed: 52 pass, 13 fixed, 9 accepted.**
The fixed requirements come from **9 issues fixed in code** (F-01 to F-09), each with
regression tests; the suite grew from 424 to 463 passing tests.

| Area | Reviewed | Pass | Fixed | Accepted |
|---|---|---|---|---|
| Authentication (V6) | 15 | 8 | 5 | 2 |
| Session management and tokens (V7, V9) | 15 | 11 | 2 | 2 |
| API keys and secrets at rest (V11, V14) | 9 | 7 | 1 | 1 |
| Access control (V8) | 6 | 5 | 1 | 0 |
| Input validation and business logic (V2, V15) | 7 | 6 | 1 | 0 |
| Webhooks and outbound requests (V1, V13, V15) | 3 | 1 | 1 | 1 |
| Audit-log integrity (V16) | 2 | 1 | 0 | 1 |
| Configuration and secrets (V13) | 5 | 4 | 0 | 1 |
| Dependencies (V15) | 3 | 2 | 0 | 1 |
| Security logging and errors (V16) | 9 | 7 | 2 | 0 |
| **Total** | **74** | **52** | **13** | **9** |
<!-- counts:end -->

## Findings fixed in this review

Severity is my rating for this service (impact x likelihood in a typical deployment).

| ID | Severity | Finding | ASVS | Fix | Regression tests |
|---|---|---|---|---|---|
| F-01 | Medium | `webhooks:manage` alone let a user read the audit log: creating an endpoint, or pointing an existing one at a new URL, makes Sentinel send every matching WARN/CRITICAL event, with metadata, to that URL. No built-in role had the gap; any custom role with `webhooks:manage` but not `audit:read` did. | 8.2.2 | Create and update now require `webhooks:manage` **and** `audit:read` ([views.py](../apps/webhooks/views.py)) | [`test_creating_or_redirecting_an_endpoint_requires_audit_read`](../tests/webhooks/test_endpoints_api.py) |
| F-02 | Medium | Password guessing was limited only per IP (10/minute on the API). A distributed attack on one account was not limited, and the Django admin login form had no limit at all. | 6.1.1, 6.1.3, 6.3.1, 6.3.4 | One authentication backend for both paths counts failures per account (10) and per address (50) in a 15-minute window and refuses further attempts with the usual generic error ([backends.py](../apps/accounts/backends.py)) | [`test_login_guard.py`](../tests/accounts/test_login_guard.py): distributed attack, password spraying, window expiry, admin form, cache outage |
| F-03 | Medium | Logins were not in the audit log: an IAM service that cannot answer "who logged in, and who failed to?" | 16.3.1 | `auth.login.succeeded`, `auth.login.failed` (with reason) and `auth.login.locked` (WARN, so it reaches webhooks) | `test_successful_login_is_audited_with_client_address`, `test_failed_login_on_an_existing_account_is_audited_without_an_actor`, `test_account_limit_blocks_even_the_right_password_from_other_addresses` |
| F-04 | Low | Sentinel's own audit events (role grants, key issuance, deactivation...) did not record where the request came from, and the access log used the proxy's address when the service runs behind trusted proxies. | 16.2.1, 15.3.4 | The middleware stores the client address (same trusted-proxy rule as the throttles) and user agent in a context variable; `record_internal_event` writes them ([request_context.py](../config/request_context.py)) | [`test_request_context.py`](../tests/config/test_request_context.py) |
| F-05 | Low | Any non-empty `JWT_SIGNING_KEY` was accepted; a short HS256 key can be brute-forced offline from one token. | 11.2.3 | Settings refuse keys shorter than 32 characters ([env.py](../config/env.py), [settings.py](../config/settings.py)) | `test_env_secret_enforces_a_minimum_length`, `test_logins_go_through_the_guarded_backend` |
| F-06 | Low | The SSRF filter relied on `ipaddress.is_global`. Deprecated site-local addresses (`fec0::/10`, still routed inside some networks) passed it on Python 3.12.15 and 3.14.3. NAT64 (`64:ff9b::a9fe:a9fe` reaches `169.254.169.254` through a NAT64 gateway), 6to4 and Teredo forms were rejected only because of the interpreter's `ipaddress` tables, which have changed between patch releases. | 1.3.6 | Explicit rules: the IPv4 address carried by IPv4-mapped, IPv4-compatible, 6to4 and NAT64 addresses must be public too; Teredo and site-local are rejected ([ssrf.py](../apps/webhooks/ssrf.py)) | `test_ipv6_forms_of_internal_addresses_are_rejected`, `test_names_resolving_to_nat64_or_site_local_addresses_are_rejected` |
| F-07 | Low | Tokens had no audience, so any token signed with the same key would be accepted. | 9.2.3 | `AUDIENCE` set; tokens without it or for another audience are rejected | `test_tokens_for_another_audience_are_rejected` |
| F-08 | Low | Refresh-token rotation extended a session forever: a client (or a thief) refreshing at least once a day never had to log in again. | 7.3.2 | Each login stamps `auth_time`; rotation keeps it; refresh is refused after `JWT_SESSION_MAX_LIFETIME_HOURS` (168) ([tokens.py](../apps/accounts/tokens.py)) | `test_refresh_stops_at_the_absolute_session_lifetime`, `test_refresh_tokens_without_a_login_time_are_rejected` |
| F-09 | Low | The login endpoint stripped spaces around the password (SimpleJWT's field default) while password changes kept them, so a password starting or ending with a space could never log in through the API. | 6.2.8 | The login serializer verifies the password exactly as received | `test_passwords_are_verified_exactly_as_typed` |

Upgrade notes: F-07 and F-08 invalidate tokens issued before the upgrade (users log in once
more). F-05 stops a deployment whose JWT key is shorter than 32 characters from starting;
`make env` and the chart's examples already generate 64.

## Requirements

Status: **Pass** (met before the review; the evidence shows how), **Fixed** (met after a fix
above), **Accepted** (not met; reason in [Accepted risks](#accepted-risks)).

### Authentication (V6)

| ASVS | L | Requirement (short) | Status | Evidence |
|---|---|---|---|---|
| 6.1.1 | 1 | Rate limiting and anti-automation against credential stuffing are documented | Fixed (F-02) | [backends.py](../apps/accounts/backends.py) docstring, [threat model S1-S2](threat-model.md#spoofing), README settings table |
| 6.1.3 | 2 | All authentication pathways are documented with consistent controls | Fixed (F-02) | API token endpoint and admin form both use `AUTHENTICATION_BACKENDS` ([settings.py](../config/settings.py)); `test_admin_login_form_has_the_same_limit_and_audit_trail` |
| 6.2.1 | 1 | Passwords of at least 8 characters | Pass | Minimum 12 (`AUTH_PASSWORD_VALIDATORS` in [settings.py](../config/settings.py)); `test_password_change_validates_input` |
| 6.2.2 | 1 | Users can change their password | Pass | `PasswordChangeView` in [views.py](../apps/accounts/views.py); `test_password_change_revokes_existing_tokens` |
| 6.2.3 | 1 | Password change requires the current and the new password | Pass | `PasswordChangeSerializer` in [serializers.py](../apps/accounts/serializers.py); `test_password_change_validates_input` |
| 6.2.4 | 1 | New passwords are checked against common passwords | Pass | Django `CommonPasswordValidator` (20,000 most common passwords) |
| 6.2.5 | 1 | No composition rules | Pass | Only length, similarity, common and all-numeric validators |
| 6.2.8 | 1 | Password verified exactly as received | Fixed (F-09) | [tokens.py](../apps/accounts/tokens.py); `test_passwords_are_verified_exactly_as_typed` |
| 6.2.9 | 2 | Passwords of at least 64 characters are allowed | Pass | `max_length=128` on password fields in [serializers.py](../apps/accounts/serializers.py) |
| 6.2.12 | 2 | Passwords are checked against breached-password sets | Accepted | [A1](#accepted-risks) |
| 6.3.1 | 1 | Controls against credential stuffing and brute force | Fixed (F-02) | [test_login_guard.py](../tests/accounts/test_login_guard.py) |
| 6.3.2 | 1 | No default accounts | Pass | Migrations seed roles and permissions only ([0002_seed_rbac_catalog.py](../apps/accounts/migrations/0002_seed_rbac_catalog.py)); the first admin is created by the operator with `make superuser` |
| 6.3.3 | 2 | Multi-factor authentication | Accepted | [A2](#accepted-risks) |
| 6.3.4 | 2 | No undocumented pathways; controls consistent across them | Fixed (F-02) | Admin form previously had no limit; same backend now |
| 6.3.8 | 3 | Valid users cannot be deduced from failed logins | Pass | Same 401 message for unknown, wrong, inactive and rate-limited (`test_bad_credentials_are_rejected_uniformly`, `test_account_limit_blocks_even_the_right_password_from_other_addresses`); Django's backend hashes a dummy password for unknown users |

### Session management and tokens (V7, V9)

| ASVS | L | Requirement (short) | Status | Evidence |
|---|---|---|---|---|
| 7.2.1 | 1 | Token verification happens in a trusted backend | Pass | SimpleJWT in the API; no client-side checks |
| 7.2.4 | 1 | A new token is issued on every authentication | Pass | `test_login_returns_a_working_token_pair`, `test_refresh_rotates_and_old_refresh_tokens_are_single_use` |
| 7.3.1 | 2 | Inactivity timeout | Pass | Access tokens 15 min, refresh tokens 24 h and single use ([settings.py](../config/settings.py)); `test_expired_access_tokens_are_rejected` |
| 7.3.2 | 2 | Absolute maximum session lifetime | Fixed (F-08) | [tokens.py](../apps/accounts/tokens.py); `test_refresh_stops_at_the_absolute_session_lifetime` |
| 7.4.1 | 1 | Terminated sessions cannot be used any more | Accepted | Refresh tokens are blacklisted at once (`test_logout_revokes_the_refresh_token`); the access token lives out its 15 minutes: [A3](#accepted-risks) |
| 7.4.2 | 1 | Disabling an account terminates its sessions | Pass | `test_deactivation_revokes_access_and_refresh_tokens` |
| 7.4.3 | 2 | Other sessions end after a credential change | Pass | Password change blacklists every refresh token and the `hash_password` claim kills access tokens (`test_password_change_revokes_existing_tokens`) |
| 7.4.5 | 2 | Administrators can terminate a user's or all users' sessions | Accepted | [A4](#accepted-risks) |
| 7.5.1 | 2 | Re-authentication before changing authentication attributes | Pass | Current password required; users cannot change their own email (`test_privileged_fields_cannot_be_mass_assigned`) |
| 9.1.1 | 1 | Tokens are validated by signature before use | Pass | `test_tampered_and_unsigned_tokens_are_rejected` |
| 9.1.2 | 1 | Only allow-listed algorithms | Pass | `ALGORITHM: HS256` only; `alg: none` rejected (same test) |
| 9.1.3 | 1 | Key material comes from trusted configuration | Pass | `JWT_SIGNING_KEY` from the environment; no `jku`/`x5u` handling |
| 9.2.1 | 1 | Expiry and not-before are enforced | Pass | `test_expired_access_tokens_are_rejected` |
| 9.2.2 | 2 | Token type is checked | Pass | `test_refresh_tokens_cannot_be_used_as_access_tokens` |
| 9.2.3 | 2 | Audience is checked | Fixed (F-07) | `test_tokens_for_another_audience_are_rejected` |

### API keys and secrets at rest (V11, V14)

| ASVS | L | Requirement (short) | Status | Evidence |
|---|---|---|---|---|
| 11.5.1 | 2 | Non-guessable values come from a CSPRNG with at least 128 bits | Pass | API keys: 256 bits from `secrets` ([api_keys.py](../apps/accounts/api_keys.py)); webhook secrets: 256 bits ([crypto.py](../apps/webhooks/crypto.py)); `test_generated_keys_have_the_documented_format` |
| 11.4.1 | 1 | Only approved hash functions | Pass | SHA-256 for 256-bit API keys, HMAC-SHA256 for webhooks, Argon2id for passwords |
| 11.4.2 | 2 | Passwords stored with an approved password hashing function | Pass | Argon2id first in `PASSWORD_HASHERS`; Django's defaults (100 MiB, 2 passes) exceed the ASVS minimum (46 MiB, 1 pass) |
| 11.2.3 | 2 | Cryptographic primitives give at least 128 bits of security | Fixed (F-05) | JWT HMAC key length enforced at start-up |
| 11.2.4 | 3 | Secret comparisons are constant time | Pass | `hmac.compare_digest` for API keys, metrics token and signature checks |
| 11.3.2 | 1 | Only approved ciphers and modes (AES-GCM preferred) | Accepted | [A5](#accepted-risks) |
| 11.3.3 | 2 | Encrypted data is authenticated | Pass | Fernet is AES-CBC with HMAC-SHA256, encrypt-then-MAC; `test_secrets_are_encrypted_and_recoverable` |
| 14.2.1 | 1 | Credentials are never in URLs | Pass | API keys only in `X-API-Key`; query strings never logged (`test_access_log_has_structured_fields_and_no_query_string`) |
| 14.3.2 | 2 | Responses carrying secrets are not cached | Pass | `Cache-Control: no-store` on key issuance and webhook secrets (`test_issued_key_is_returned_once_and_stored_hashed`, `test_creation_returns_the_secret_once_and_stores_it_encrypted`) |

### Access control (V8)

| ASVS | L | Requirement (short) | Status | Evidence |
|---|---|---|---|---|
| 8.1.1 | 1 | Authorization rules are documented | Pass | Permission catalog and built-in roles ([catalog.py](../apps/accounts/catalog.py)), README "Authentication and authorization" |
| 8.2.1 | 1 | Function-level access needs an explicit permission | Pass | Deny by default ([permissions.py](../apps/accounts/permissions.py)); `test_views_without_a_mapping_deny_everything`, `test_methods_missing_from_the_mapping_are_denied` |
| 8.2.2 | 1 | Data-level access is restricted (no IDOR or side channel) | Fixed (F-01) | Webhooks need `audit:read`; API keys see only their own events (`test_service_accounts_only_see_events_they_produced`) |
| 8.2.3 | 2 | Field-level access is restricted | Pass | Hashes and secrets never serialized; privileged fields not writable (`test_privileged_fields_cannot_be_mass_assigned`) |
| 8.3.1 | 1 | Authorization enforced in a trusted service layer | Pass | Permission classes plus escalation guard in [services.py](../apps/accounts/services.py); `test_role_managers_cannot_grant_permissions_they_lack` |
| 8.3.2 | 3 | Changes to authorization data apply immediately | Pass | Permissions are read from PostgreSQL on every request, never from the token ([selectors.py](../apps/accounts/selectors.py)); `test_inactive_users_hold_no_permissions`, `test_revocation_endpoint_is_immediate_idempotent_and_scoped` |

### Input validation and business logic (V2, V15)

| ASVS | L | Requirement (short) | Status | Evidence |
|---|---|---|---|---|
| 2.2.1 | 1 | Input validated against allow lists, patterns and ranges | Pass | Strict serializers, action and resource-type patterns, metadata validator ([validators.py](../apps/audit_logs/validators.py)); `test_unsafe_or_unbounded_metadata_is_rejected` |
| 2.2.2 | 1 | Validation happens server-side | Pass | Serializers and database check constraints (`audit_action_format`, `audit_exactly_one_producer`) |
| 2.4.1 | 2 | Anti-automation against excessive calls | Pass | Throttle scopes `anon`, `user`, `auth`, `ingest`; `test_throttling_exposes_retry_after`, `test_login_is_rate_limited` |
| 15.2.2 | 2 | Defences against resource-heavy functionality | Pass | Request size check before parsing, 90-day query window, page cap, 5 s statement timeout; `test_oversized_bodies_are_rejected_before_parsing`, `test_query_time_windows_are_bounded` |
| 15.3.1 | 1 | Only the required fields are returned | Pass | Explicit field lists in every serializer |
| 15.3.3 | 2 | Protection against mass assignment | Pass | `StrictInputSerializer` rejects unknown fields; `test_producer_identity_cannot_be_spoofed` |
| 15.3.4 | 2 | The client's real IP is taken only from trusted proxy fields | Fixed (F-04) | `client_ip` in [request_context.py](../config/request_context.py); `test_client_ip_follows_the_trusted_proxy_count` |

### Webhooks and outbound requests (V1, V13, V15)

| ASVS | L | Requirement (short) | Status | Evidence |
|---|---|---|---|---|
| 1.3.6 | 2 | Protection against SSRF | Fixed (F-06) | [ssrf.py](../apps/webhooks/ssrf.py); [test_ssrf.py](../tests/webhooks/test_ssrf.py), `test_dns_rebinding_is_caught_at_delivery_time` |
| 15.3.2 | 2 | Outbound calls do not follow redirects | Pass | `follow_redirects=False` in [delivery.py](../apps/webhooks/delivery.py); `test_permanent_failures_stop_immediately` |
| 13.2.4 | 2 | Outbound destinations come from an allowlist | Accepted | [A6](#accepted-risks) |

Outbound TLS also verifies certificates against the certifi bundle with SNI set to the
original host name (`test_tls_context_verifies_certificates_and_is_reused`); V12 is otherwise
out of scope because TLS terminates at the edge.

### Audit-log integrity (V16)

| ASVS | L | Requirement (short) | Status | Evidence |
|---|---|---|---|---|
| 16.4.2 | 2 | Logs are protected from unauthorized access and modification | Pass | Trigger rejects `UPDATE`/`DELETE`/`TRUNCATE`; runtime role loses those privileges ([0002_append_only_guards.py](../apps/audit_logs/migrations/0002_append_only_guards.py)); [test_append_only.py](../tests/audit_logs/test_append_only.py), 7 of 7 passing when the `sentinel_app` role exists (CI has no such role and skips the privilege test) |
| 16.4.3 | 2 | Logs are sent to a logically separate system | Accepted | [A7](#accepted-risks) |

### Configuration and secrets (V13)

| ASVS | L | Requirement (short) | Status | Evidence |
|---|---|---|---|---|
| 13.2.2 | 2 | Backend components use least-privilege accounts | Pass | Runtime role `sentinel_app` (DML only), migrations as the schema owner ([10-create-roles.sh](../docker/postgres/initdb/10-create-roles.sh)); Helm migration job gets only the owner password |
| 13.2.3 | 2 | No default credentials | Pass | Compose refuses to start without generated secrets (`${VAR:?}` in [docker-compose.yml](../docker-compose.yml)); `make env` generates them |
| 13.3.1 | 2 | Secrets in a secrets management solution | Accepted | [A8](#accepted-risks) |
| 13.4.2 | 2 | Debug modes off in production | Pass | `DJANGO_DEBUG` defaults to false; CI runs `manage.py check --deploy --fail-level WARNING` |
| 13.4.5 | 2 | Documentation and monitoring endpoints exposed only when intended | Pass | OpenAPI docs are public by design (documented in README); `/metrics` needs a bearer token and is disabled without one (`test_metrics_are_disabled_without_a_configured_token`) |

### Dependencies (V15)

| ASVS | L | Requirement (short) | Status | Evidence |
|---|---|---|---|---|
| 15.1.2 | 2 | An SBOM of third-party components is maintained | Accepted | [A9](#accepted-risks) |
| 15.2.1 | 1 | Components are within remediation time frames | Pass | CI `pip-audit --strict` on the runtime lock (no known vulnerabilities on 2026-12-02) and Trivy failing on HIGH/CRITICAL image findings ([ci.yml](../.github/workflows/ci.yml)); Dependabot |
| 15.2.4 | 3 | Dependencies come from the expected repository, verified | Pass | `--require-hashes` lock files; GitHub Actions pinned to commit SHAs |

### Security logging and errors (V16)

| ASVS | L | Requirement (short) | Status | Evidence |
|---|---|---|---|---|
| 16.2.1 | 2 | Log entries carry when, where, who and what | Fixed (F-04) | `test_iam_changes_record_where_the_request_came_from` |
| 16.2.2 | 2 | Timestamps in UTC | Pass | `TIME_ZONE = "UTC"`; JSON log timestamps with `+00:00` ([logging.py](../config/logging.py)) |
| 16.2.4 | 2 | Logs use a common, machine-readable format | Pass | One JSON object per line with request ID; `test_output_is_single_line_json_with_core_fields` |
| 16.2.5 | 2 | Sensitive data is not logged | Pass | Redaction by key and by value shape; `test_sensitive_keys_are_redacted_at_any_depth`, `test_raw_keys_never_reach_the_logs`, `test_secrets_and_signatures_never_reach_the_logs` |
| 16.3.1 | 2 | All authentication operations are logged | Fixed (F-03) | [test_login_guard.py](../tests/accounts/test_login_guard.py) |
| 16.3.2 | 2 | Failed authorization attempts are logged | Pass | Access log line with status, path, user and address; `test_denied_requests_are_logged_with_the_caller` |
| 16.4.1 | 2 | Logging prevents log injection | Pass | JSON encoding of every field; caller request IDs allow-listed (`test_invalid_request_ids_are_replaced`) |
| 16.5.1 | 2 | Generic error messages, no internals | Pass | `test_unexpected_errors_are_logged_but_not_exposed`, `test_readiness_returns_503_without_leaking_database_errors` |
| 16.5.3 | 2 | Fails securely, never open | Pass | Deny-by-default permissions; database errors answer 503 and store nothing (`test_database_failure_stores_nothing_and_says_so`) |

## Accepted risks

| ID | ASVS | Decision and reason |
|---|---|---|
| A1 | 6.2.12 | No breached-password check (such as Have I Been Pwned). The service makes no outbound calls from the web tier by design; the 20,000-entry common-password list and a 12-character minimum apply. Add the k-anonymity API check if the deployment allows egress from the web tier. |
| A2 | 6.3.3 | No MFA in the API. Human access is expected to come through an SSO provider that enforces MFA; local passwords are for bootstrap and operations (threat model R1). |
| A3 | 7.4.1 | After logout the access token works until it expires (at most 15 minutes). Stateless tokens avoid a lookup per request; refresh tokens, deactivation and password changes revoke at once (R2). |
| A4 | 7.4.5 | There is no "sign this user out" button. Deactivating the user ends all their sessions at once, and rotating `JWT_SIGNING_KEY` ends everyone's ([operations.md](operations.md)). A dedicated endpoint is a small follow-up. |
| A5 | 11.3.2 | Webhook secrets are encrypted with Fernet (AES-128-CBC + HMAC-SHA256). ASVS Appendix C lists CBC and AES-128 as legacy, allowed with a MAC and a documented reason: Fernet is a vetted, misuse-resistant construction, and `MultiFernet` plus `reencrypt_webhook_secrets` allow moving to AES-256-GCM without downtime. |
| A6 | 13.2.4 | Webhook destinations are not an allowlist: authorized users configure them at runtime. SSRF rules, the egress network and Kubernetes `NetworkPolicy` limit them to public addresses (R5). |
| A7 | 16.4.3 | The service writes JSON logs to stdout; shipping them to a separate system is the platform's job (the companion observability repository ships them to Loki). |
| A8 | 13.3.1 | Secrets come from environment variables, filled from Kubernetes Secrets by the chart. A vault is a deployment choice; nothing in the code prevents it. |
| A9 | 15.1.2 | Hash-pinned lock files are the inventory; no CycloneDX/SPDX SBOM is published yet. Trivy can produce one from the image in CI. |

## Reproducing

```bash
make test                                    # whole suite against PostgreSQL and Redis
docker compose --profile dev run --rm dev pytest tests/accounts/test_login_guard.py \
  tests/config/test_request_context.py tests/webhooks/test_ssrf.py tests/accounts/test_jwt.py
```

The review's own run (2026-12-02, Python 3.12, PostgreSQL 16.15, Redis 7.4.11): ruff, mypy
and `manage.py check --deploy` clean, `pip-audit` found no known vulnerabilities, and the
test suite grew from 424 to 463 passing tests with 95.9 % coverage (the 95 % gate is
enforced in CI).
