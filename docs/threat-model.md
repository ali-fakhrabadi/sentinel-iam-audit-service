# Threat model

This is the threat model of Sentinel as it is in this repository: the Django API, its
PostgreSQL and Redis, the Celery worker that delivers webhooks, and how they are packaged
with Docker Compose and the Helm chart. It feeds the
[OWASP ASVS review](security-review.md). The [Django audit checklist](django-audit-checklist.md)
covers the framework-level checks.

Reviewed on 2026-12-02 at commit `f1ed542` (the state on `main` before the review). Abuse
cases marked **F-nn** were open at that commit and are fixed in this branch; the findings
section of the review describes each fix and its regression test.

## 1. What we protect

| Asset | Why it matters | Where it lives |
|---|---|---|
| **A1** Audit events | The product. Integrity: an attacker who can change or delete events can hide their tracks. Confidentiality: events contain actor IDs, IP addresses and producer metadata. | `audit_logs_auditevent` in PostgreSQL |
| **A2** RBAC state | Roles, permissions and assignments decide what every caller may do. | `accounts_*` tables |
| **A3** User passwords | A cracked password is a valid login. | Argon2id hashes in `accounts_user` |
| **A4** JWT signing key | Anyone holding it can mint tokens for any user, including superusers. | `JWT_SIGNING_KEY` environment variable |
| **A5** API keys | Machine credentials with audit write and read scopes. | Shown once; SHA-256 digest in `accounts_apikey` |
| **A6** Webhook signing secrets and their encryption keys | Let receivers trust alerts. A leaked secret lets an attacker forge alerts; a leaked Fernet key exposes every secret. | Fernet ciphertext in `webhooks_webhookendpoint`; keys in `WEBHOOK_SECRET_ENCRYPTION_KEYS` |
| **A7** Alert delivery | Security teams rely on CRITICAL events reaching PagerDuty, Slack or n8n. | Outbox and delivery tables, Celery queue in Redis |
| **A8** Internal network position | The worker can open outbound connections; abused, it reaches internal services. | Celery worker on the egress network |
| **A9** Service availability | Ingestion must keep up with producers; login must stay available. | Gunicorn, PostgreSQL, Redis |
| **A10** Operational secrets | Database passwords, Redis password, metrics token, Django `SECRET_KEY`. | Environment, Kubernetes Secrets |

## 2. Actors

| Actor | Trust | Credential |
|---|---|---|
| Anonymous Internet client | None | none |
| Human user (SPA, CLI) | Authenticated, authorized per permission | Email + password, then JWT |
| Machine producer (log shipper, CI, SIEM connector) | Authenticated, scoped | API key |
| Operator | Trusted for the deployment, not for the audit history | Django admin (staff), shell, database owner role |
| Webhook receiver | Untrusted external system | Verifies HMAC signatures |
| Prometheus | Trusted reader of metrics | Bearer token |
| Database superuser | Fully trusted (out of scope, see accepted risks) | PostgreSQL superuser |

## 3. Data flows and trust boundaries

```mermaid
flowchart LR
    subgraph internet["Internet (untrusted)"]
        user["Human user<br/>SPA / CLI"]
        machine["Machine producer"]
        attacker["Attacker"]
        receiver["Webhook receivers"]
    end

    subgraph edge["TB1: edge network"]
        web["Django API on Gunicorn<br/>JWT, API keys, RBAC"]
        admin["Django admin<br/>(same process)"]
    end

    subgraph backend["TB3: internal network, no internet"]
        pg[("PostgreSQL<br/>A1 A2 A3 A5 A6")]
        redis[("Redis<br/>broker, throttle counters")]
        beat["Celery beat"]
    end

    subgraph egress["TB5: egress network"]
        worker["Celery worker"]
    end

    prom["Prometheus"]

    user -- "DF1 login, DF2 refresh/logout,<br/>DF3 IAM changes, DF5 queries" --> web
    machine -- "DF4 ingest, DF5 own events (API key)" --> web
    attacker -. "every flow above" .-> web
    user -- "DF8 admin login (staff)" --> admin
    web -- "DML only, sentinel_app role" --> pg
    web -- "counters, enqueue after commit" --> redis
    beat --> redis
    redis --> worker
    worker -- "DF6 claim outbox, record attempts" --> pg
    worker -- "DF6 signed POST to pinned public IP" --> receiver
    prom -- "DF7 /metrics + bearer token" --> web
```

| Boundary | Crossing flows | Main controls |
|---|---|---|
| **TB1** Internet to API | DF1-DF5, DF8 | Request size limit before parsing; strict serializers that reject unknown fields; per-scope rate limits; RFC 7807 errors without internals; HTTPS, HSTS, secure cookies |
| **TB2** Authenticated to authorized | every authenticated flow | Deny by default; per-method permission codes; API keys and JWTs never unlock each other's endpoints; privilege-escalation guard in the service layer |
| **TB3** Application to PostgreSQL | all writes and reads | Runtime role with DML only and no `UPDATE`/`DELETE`/`TRUNCATE` on audit events; append-only trigger; 5 s statement timeout; parameterized ORM queries only |
| **TB4** Application to Redis | throttling, login counters, Celery | Password, internal network only; Redis is never authoritative (the outbox in PostgreSQL is) |
| **TB5** Worker to Internet | DF6 | SSRF checks on every resolved address, connection pinned to the checked address, no redirects, timeouts, HMAC signatures; network policy allows only public ranges |
| **TB6** Operator plane | DF8, management commands, migrations | Staff-only admin with the same login limits as the API; migrations run as the schema owner, not the runtime role; retention only through `purge_audit_events` |
| **TB7** Monitoring | DF7 | Bearer token compared in constant time; endpoint disabled (404) without a token; not routed through CORS |
| **TB8** Supply chain | CI, image build | Hash-pinned dependencies, SHA-pinned GitHub Actions, `pip-audit --strict`, Trivy gate on HIGH/CRITICAL, non-root read-only container |

### Data flows

| ID | Flow | Data | Boundary |
|---|---|---|---|
| DF1 | `POST /auth/token/` | email, password -> access + refresh JWT | TB1 |
| DF2 | `POST /auth/token/refresh/`, `/auth/logout/` | refresh JWT | TB1 |
| DF3 | Users, roles, service accounts, API keys, webhooks (JWT) | IAM changes + audit event in one transaction | TB1, TB2, TB3 |
| DF4 | `POST /audit/events/` and `/bulk/` (API key) | events, idempotency keys, outbox rows | TB1, TB2, TB3 |
| DF5 | `GET /audit/events/` | events (API keys: only their own) | TB1, TB2 |
| DF6 | Outbox -> delivery -> receiver | full event JSON, HMAC signature | TB3, TB5 |
| DF7 | `GET /metrics` | counters, outbox and delivery gauges | TB7 |
| DF8 | `/admin/` login and pages | staff password, session cookie | TB1, TB6 |

## 4. Abuse cases (STRIDE)

Status: **Mitigated** (a control existed before the review and is tested), **Fixed F-nn**
(gap found in this review and closed), **Accepted** (residual risk, reason in section 5).

### Spoofing

| # | Abuse case | Control | Status |
|---|---|---|---|
| S1 | Credential stuffing or password guessing against one account from many addresses, below the per-IP throttle | Failed logins counted per account (10 per 15 min) and per address (50), for the API and the admin form | Fixed F-02 |
| S2 | Password guessing through the Django admin login form, which had no rate limit | Same backend and limits as the API | Fixed F-02 |
| S3 | Forging a JWT by brute-forcing a weak HS256 key | Key must be at least 32 characters or the service does not start; `make env` generates 64 | Fixed F-05 |
| S4 | Replaying a token minted for another service that shares the key | Tokens carry and require `aud` | Fixed F-07 |
| S5 | `alg: none` or algorithm confusion | Only HS256 accepted; tampered and unsigned tokens rejected (`test_tampered_and_unsigned_tokens_are_rejected`) | Mitigated |
| S6 | Using a refresh token as an access token | Token type checked (`test_refresh_tokens_cannot_be_used_as_access_tokens`) | Mitigated |
| S7 | Stolen refresh token kept alive forever by rotating it | Absolute session limit (7 days) on top of single-use rotation | Fixed F-08 |
| S8 | Guessing or enumerating API keys | 256-bit secrets, constant-time compare, one generic error for every failure | Mitigated |
| S9 | A producer claims to be another producer | Producer taken from the credential, never from the body (`test_producer_identity_cannot_be_spoofed`) | Mitigated |
| S10 | Forged webhook alerts sent to a receiver | HMAC-SHA256 with timestamp; receivers reject old timestamps | Mitigated |
| S11 | Account takeover without a second factor | No MFA in the API | Accepted R1 |

### Tampering

| # | Abuse case | Control | Status |
|---|---|---|---|
| T1 | Changing or deleting audit events through the API | No mutation endpoints (`test_the_api_offers_no_way_to_change_events`) | Mitigated |
| T2 | A compromised app process deletes events with SQL | Trigger blocks `UPDATE`/`DELETE`/`TRUNCATE`; runtime role lost those privileges | Mitigated |
| T3 | A database superuser or schema owner rewrites history | No cryptographic chaining or external anchoring | Accepted R4 |
| T4 | Privilege escalation by granting roles one does not hold | Escalation guard: only permissions the actor holds; no self-assignment; only superusers manage superusers | Mitigated |
| T5 | Mass assignment (`is_superuser`, `is_staff`) | Strict input serializers reject unknown fields (`test_privileged_fields_cannot_be_mass_assigned`) | Mitigated |
| T6 | Bit-flipping a stored webhook secret ciphertext | Fernet authenticates ciphertexts (HMAC-SHA256) | Mitigated |

### Repudiation

| # | Abuse case | Control | Status |
|---|---|---|---|
| R1 | A user denies logging in, or an attacker's failed attempts leave no trace | `auth.login.succeeded`, `auth.login.failed` and `auth.login.locked` audit events | Fixed F-03 |
| R2 | An admin denies an IAM change made from an unusual address | Sentinel's own events record the client address and user agent (proxy-aware) | Fixed F-04 |
| R3 | Change made but its audit record lost | Change and audit event committed in one transaction (`test_rejected_changes_leave_no_audit_record`) | Mitigated |

### Information disclosure

| # | Abuse case | Control | Status |
|---|---|---|---|
| I1 | A user holding `webhooks:manage` but not `audit:read` creates or redirects a webhook to their own server and receives every WARN/CRITICAL event | Creating or changing an endpoint requires `audit:read` too | Fixed F-01 |
| I2 | API key reads events produced by other service accounts | Queries scoped to the key's own producer | Mitigated |
| I3 | Secrets in logs (passwords, tokens, keys, signatures) | Key- and value-based redaction; query strings never logged | Mitigated |
| I4 | Credentials stored in audit metadata | Metadata validator rejects credential-like keys and values | Mitigated |
| I5 | Stack traces or SQL in error responses | Problem-details handler returns generic 500s; readiness hides dependency errors | Mitigated |
| I6 | User enumeration through login responses | Same message and status for unknown user, wrong password, inactive account and rate limit | Mitigated |
| I7 | Metrics reveal internals | Bearer token required; endpoint disabled without a token | Mitigated |
| I8 | Webhook delivery to a receiver over a hijacked DNS answer | TLS verification with SNI to the original host name | Mitigated |
| I9 | Logout does not kill the access token (stateless JWT) | Access tokens live 15 minutes | Accepted R2 |

### Denial of service

| # | Abuse case | Control | Status |
|---|---|---|---|
| D1 | Huge request bodies | Content-Length checked before parsing (2.5 MiB) | Mitigated |
| D2 | Expensive audit queries | Bounded time window (90 days), page size cap, statement timeout, indexes that end in the sort key | Mitigated |
| D3 | Ingestion floods | Per-scope throttles, bulk size cap, metadata size, depth and key limits | Mitigated |
| D4 | Locking a victim out by failing their login on purpose | The limit is a window, not an account state: it expires after 15 minutes and is not revealed | Accepted R3 |
| D5 | Slow webhook receivers tie up workers | Connect and read timeouts, bounded retries with backoff, response body never read | Mitigated |

### Elevation of privilege

| # | Abuse case | Control | Status |
|---|---|---|---|
| E1 | SSRF through webhook URLs to cloud metadata or internal services | Every resolved address must be public; pinned connection; no redirects; re-checked before each delivery | Mitigated |
| E2 | SSRF through IPv6 forms that reach IPv4 internals (NAT64 `64:ff9b::a9fe:a9fe`, 6to4, IPv4-compatible), Teredo or site-local `fec0::/10` | Explicit rules independent of the Python version | Fixed F-06 |
| E3 | Service account key used on human endpoints | Credential types never unlock each other's endpoints (`test_api_keys_and_jwts_do_not_unlock_each_others_endpoints`) | Mitigated |
| E4 | A deactivated user keeps using tokens | Refresh tokens blacklisted, access tokens rejected for inactive users | Mitigated |
| E5 | Spoofed `X-Forwarded-For` bypasses per-IP limits | Header ignored unless `API_TRUSTED_PROXY_COUNT` is set; then only the trusted hop is used | Mitigated |

## 5. Accepted risks

| ID | Risk | Why it is accepted | What would change the decision |
|---|---|---|---|
| R1 | No multi-factor authentication for human users | Sentinel is a headless service. Production deployments are expected to put human access behind an SSO identity provider that enforces MFA; the local password login is for bootstrap and service operation. | A deployment that exposes password login to end users directly. |
| R2 | An access token stays valid for up to 15 minutes after logout | Stateless tokens are what let every request avoid a session lookup. Refresh tokens are revoked at once; deactivation and password changes revoke access tokens at once too. | A requirement for instant logout, met with a per-user "valid after" timestamp checked on every request. |
| R3 | An attacker can delay a victim's login for one window | Every brute-force limit on an account can be triggered by a third party. The window is short, it is not disclosed, and other accounts are unaffected; `auth.login.locked` alerts the security team. | Targeted lockout abuse in practice; then add per-device trust or CAPTCHA at the edge. |
| R4 | A database superuser can rewrite audit history | The trigger and privilege split stop application bugs and stolen app credentials, not the database administrator. Tamper evidence needs hash chaining plus an external anchor. | Compliance that requires tamper evidence against administrators. |
| R5 | Webhook destinations are any public HTTPS URL, not an allowlist | Receivers are configured by authorized users at runtime; the SSRF rules and the egress network policy limit where requests can go. | An environment with a fixed set of receivers: add an egress proxy allowlist. |
| R6 | Login failure counters fail open when Redis is unavailable | Operators must be able to sign in to the admin during a cache outage, and Argon2 keeps each guess expensive. The API login is not affected: its DRF throttle needs the same cache and refuses requests while it is down. | Redis outages long enough to matter. |

## 6. Out of scope

TLS termination and WAF at the edge, the Kubernetes control plane, host hardening, the
security of webhook receivers, and denial-of-service at network level. The companion
repositories cover monitoring and host hardening.
