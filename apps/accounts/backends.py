"""Password authentication with brute-force limits and an audit trail.

Every password check in Sentinel goes through Django's ``authenticate()``: the JWT
login endpoint (SimpleJWT) and the Django admin login form. This backend wraps
``ModelBackend`` so both paths share the same protections:

* **Failure limits.** Failed attempts are counted per account (normalized email) and
  per client address in a fixed window. Once a counter reaches its limit, further
  attempts fail without checking the password until the window ends. The per-IP
  throttle on the API cannot stop a distributed attack on one account, and the admin
  form had no limit at all. The caller sees the same generic failure as for a wrong
  password, so the limit reveals neither the lock nor whether the account exists.
  A lock is a rate limit, not an account state: it expires on its own, which keeps an
  attacker from locking a victim out for longer than one window.
* **Audit trail.** Successful logins are recorded as ``auth.login.succeeded`` and
  failures on an existing account as ``auth.login.failed`` (actor left empty, because
  the account owner did not necessarily act). Reaching a limit on an account records
  ``auth.login.locked`` at WARN, which also triggers webhook alerts. Failures for
  unknown addresses are logged but not stored, since an audit event needs an account
  as its producer; their email is never logged.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any

from django.conf import settings
from django.contrib.auth.backends import ModelBackend
from django.core.cache import cache
from django.http import HttpRequest

from apps.accounts.models import User, normalize_email_address
from apps.audit_logs import services as audit
from apps.audit_logs.models import Severity
from config.request_context import current_client

logger = logging.getLogger("sentinel.auth")

_ACCOUNT_KEY = "login-failures:account:{}"
_IP_KEY = "login-failures:ip:{}"


def _account_key(email: str) -> str:
    # Hashed so the cache never holds email addresses typed by strangers.
    digest = hashlib.sha256(normalize_email_address(email).encode()).hexdigest()
    return _ACCOUNT_KEY.format(digest)


def _ip_key(ip_address: str | None) -> str | None:
    return _IP_KEY.format(ip_address) if ip_address else None


def _failures(key: str | None) -> int:
    if key is None:
        return 0
    try:
        return int(cache.get(key, 0))
    except Exception:  # the limit is defence in depth; Redis loss must not block logins
        logger.warning("Login failure counter unavailable", exc_info=True)
        return 0


def _count_failure(key: str | None) -> int:
    if key is None:
        return 0
    window: int = settings.LOGIN_FAILURE_WINDOW_SECONDS
    try:
        cache.add(key, 0, timeout=window)  # the window starts at the first failure
        return int(cache.incr(key))
    except Exception:
        logger.warning("Login failure counter unavailable", exc_info=True)
        return 0


def login_blocked(email: str, ip_address: str | None) -> bool:
    return (
        _failures(_account_key(email)) >= settings.LOGIN_FAILURE_LIMIT_PER_ACCOUNT
        or _failures(_ip_key(ip_address)) >= settings.LOGIN_FAILURE_LIMIT_PER_IP
    )


class AuditedModelBackend(ModelBackend):
    def authenticate(
        self,
        request: HttpRequest | None,
        username: str | None = None,
        password: str | None = None,
        **kwargs: Any,
    ) -> User | None:
        email = username if username is not None else kwargs.get(User.USERNAME_FIELD)
        if not email or password is None:
            return None
        client = current_client()
        ip_address = client.ip_address if client else None
        account = User.objects.filter(email=normalize_email_address(email)).first()

        if login_blocked(email, ip_address):
            self._failed(account, ip_address, reason="rate_limited")
            return None

        user = super().authenticate(request, username=email, password=password, **kwargs)
        if not isinstance(user, User):
            reason = "inactive_account" if account and not account.is_active else "bad_credentials"
            failures = _count_failure(_account_key(email))
            _count_failure(_ip_key(ip_address))
            self._failed(account, ip_address, reason=reason)
            if account is not None and failures == settings.LOGIN_FAILURE_LIMIT_PER_ACCOUNT:
                audit.record_internal_event(
                    actor=account,
                    action="auth.login.locked",
                    resource_type="iam.user",
                    resource_id=str(account.pk),
                    severity=Severity.WARN,
                    metadata={
                        "failures": failures,
                        "window_seconds": settings.LOGIN_FAILURE_WINDOW_SECONDS,
                    },
                    actor_verified=False,
                )
            return None

        audit.record_internal_event(
            actor=user,
            action="auth.login.succeeded",
            resource_type="iam.user",
            resource_id=str(user.pk),
            severity=Severity.INFO,
        )
        return user

    @staticmethod
    def _failed(account: User | None, ip_address: str | None, *, reason: str) -> None:
        logger.info(
            "Login failed",
            extra={
                "reason": reason,
                "target_user_id": str(account.pk) if account else None,
                "client_ip": ip_address,
            },
        )
        if account is not None:
            audit.record_internal_event(
                actor=account,
                action="auth.login.failed",
                resource_type="iam.user",
                resource_id=str(account.pk),
                severity=Severity.INFO,
                metadata={"reason": reason},
                actor_verified=False,
            )
