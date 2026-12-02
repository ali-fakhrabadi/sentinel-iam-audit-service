"""Brute-force limits and the audit trail of password logins (security review F-02, F-03).

Both login paths, the JWT endpoint and the Django admin form, go through
``apps.accounts.backends.AuditedModelBackend``.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

import pytest
import time_machine
from django.test import Client
from django.utils import timezone
from pytest_django import Settings
from rest_framework.test import APIClient

from apps.accounts.models import User
from apps.audit_logs.models import AuditEvent, OutboxMessage
from tests.factories import DEFAULT_PASSWORD

pytestmark = pytest.mark.django_db

TOKEN_URL = "/api/v1/auth/token/"
ADMIN_LOGIN_URL = "/admin/login/"
GENERIC_FAILURE = "No active account found with the given credentials"
MakeUser = Callable[..., User]


@pytest.fixture(autouse=True)
def _small_limits(settings: Settings) -> None:
    settings.LOGIN_FAILURE_LIMIT_PER_ACCOUNT = 3
    settings.LOGIN_FAILURE_LIMIT_PER_IP = 5
    settings.LOGIN_FAILURE_WINDOW_SECONDS = 900


def _login(email: str, password: str, *, ip: str = "198.51.100.7") -> int:
    # A fresh client per attempt and, unless given, one address: the per-IP DRF throttle
    # (10/minute) is not what these tests are about.
    response = APIClient().post(
        TOKEN_URL,
        {"email": email, "password": password},
        format="json",
        REMOTE_ADDR=ip,
        HTTP_USER_AGENT="login-test/1.0",
    )
    if response.status_code == 401:
        assert response.json()["detail"] == GENERIC_FAILURE
    return response.status_code


def test_successful_login_is_audited_with_client_address(make_user: MakeUser) -> None:
    user = make_user(email="grace@example.test")

    assert _login("grace@example.test", DEFAULT_PASSWORD) == 200

    event = AuditEvent.objects.get(action="auth.login.succeeded")
    assert event.producer_user == user
    assert event.actor_id == str(user.pk)
    assert (event.resource_type, event.resource_id) == ("iam.user", str(user.pk))
    assert event.ip_address == "198.51.100.7"
    assert event.user_agent == "login-test/1.0"
    assert event.severity == "INFO"


def test_failed_login_on_an_existing_account_is_audited_without_an_actor(
    make_user: MakeUser,
) -> None:
    user = make_user(email="heidi@example.test")

    assert _login("heidi@example.test", "wrong-password") == 401

    event = AuditEvent.objects.get(action="auth.login.failed")
    assert event.producer_user == user
    assert event.actor_id is None  # the owner did not necessarily act
    assert event.metadata == {"reason": "bad_credentials"}
    assert event.ip_address == "198.51.100.7"
    assert "wrong-password" not in str(event.metadata)


def test_failed_login_of_an_inactive_account_records_the_reason(make_user: MakeUser) -> None:
    make_user(email="ivan@example.test", is_active=False)

    assert _login("ivan@example.test", DEFAULT_PASSWORD) == 401

    assert AuditEvent.objects.get(action="auth.login.failed").metadata == {
        "reason": "inactive_account"
    }


def test_unknown_addresses_are_logged_but_not_stored(
    db: None, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level("INFO", logger="sentinel.auth"):
        assert _login("nobody@example.test", "whatever-password") == 401

    assert not AuditEvent.objects.exists()
    record = next(r for r in caplog.records if r.name == "sentinel.auth")
    assert record.__dict__["reason"] == "bad_credentials"
    assert "nobody@example.test" not in str(record.__dict__)


def test_account_limit_blocks_even_the_right_password_from_other_addresses(
    make_user: MakeUser,
) -> None:
    user = make_user(email="judy@example.test")
    for attempt in range(3):  # a distributed attack: every attempt from a new address
        assert _login("judy@example.test", "wrong-password", ip=f"203.0.113.{attempt}") == 401

    # Same generic answer as a wrong password: the lock is not disclosed.
    assert _login("judy@example.test", DEFAULT_PASSWORD, ip="192.0.2.50") == 401

    locked = AuditEvent.objects.get(action="auth.login.locked")
    assert locked.producer_user == user
    assert locked.severity == "WARN"
    assert locked.metadata == {"failures": 3, "window_seconds": 900}
    assert OutboxMessage.objects.filter(event=locked).exists()  # alerts subscribers
    assert AuditEvent.objects.filter(
        action="auth.login.failed", metadata__reason="rate_limited"
    ).exists()
    assert not AuditEvent.objects.filter(action="auth.login.succeeded").exists()


def test_account_limit_expires_after_the_window(make_user: MakeUser) -> None:
    make_user(email="ken@example.test")
    with time_machine.travel(timezone.now(), tick=False) as clock:
        for _ in range(3):
            _login("ken@example.test", "wrong-password")
        assert _login("ken@example.test", DEFAULT_PASSWORD) == 401

        clock.shift(timedelta(seconds=901))

        assert _login("ken@example.test", DEFAULT_PASSWORD) == 200


def test_address_limit_stops_password_spraying(make_user: MakeUser) -> None:
    make_user(email="liam@example.test")
    for index in range(5):  # one guess each against five different accounts
        assert _login(f"user{index}@example.test", "Spring2026!") == 401

    assert _login("liam@example.test", DEFAULT_PASSWORD) == 401
    assert _login("liam@example.test", DEFAULT_PASSWORD, ip="192.0.2.99") == 200


def test_admin_login_form_has_the_same_limit_and_audit_trail(superuser: User) -> None:
    for _ in range(3):
        response = Client().post(
            ADMIN_LOGIN_URL,
            {"username": superuser.email, "password": "wrong-password", "next": "/admin/"},
            REMOTE_ADDR="203.0.113.9",
        )
        assert response.status_code == 200  # the form is shown again

    client = Client()
    response = client.post(
        ADMIN_LOGIN_URL,
        {"username": superuser.email, "password": "Root-Password-12345", "next": "/admin/"},
        REMOTE_ADDR="192.0.2.10",
    )

    assert response.status_code == 200
    assert "_auth_user_id" not in client.session
    assert AuditEvent.objects.filter(action="auth.login.failed").count() == 4
    assert AuditEvent.objects.filter(action="auth.login.locked").count() == 1


def test_admin_login_success_is_audited(superuser: User) -> None:
    client = Client()

    response = client.post(
        ADMIN_LOGIN_URL,
        {"username": superuser.email, "password": "Root-Password-12345", "next": "/admin/"},
        REMOTE_ADDR="192.0.2.10",
    )

    assert response.status_code == 302
    event = AuditEvent.objects.get(action="auth.login.succeeded")
    assert event.producer_user == superuser
    assert event.ip_address == "192.0.2.10"


def test_counter_outage_does_not_block_logins(
    make_user: MakeUser, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_user(email="mona@example.test")

    class BrokenCache:
        def __getattr__(self, name: str) -> Callable[..., None]:
            def broken(*args: object, **kwargs: object) -> None:
                raise ConnectionError("cache down")

            return broken

    # Only the login guard's counters fail; DRF's own throttle keeps its cache.
    monkeypatch.setattr("apps.accounts.backends.cache", BrokenCache())

    assert _login("mona@example.test", "wrong-password") == 401
    assert _login("mona@example.test", DEFAULT_PASSWORD) == 200
