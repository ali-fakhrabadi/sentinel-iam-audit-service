"""Client address resolution and its use in the IAM audit trail (security review F-04)."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from django.test import RequestFactory
from pytest_django import Settings
from rest_framework.test import APIClient

from apps.accounts.models import User
from apps.audit_logs.models import AuditEvent
from config.request_context import client_ip, current_client


@pytest.mark.parametrize(
    ("proxies", "remote", "forwarded", "expected"),
    [
        (0, "198.51.100.1", None, "198.51.100.1"),
        (0, "198.51.100.1", "203.0.113.5", "198.51.100.1"),  # header ignored without proxies
        (1, "10.0.0.2", "203.0.113.5", "203.0.113.5"),
        (1, "10.0.0.2", "6.6.6.6, 203.0.113.5", "203.0.113.5"),  # spoofed left entry ignored
        (2, "10.0.0.2", "6.6.6.6, 203.0.113.5, 10.0.0.9", "203.0.113.5"),
        (1, "10.0.0.2", "not-an-ip", None),
        (0, "", None, None),
    ],
)
def test_client_ip_follows_the_trusted_proxy_count(
    settings: Settings,
    proxies: int,
    remote: str,
    forwarded: str | None,
    expected: str | None,
) -> None:
    settings.REST_FRAMEWORK = {**settings.REST_FRAMEWORK, "NUM_PROXIES": proxies}
    request = RequestFactory().get("/")
    request.META["REMOTE_ADDR"] = remote
    if forwarded is not None:
        request.META["HTTP_X_FORWARDED_FOR"] = forwarded

    assert client_ip(request) == expected


@pytest.mark.django_db
def test_iam_changes_record_where_the_request_came_from(
    admin_user: User, make_user: Callable[..., User], client_for: Callable[[User], APIClient]
) -> None:
    target = make_user()

    response = client_for(admin_user).post(
        f"/api/v1/accounts/users/{target.pk}/roles/",
        {"role": "auditor"},
        format="json",
        REMOTE_ADDR="203.0.113.77",
        HTTP_USER_AGENT="admin-console/2.1",
    )

    assert response.status_code == 201
    event = AuditEvent.objects.get(action="iam.role.assigned")
    assert event.ip_address == "203.0.113.77"
    assert event.user_agent == "admin-console/2.1"
    assert current_client() is None  # cleared after the response
