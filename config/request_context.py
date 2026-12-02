"""Who is calling: the client address and user agent of the current request.

``RequestContextMiddleware`` stores them in a context variable so code far from the
view (the audit trail of IAM changes, the login guard) can record where an action
came from without passing the request through every service function.
"""

from __future__ import annotations

import ipaddress
from contextvars import ContextVar
from dataclasses import dataclass

from django.conf import settings
from django.http import HttpRequest

MAX_USER_AGENT_LENGTH = 512  # AuditEvent.user_agent


@dataclass(frozen=True, slots=True)
class ClientInfo:
    ip_address: str | None
    user_agent: str


client_info_var: ContextVar[ClientInfo | None] = ContextVar("sentinel_client_info", default=None)


def client_ip(request: HttpRequest) -> str | None:
    """The caller's address, using the same proxy rule as DRF throttling.

    With ``API_TRUSTED_PROXY_COUNT`` = 0 (the default) this is ``REMOTE_ADDR``. With N
    trusted proxies it is the address the outermost trusted proxy saw, i.e. the N-th
    entry from the right of ``X-Forwarded-For``; entries further left are
    client-controlled and ignored. Anything that is not an IP address gives ``None``.
    """
    num_proxies = settings.REST_FRAMEWORK.get("NUM_PROXIES")
    candidate = request.META.get("REMOTE_ADDR")
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if isinstance(num_proxies, int) and num_proxies > 0 and forwarded:
        hops = [hop.strip() for hop in forwarded.split(",")]
        candidate = hops[-min(num_proxies, len(hops))]
    try:
        return str(ipaddress.ip_address(candidate or ""))
    except ValueError:
        return None


def client_info_from_request(request: HttpRequest) -> ClientInfo:
    return ClientInfo(
        ip_address=client_ip(request),
        user_agent=request.headers.get("User-Agent", "")[:MAX_USER_AGENT_LENGTH],
    )


def current_client() -> ClientInfo | None:
    """Client of the request being served, or ``None`` outside a request (Celery, CLI)."""
    return client_info_var.get()
