"""JWT serializers: exact password check and an absolute maximum session lifetime.

Refresh tokens rotate: each refresh returns a new refresh token valid for another
``JWT_REFRESH_TOKEN_LIFETIME_HOURS``. Without a further limit, a client that keeps
refreshing (or an attacker holding a stolen token chain) would never have to log in
again. Each login therefore stamps an ``auth_time`` claim (seconds since the epoch),
rotation copies it into every later token, and a refresh is refused once
``JWT_SESSION_MAX_LIFETIME_HOURS`` have passed since that login.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from django.conf import settings
from django.utils import timezone
from rest_framework_simplejwt.exceptions import InvalidToken
from rest_framework_simplejwt.serializers import (
    PasswordField,
    TokenObtainPairSerializer,
    TokenRefreshSerializer,
)
from rest_framework_simplejwt.tokens import RefreshToken, Token

AUTH_TIME_CLAIM = "auth_time"


class SessionTokenObtainPairSerializer(TokenObtainPairSerializer):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # SimpleJWT's password field strips surrounding whitespace, but passwords are set
        # without stripping: a password that starts or ends with a space could never log
        # in. Verify the password exactly as typed (ASVS 6.2.8).
        self.fields["password"] = PasswordField(trim_whitespace=False)

    @classmethod
    def get_token(cls, user: Any) -> Token:
        token = super().get_token(user)
        token[AUTH_TIME_CLAIM] = int(timezone.now().timestamp())
        return token


class SessionTokenRefreshSerializer(TokenRefreshSerializer):
    def validate(self, attrs: dict[str, Any]) -> dict[str, str]:
        refresh = RefreshToken(attrs["refresh"])  # signature, expiry and blacklist checks
        auth_time = refresh.payload.get(AUTH_TIME_CLAIM)
        max_lifetime = timedelta(hours=settings.JWT_SESSION_MAX_LIFETIME_HOURS)
        if (
            not isinstance(auth_time, int)
            or timezone.now().timestamp() - auth_time > max_lifetime.total_seconds()
        ):
            # Also covers tokens issued before this claim existed: one extra login.
            raise InvalidToken("The session has reached its maximum lifetime; log in again.")
        return super().validate(attrs)
