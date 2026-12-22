"""The verified caller of the current request: how they signed in and whether they are read-only.

``AuthMiddleware`` (server.py) strips every ``x-arcane-cli-mcp-*`` header a client sends and sets its own:
``USER_HEADER`` (the Access email or ``token:<label>``), ``AUTH_HEADER`` (``access`` or ``token``) and, for a
bearer caller in dual mode with ``MCP_AUTH_TOKEN_READONLY=true``, ``READONLY_HEADER``. ``server.as_caller``
copies them into the context variables below for the duration of a tool call.

Read-only is decided per request: ``effective_readonly(settings)`` is ``ARCANE_MCP_READONLY`` *or* the
caller's own read-only flag. Every write path asks it instead of reading ``settings.readonly`` directly
(``tests/test_caller.py`` fails if one doesn't). The flag is sticky: once a scope is read-only, an inner scope
can't clear it (see ``Caller.inherit``), so a call that moves to a worker thread or a background task stays
read-only.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from .audit import current_user

INTERNAL_PREFIX = "x-arcane-cli-mcp-"
USER_HEADER = INTERNAL_PREFIX + "user"
AUTH_HEADER = INTERNAL_PREFIX + "auth"
READONLY_HEADER = INTERNAL_PREFIX + "readonly"
TOKEN_USER_PREFIX = "token:"

caller_readonly: ContextVar[bool] = ContextVar("arcane_mcp_caller_readonly", default=False)
caller_auth: ContextVar[str | None] = ContextVar("arcane_mcp_caller_auth", default=None)


@dataclass(frozen=True)
class Caller:
    user: str | None = None
    auth: str | None = None  # "access", "token" or None (no auth / pure bearer mode / stdio)
    readonly: bool = False

    @classmethod
    def from_headers(cls, headers: Mapping[str, Any] | None) -> Caller:
        headers = headers or {}
        return cls(user=headers.get(USER_HEADER) or None, auth=headers.get(AUTH_HEADER) or None,
                   readonly=headers.get(READONLY_HEADER) == "1")

    def inherit(self) -> Caller:
        """This caller, kept read-only and on the same sign-in method if the enclosing scope already was."""
        return Caller(self.user, self.auth or caller_auth.get(), self.readonly or caller_readonly.get())

    @property
    def is_token(self) -> bool:
        return self.auth == "token"


def current() -> Caller:
    return Caller(current_user.get(), caller_auth.get(), caller_readonly.get())


@contextlib.contextmanager
def bound(caller: Caller) -> Iterator[Caller]:
    """Attach ``caller`` (made sticky with ``inherit``) to everything run inside the block."""
    caller = caller.inherit()
    tokens = (current_user.set(caller.user), caller_auth.set(caller.auth), caller_readonly.set(caller.readonly))
    try:
        yield caller
    finally:
        current_user.reset(tokens[0])
        caller_auth.reset(tokens[1])
        caller_readonly.reset(tokens[2])


def effective_readonly(settings: Any) -> bool:
    """True when this server (``ARCANE_MCP_READONLY``) or the current caller (``MCP_AUTH_TOKEN_READONLY``)
    is read-only. The single place write paths decide read-only mode."""
    return bool(settings.readonly) or caller_readonly.get()


def readonly_cause(settings: Any) -> str:
    """The setting that made this call read-only, for refusal messages."""
    if settings.readonly:
        return "ARCANE_MCP_READONLY=true"
    return "MCP_AUTH_TOKEN_READONLY=true for token callers"
