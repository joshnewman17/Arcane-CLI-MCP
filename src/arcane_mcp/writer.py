"""The server's only non-GET calls to the Arcane REST API, limited to an explicit allowlist.

``ApiClient`` (and ``arcane_api_get``) stays GET-only. The patch tools need four
writes (patching.py says why they don't use arcane-cli); a global secret's value may not go on arcane-cli's command
line, where other processes could see it, so the one-time page (globalsecret.py) needs two more. Nothing else may be
sent:

=========  =======================================================  ===================  =====================
Method     Path (v3 spelling; v2 uses /api/environments/{id})      Query                Body
=========  =======================================================  ===================  =====================
POST       /api/agents/{env}/images/{sha256:<64 hex>}/patch         none                 ``{"scanId": <id>}``
POST       /api/agents/{env}/updater/patches/{deploymentId}         ``action`` only      none
PATCH      /api/agents/{env}/settings                               none                 patching keys only
PATCH      /api/agents/{env}/jobs/schedules                         none                 the auto-patch cron
POST       /api/variables                                           none                 one new secret
PATCH      /api/variables/{id}                                      none                 value, ``isSecret: true``
=========  =======================================================  ===================  =====================

Every request is checked against ``ALLOWLIST`` (method, routed path, query keys and values, body keys) right
before it is sent; anything else raises ``WriteRefused`` and is audited as rejected. Writes are refused in
read-only mode (``caller.effective_readonly``, so a read-only bearer caller can't write either), and each one is
audited with the caller. The HTTP client is ``ApiClient``'s: same instance, API key, TLS settings and no redirects.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from . import patching
from .api import ApiClient
from .caller import effective_readonly, readonly_cause

ENV_SEGMENT = r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}"
IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
DEPLOYMENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
DECIDE_TIMEOUT_S = 300  # Arcane's UI waits as long: approve/rollback recreate containers before answering


class WriteRefused(ValueError):
    """A write this server doesn't send. Nothing reached Arcane."""


def _no_body(body: Any) -> bool:
    return body is None


def _patch_body(body: Any) -> bool:
    return (isinstance(body, dict) and set(body) <= {"scanId"}
            and all(isinstance(v, str) and IMAGE_ID.match(v) for v in body.values()))


def _settings_body(body: Any) -> bool:
    return (isinstance(body, dict) and bool(body) and set(body) <= patching.SETTING_KEYS - {patching.SCHEDULE_KEY}
            and all(isinstance(v, str) and len(v) <= 4096 for v in body.values()))


def _schedule_body(body: Any) -> bool:
    return (isinstance(body, dict) and set(body) == {patching.SCHEDULE_KEY}
            and isinstance(body[patching.SCHEDULE_KEY], str) and 0 < len(body[patching.SCHEDULE_KEY]) <= 256)


def _secret_value(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 4096 and not any(c in value for c in "\r\n\x00")


def _new_secret_body(body: Any) -> bool:
    if not isinstance(body, dict) or set(body) != {"key", "value", "isSecret", "allEnvironments", "environmentIds"}:
        return False
    agents = body["environmentIds"]
    return (body["isSecret"] is True and _secret_value(body["value"])
            and isinstance(body["key"], str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", body["key"]) is not None
            and isinstance(agents, list) and all(isinstance(a, str) and re.fullmatch(ENV_SEGMENT, a) for a in agents)
            and body["allEnvironments"] is (not agents))


def _replace_secret_body(body: Any) -> bool:
    return (isinstance(body, dict) and set(body) == {"value", "isSecret"} and body["isSecret"] is True
            and _secret_value(body["value"]))


@dataclass(frozen=True)
class Allowed:
    name: str
    method: str
    path: re.Pattern[str]
    query: dict[str, frozenset[str]]  # allowed query keys -> allowed values
    body: Callable[[Any], bool]


_PREFIX = rf"^/api/(?:agents|environments)/(?P<env>{ENV_SEGMENT})"
ALLOWLIST: tuple[Allowed, ...] = (
    Allowed("patch_image", "POST", re.compile(_PREFIX + r"/images/(?P<image>sha256:[0-9a-f]{64})/patch$"), {},
            _patch_body),
    Allowed("decide_deployment", "POST",
            re.compile(_PREFIX + r"/updater/patches/(?P<deployment>[A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$"),
            {"action": frozenset(patching.DEPLOYMENT_ACTIONS)}, _no_body),
    Allowed("patch_settings", "PATCH", re.compile(_PREFIX + r"/settings$"), {}, _settings_body),
    Allowed("patch_schedule", "PATCH", re.compile(_PREFIX + r"/jobs/schedules$"), {}, _schedule_body),
    Allowed("create_secret", "POST", re.compile(r"^/api/variables$"), {}, _new_secret_body),
    Allowed("replace_secret", "PATCH", re.compile(rf"^/api/variables/(?!(?:sync|providers)$){ENV_SEGMENT}$"), {},
            _replace_secret_body),
)


def check(method: str, path: str, query: dict[str, str] | None, body: Any) -> Allowed:
    """The allowlist entry this request matches, or ``WriteRefused``. Pure: used before every send and in tests."""
    query = query or {}
    if not isinstance(path, str) or any(ord(c) < 0x21 for c in path) or "%" in path or ".." in path:
        raise WriteRefused("path has characters this server never sends")
    for entry in ALLOWLIST:
        if entry.method != method or not entry.path.match(path):
            continue
        for key, value in query.items():
            if key not in entry.query or value not in entry.query[key]:
                raise WriteRefused(f"{entry.name}: query parameter {key!r} is not allowed")
        if set(entry.query) - set(query):
            raise WriteRefused(f"{entry.name}: query parameter(s) {sorted(set(entry.query) - set(query))} required")
        if not entry.body(body):
            raise WriteRefused(f"{entry.name}: body is not allowed")
        return entry
    raise WriteRefused(f"{method} {path} is not one of the writes this server sends")


class ArcaneWriter:
    def __init__(self, api: ApiClient) -> None:
        self.api = api
        self.settings = api.settings
        self.audit = api.audit
        self.redactor = api.redactor

    def send(self, tool: str, method: str, path: str, query: dict[str, str] | None = None, body: Any = None,
             timeout: float | None = None) -> dict[str, Any]:
        """Send one allowlisted write. ``{ok, status, data?, error?}``; never raises for HTTP errors."""
        started = time.monotonic()
        record: dict[str, Any] = {"tool": tool, "method": method, "path": path}
        if query:
            record["query"] = dict(query)
        if isinstance(body, dict):
            record["keys"] = sorted(body)
        if effective_readonly(self.settings):
            self.audit.record(**record, outcome="rejected", reason="read-only")
            raise WriteRefused(f"This server is read-only ({readonly_cause(self.settings)}).")
        try:
            check(method, path, query, body)
            routed = self.api._route(path)
            check(method, routed, query, body)  # the path actually sent must match too
        except WriteRefused as exc:
            self.audit.record(**record, outcome="rejected", reason=str(exc))
            raise
        record["path"] = routed
        try:
            resp = self.api._client.request(
                method, routed, params=query or None,
                content=json.dumps(body).encode() if body is not None else None,
                headers={"Content-Type": "application/json"} if body is not None else None,
                timeout=httpx.Timeout(timeout or self.settings.default_timeout_s, connect=10),
            )
        except httpx.HTTPError as exc:
            msg = self.redactor.text(f"{type(exc).__name__}: {exc}")
            self.audit.record(**record, outcome="error", reason=msg,
                              duration_ms=int((time.monotonic() - started) * 1000))
            return {"ok": False, "error": f"Request failed: {msg}"}
        self.audit.record(**record, status=resp.status_code, outcome="ok" if resp.is_success else "error",
                          duration_ms=int((time.monotonic() - started) * 1000))
        out: dict[str, Any] = {"ok": resp.is_success, "status": resp.status_code}
        try:
            parsed = self.redactor.obj(resp.json())
        except ValueError:
            parsed = None
        if resp.is_success:
            out["data"] = parsed.get("data", parsed) if isinstance(parsed, dict) else parsed
        else:
            detail = parsed.get("detail") or parsed.get("message") or parsed.get("error") \
                if isinstance(parsed, dict) else None
            out["error"] = patching.clip(str(detail)) if detail else f"Arcane answered HTTP {resp.status_code}"
        return out

    # -- the allowlisted writes ---------------------------------------------------------------------------------

    def patch_image(self, env: str, image_id: str) -> dict[str, Any]:
        """Start patching one scanned image from its scan (what Arcane's Security > Patches table does)."""
        if not IMAGE_ID.match(image_id or ""):
            raise WriteRefused("image id must be sha256:<64 hex>")
        return self.send("arcane_patch_image", "POST", f"/api/environments/{env}/images/{image_id}/patch",
                         body={"scanId": image_id})

    def decide_deployment(self, env: str, deployment_id: str, action: str) -> dict[str, Any]:
        if not DEPLOYMENT_ID.match(deployment_id or ""):
            raise WriteRefused("deployment id has characters Arcane never uses")
        return self.send("arcane_patch_deployment", "POST", f"/api/environments/{env}/updater/patches/{deployment_id}",
                         query={"action": action}, timeout=DECIDE_TIMEOUT_S)

    def patch_settings(self, env: str, values: dict[str, str]) -> dict[str, Any]:
        return self.send("arcane_patch_settings", "PATCH", f"/api/environments/{env}/settings", body=dict(values))

    def patch_schedule(self, env: str, cron: str) -> dict[str, Any]:
        """When the auto-patch job runs. Arcane 3.5 only takes job schedules here, not with the other settings."""
        return self.send("arcane_patch_settings", "PATCH", f"/api/environments/{env}/jobs/schedules",
                         body={patching.SCHEDULE_KEY: cron})

    def create_secret(self, name: str, value: str, agents: tuple[str, ...]) -> dict[str, Any]:
        """A new global secret, for ``agents`` or (none given) every agent. Callers must not pass on ``error``: it is
        Arcane's own text, which could repeat the value."""
        return self.send("arcane_global_secret", "POST", "/api/variables", body={
            "key": name, "value": value, "isSecret": True, "allEnvironments": not agents,
            "environmentIds": list(agents)})

    def replace_secret(self, variable_id: str, value: str) -> dict[str, Any]:
        """A new value for an existing global variable, kept as (or turned into) a secret. Same note on ``error``."""
        return self.send("arcane_global_secret", "PATCH", f"/api/variables/{variable_id}",
                         body={"value": value, "isSecret": True})
