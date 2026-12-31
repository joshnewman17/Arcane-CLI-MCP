"""Read-only REST client for the Arcane API (GET only)."""

from __future__ import annotations

import json
import re
import time
from typing import Any
from urllib.parse import unquote

import httpx

from . import compact as compact_mod
from .audit import AuditLog, Redactor
from .cli import fit_output, truncate_text
from .compat import Compat, CompatError
from .config import Settings

_SAFE_PATH = re.compile(r"^/api/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")


class ApiPathError(ValueError):
    pass


def validate_path(path: str) -> str:
    if not isinstance(path, str) or not path:
        raise ApiPathError("path is required, e.g. /api/environments")
    if "://" in path or path.startswith("//"):
        raise ApiPathError("path must be relative to the Arcane instance (start with /api/), not a URL")
    if "?" in path or "#" in path:
        raise ApiPathError("put query parameters in `query`, not in `path`")
    decoded = path
    for _ in range(3):  # catch %2e%2e and double-encoding
        decoded = unquote(decoded)
    if "\\" in decoded or any(ord(c) < 0x20 for c in decoded):
        raise ApiPathError("path contains invalid characters")
    if any(seg in {"..", "."} for seg in decoded.split("/")):
        raise ApiPathError("path may not contain '.' or '..' segments")
    if not (path == "/api/" or _SAFE_PATH.match(path)) or not decoded.startswith("/api/"):
        raise ApiPathError("path must start with /api/")
    return path


# Path segments of endpoints that return container logs, files (project/volume/build workspaces, backup
# browsing), downloads, certificates or live sessions. arcane_api_get refuses them: logs go through arcane_logs
# (LOGS_ENABLED / LOGS_EXCLUDE and log redaction), and file contents through arcane_run's confirmation rules.
_PRIVATE_SEGMENTS = frozenset({
    "logs", "workspace", "browse", "download", "mtls", "ws", "terminal", "exec", "pprof", "debug", "diagnostics",
})


def check_public_path(path: str) -> None:
    """Reject paths the arcane_api_get tool must not reach (see ``_PRIVATE_SEGMENTS``). ``path`` is validated."""
    decoded = path
    for _ in range(3):
        decoded = unquote(decoded)
    parts = [seg.split(";", 1)[0].lower() for seg in decoded.split("/") if seg]
    if _is_global_env(parts):
        raise ApiPathError("arcane_api_get can't read an agent's global variables file: it can hold secret values. "
                           "Use arcane_run with `variables list` or `secrets list`.")
    if _is_plugin_route(parts):
        raise ApiPathError("arcane_api_get can't call an Arcane plugin's own pages and routes: they run the plugin's "
                           "code, so a GET there isn't known to be read-only.")
    hit = sorted(set(parts) & _PRIVATE_SEGMENTS)
    if hit:
        hint = " Use arcane_logs for container logs." if "logs" in hit else ""
        raise ApiPathError(
            f"arcane_api_get can't read {'/'.join(hit)} endpoints: they return logs, files or downloads that "
            f"bypass this server's log and file rules.{hint}"
        )


def _is_global_env(segments: list[str]) -> bool:
    """`/api/agents/<id>/templates/variables`: the agent's global variables file. Before Arcane 3.4.2 it held the
    secrets' values too, and an agent can be older than the server."""
    return any(pair == ("templates", "variables") for pair in zip(segments, segments[1:]))


def _is_plugin_route(segments: list[str]) -> bool:
    """`/api/plugins/<id>/...` (Arcane 3.5) is forwarded to the plugin's own HTTP server, and
    `/api/agents/<id>/plugins/<plugin>/...` serves its page and methods. The plugin lists and the store are Arcane's."""
    if segments[:2] == ["api", "plugins"]:
        return len(segments) > 2 and segments[2] != "store"
    return len(segments) > 4 and segments[3] == "plugins"


def validate_query(query: dict[str, Any] | None) -> dict[str, str | list[str]]:
    if query is None:
        return {}
    if not isinstance(query, dict):
        raise ApiPathError("query must be an object of string keys to values")
    out: dict[str, str | list[str]] = {}
    for k, v in query.items():
        if not isinstance(k, str) or not k:
            raise ApiPathError("query keys must be non-empty strings")
        if isinstance(v, list):
            out[k] = [str(x) for x in v]
        elif isinstance(v, bool):
            out[k] = "true" if v else "false"
        elif v is None:
            continue
        else:
            out[k] = str(v)
    return out


class ApiClient:
    def __init__(self, settings: Settings, redactor: Redactor, audit: AuditLog,
                 transport: httpx.BaseTransport | None = None, compat: Compat | None = None) -> None:
        self.settings = settings
        # Arcane v3 serves /api/agents/... where v2 serves /api/environments/...; see compat.py.
        self.compat = compat or Compat(settings)
        self.redactor = redactor
        self.audit = audit
        self._client = httpx.Client(
            base_url=settings.arcane_url,
            headers={"X-Api-Key": settings.arcane_api_key, "Accept": "application/json"},
            timeout=httpx.Timeout(settings.default_timeout_s, connect=10),
            verify=settings.verify_tls,
            follow_redirects=False,
            transport=transport,
        )

    def _route(self, path: str) -> str:
        """``path`` with the environment segment this Arcane server uses (v2 ``environments``, v3 ``agents``)."""
        try:
            return self.compat.api_path(path)
        except CompatError:
            return path  # no CLI to pick for; the request itself will say whether the path exists

    def get(self, path: str, query: dict[str, Any] | None = None, fields: list[str] | None = None,
            compact: bool = True, public: bool = False) -> dict[str, Any]:
        """GET ``path``. ``public=True`` (the arcane_api_get tool) also refuses log, file and download endpoints."""
        started = time.monotonic()
        try:
            validate_path(path)
            if public:
                check_public_path(path)
            path = self._route(path)
            params = validate_query(query)
            if fields is not None and (not isinstance(fields, list) or not all(
                    isinstance(f, str) and f.strip(".") for f in fields)):
                raise ApiPathError("fields must be a list of field names or dotted paths, e.g. ['id', 'state.status']")
        except ApiPathError as exc:
            self.audit.record(tool="arcane_api_get", path=path, outcome="rejected", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        try:
            resp = self._client.get(path, params=params)
        except httpx.HTTPError as exc:
            msg = self.redactor.text(f"{type(exc).__name__}: {exc}")
            self.audit.record(tool="arcane_api_get", path=path, query=params, outcome="error", reason=msg,
                              duration_ms=int((time.monotonic() - started) * 1000))
            return {"ok": False, "error": f"Request failed: {msg}"}

        duration_ms = int((time.monotonic() - started) * 1000)
        self.audit.record(tool="arcane_api_get", path=path, query=params, status=resp.status_code,
                          duration_ms=duration_ms)
        result: dict[str, Any] = {"ok": resp.is_success, "status": resp.status_code}
        if 300 <= resp.status_code < 400:
            result["error"] = "Redirects are not followed."
            return result
        try:
            # Parse first, then redact the structure: regex redaction on raw JSON can break it.
            parsed = compact_mod.cleanup(self.redactor.obj(json.loads(resp.text)))
            if fields:
                parsed = compact_mod.pick_fields(parsed, fields)
            elif compact:
                parsed, compacted = compact_mod.compact_api(path, parsed)
                if compacted:
                    result["compact"] = True
            data, note = fit_output(parsed, self.settings.max_output_chars)
            result["data"] = data
        except json.JSONDecodeError:
            result["raw"], note = truncate_text(self.redactor.text(resp.text), self.settings.max_output_chars)
        if note:
            result["truncated"] = True
            result["truncation_note"] = note
        return result

    def get_private(self, path: str, query: dict[str, Any] | None = None) -> Any:
        """GET a validated path and return the parsed JSON WITHOUT redaction or output truncation.

        For server-side checks only (e.g. which .env placeholders are still unfilled, or resolving a
        container name). Never return the result, or anything derived from its values, to a caller.
        """
        resp = self._client.get(self._route(validate_path(path)), params=validate_query(query))
        resp.raise_for_status()
        return resp.json()

    def stream(self, path: str) -> Any:
        """Open a validated GET as a streaming response (context manager); callers handle errors."""
        return self._client.stream("GET", self._route(validate_path(path)), timeout=httpx.Timeout(
            self.settings.default_timeout_s, connect=10, read=120))

    def close(self) -> None:
        self._client.close()
