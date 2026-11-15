"""Arcane v2 / v3 compatibility: pick the right ``arcane-cli`` for the server it talks to.

Arcane v3 renamed the API surface (``/api/environments/...`` became ``/api/agents/...``, with no
fallback), and ``arcane-cli`` followed: ``environments`` became ``agents`` and the global ``--env``
flag became ``--agent`` (which, left out, now means *every* agent). A CLI of one major version
therefore cannot drive a server of the other, so the server's major version decides everything:

* which binary to run (``ARCANE_CLI_PATH_V2`` / ``ARCANE_CLI_PATH_V3``, or the legacy single
  ``ARCANE_CLI_PATH`` when its own ``--version`` says which major it is),
* the environment flag and command group (``Generation``),
* the ``/api/<segment>/{id}/...`` prefix the read-only API client uses.

The server's version comes from the public ``GET /api/version`` (the same route in v2 and v3). A
build whose version is not semver (``next``, ``dev``) falls back to probing the one route that
differs: ``/api/app/version`` (v3) against ``/api/app-version`` (v2).
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

import httpx

from . import policy
from .config import Settings

log = logging.getLogger("arcane_mcp")

SUCCESS_TTL_S = 300  # re-check the server now and then: it can be upgraded while we run
FAILURE_TTL_S = 30
_VERSION = re.compile(r"v?(\d+)\.\d+")
_CLI_VERSION = re.compile(r"version[:\s]+v?(\d+)\.\d+", re.I)


@dataclass(frozen=True)
class Generation:
    """The per-major differences in how the CLI and the API name things."""

    major: int
    env_flag: str  # global flag that selects the environment/agent
    env_group: str  # command group that lists them
    api_segment: str  # /api/<segment>/{id}/...

    def env_args(self, env: str) -> list[str]:
        return [self.env_flag, env]


GEN2 = Generation(2, "--env", "environments", "environments")
GEN3 = Generation(3, "--agent", "agents", "agents")
GENERATIONS: dict[int, Generation] = {2: GEN2, 3: GEN3}
_LATEST = 3


class CompatError(policy.PolicyError):
    """No usable arcane-cli for this server; the message says what to install or set."""


def parse_major(text: Any) -> int | None:
    m = _VERSION.match(str(text or "").strip())
    return int(m.group(1)) if m else None


def generation_for_major(major: int) -> Generation:
    """v1/v2 servers use the v2 surface, v3 and anything newer the v3 one (best effort)."""
    return GEN2 if major <= 2 else GEN3


def _cli_major_from_binary(path: str) -> int | None:
    """The major version a binary reports for ``--version``; None if it can't be run or parsed."""
    try:
        proc = subprocess.run([path, "--version"], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=10, check=False, env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/nonexistent"})
    except (OSError, subprocess.SubprocessError):
        return None
    m = _CLI_VERSION.search((proc.stdout or "") + (proc.stderr or ""))
    return int(m.group(1)) if m else None


@dataclass(frozen=True)
class Resolved:
    generation: Generation
    cli_path: str
    server_version: str | None
    source: str  # "forced", "server", or "assumed" (server unreachable)
    note: str | None = None

    def describe(self) -> dict[str, Any]:
        out: dict[str, Any] = {"generation": f"v{self.generation.major}", "cli_path": self.cli_path,
                               "server_version": self.server_version, "source": self.source}
        if self.note:
            out["note"] = self.note
        return out


class Compat:
    """Resolves (and briefly caches) which generation and binary to use."""

    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None,
                 cli_version: Callable[[str], int | None] | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.settings = settings
        self._transport = transport
        self._cli_version = cli_version or _cli_major_from_binary
        self._clock = clock
        self._lock = threading.Lock()
        self._cached: tuple[float, float, Resolved] | None = None  # (stamp, ttl, value)
        self._cli_majors: dict[str, int | None] = {}

    # -- public ---------------------------------------------------------------

    def resolve(self) -> Resolved:
        with self._lock:
            now = self._clock()
            if self._cached and now - self._cached[0] < self._cached[1]:
                return self._cached[2]
            value, ttl = self._resolve()
            self._cached = (now, ttl, value)
            return value

    def generation(self) -> Generation:
        return self.resolve().generation

    def cli_path(self) -> str:
        return self.resolve().cli_path

    def status(self) -> dict[str, Any]:
        try:
            return {"ok": True, **self.resolve().describe()}
        except CompatError as exc:
            return {"ok": False, "error": str(exc)}

    def translate_args(self, args: list[str]) -> tuple[list[str], str | None]:
        """Rewrite a leading ``environments``/``agents`` to the word this server's CLI uses."""
        if not args or not isinstance(args[0], str):
            return args, None
        gen = self.generation()
        other = {GEN2.env_group: GEN3.env_group, GEN3.env_group: GEN2.env_group}.get(args[0])
        if other and args[0] != gen.env_group:
            return [gen.env_group, *args[1:]], (
                f"This Arcane server is v{gen.major}, where `{args[0]}` is called `{gen.env_group}`; "
                f"ran `{gen.env_group}` instead."
            )
        return args, None

    def api_path(self, path: str) -> str:
        """Rewrite ``/api/environments...`` / ``/api/agents...`` to the segment this server serves."""
        segment = self.generation().api_segment
        for other in (GEN2.api_segment, GEN3.api_segment):
            if other != segment:
                head = f"/api/{other}"
                if path == head or path.startswith(head + "/"):
                    return f"/api/{segment}" + path[len(head):]
        return path

    # -- internals ------------------------------------------------------------

    def _binaries(self, probe_legacy: bool) -> tuple[dict[int, str], str | None]:
        """``({major: path}, path of a binary whose major is unknown)``."""
        s = self.settings
        known: dict[int, str] = {}
        if s.cli_path_v2:
            known[2] = s.cli_path_v2
        if s.cli_path_v3:
            known[3] = s.cli_path_v3
        unknown: str | None = None
        legacy = s.cli_path
        if not probe_legacy:
            # A pinned generation trusts the user: the single ARCANE_CLI_PATH is used as that generation's CLI.
            return known, (legacy or None)
        if legacy and legacy not in known.values():
            if legacy not in self._cli_majors:
                self._cli_majors[legacy] = self._cli_version(legacy)
            major = self._cli_majors[legacy]
            if major in GENERATIONS and major not in known:
                known[major] = legacy
            elif major is None and not known:
                unknown = legacy
        return known, unknown

    def _resolve(self) -> tuple[Resolved, float]:
        s = self.settings
        forced = s.cli_generation in ("2", "3")
        known, unknown = self._binaries(probe_legacy=not forced)
        version: str | None = None
        note: str | None = None
        if forced:
            gen, source, ttl = GENERATIONS[int(s.cli_generation)], "forced", float("inf")
        else:
            major, version = self.probe_server()
            if major is None:
                gen = GENERATIONS[max(known)] if known else GENERATIONS[_LATEST]
                source, ttl = "assumed", FAILURE_TTL_S
                note = (f"Could not read the Arcane server version from {s.arcane_url}/api/version; "
                        f"assuming v{gen.major}. Set ARCANE_CLI_GENERATION=2 or 3 to pin it.")
            else:
                gen, source, ttl = generation_for_major(major), "server", SUCCESS_TTL_S
                if major > _LATEST:
                    note = f"Arcane v{major} is newer than this MCP server supports; using the v{_LATEST} CLI."
        path = known.get(gen.major) or unknown
        if path is None:
            have = ", ".join(f"v{m} ({p})" for m, p in sorted(known.items())) or "none"
            raise CompatError(
                f"The Arcane server is v{gen.major}"
                + (f" ({version})" if version else "")
                + f" but no arcane-cli v{gen.major} is available (found: {have}). Install it and set "
                f"ARCANE_CLI_PATH_V{gen.major}, or use the image that bundles both."
            )
        if source != "forced" and gen.major not in known and unknown:
            note = (note + " " if note else "") + "The CLI binary's own version is unknown."
        return Resolved(gen, path, version, source, note), ttl

    def probe_server(self) -> tuple[int | None, str | None]:
        """``(major, version string)`` of the Arcane server; ``(None, None)`` if unreachable."""
        s = self.settings
        try:
            with httpx.Client(base_url=s.arcane_url, timeout=httpx.Timeout(5, connect=5), verify=s.verify_tls,
                              follow_redirects=False, transport=self._transport,
                              headers={"Accept": "application/json"}) as client:
                data = self._json(client, "/api/version")
                if data is not None:
                    inner = data.get("data") if isinstance(data.get("data"), dict) else data
                    version = str(inner.get("currentVersion") or inner.get("displayVersion") or "") or None
                    major = parse_major(version)
                    if major is not None:
                        return major, version
                # Not semver (a dev or "next" build): the routes themselves tell the generations apart.
                if self._json(client, "/api/app/version") is not None:
                    return 3, version
                if self._json(client, "/api/app-version") is not None:
                    return 2, version
        except httpx.HTTPError as exc:
            log.warning("Arcane version probe failed: %s", type(exc).__name__)
        return None, None

    @staticmethod
    def _json(client: httpx.Client, path: str) -> dict[str, Any] | None:
        try:
            resp = client.get(path)
        except httpx.HTTPError:
            return None
        if resp.status_code != 200:
            return None
        try:
            data = json.loads(resp.text)
        except ValueError:
            return None  # e.g. the web UI's HTML for an unknown route
        return data if isinstance(data, dict) else None
