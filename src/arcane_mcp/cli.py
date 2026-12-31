"""Runs ``arcane-cli`` as a subprocess (argument list, never a shell)."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import re
import socket
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any

from .caller import effective_readonly, readonly_cause
from . import compact as compact_mod
from . import policy
from . import tasks as tasks_mod
from .audit import AuditLog, Redactor, redact_argv
from .compat import Compat, CompatError, Generation
from .config import Settings

STDERR_TAIL_CHARS = 2000
ENV_CACHE_TTL_S = 300
ACTIVITIES_DEFAULT_LIMIT = 20
ACTIVITIES_MAX_FETCH = 500
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_ENV_ID = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# Environment names may have spaces ("AWS ARM Micro"); they are resolved to an id before use.
_ENV_NAME = re.compile(r"^[A-Za-z0-9 _.()-]{1,64}$")
_HEX_ID = re.compile(r"^[0-9a-f]{12,64}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HELP_WORD = re.compile(r"^[a-z][a-z0-9-]*$")
CONFIRMATION_MARKER = "confirmation required"
# argv[0] when no arcane-cli fits the server (see compat.py); exec() reports the reason instead of running.
NO_CLI = "<no-arcane-cli>"
SELF_TARGET_MESSAGE = (
    "This would restart the MCP server itself; do it from the Arcane UI or confirm knowing the call will drop. "
    "Nothing was changed. Only with the user's explicit approval, retry with confirm=true and allow_self=true."
)


class UnknownEnv(policy.PolicyError):
    def __init__(self, env: str, known: list[dict[str, Any]]) -> None:
        names = ", ".join(f"{e['name']} ({e['id']})" for e in known)
        super().__init__(f"unknown env_id {env!r}. Known environments: {names}")
        self.known = known


def clean_error(stderr: str) -> str | None:
    """The useful part of arcane-cli's stderr, without the `Error` banner line."""
    lines = [line.strip() for line in strip_ansi(stderr).splitlines()]
    lines = [line for line in lines if line and line.lower().rstrip(":") != "error"]
    text = re.sub(r"^error:\s*", "", " ".join(lines), flags=re.I)
    return text[:500] or None


def strip_ansi(text: str) -> str:
    return _ANSI.sub("", text)


def tail(text: str, n: int = STDERR_TAIL_CHARS) -> str:
    text = strip_ansi(text).strip()
    return text if len(text) <= n else "…" + text[-n:]


def needs_confirmation(stderr: str) -> bool:
    return CONFIRMATION_MARKER in stderr.lower()


def parse_json(stdout: str) -> tuple[bool, Any]:
    text = stdout.strip()
    if not text:
        return True, None
    try:
        return True, json.loads(text)
    except json.JSONDecodeError:
        return False, text


def _size(value: Any) -> int:
    return len(json.dumps(value, default=str, separators=(",", ":")))


def fit_output(data: Any, limit: int) -> tuple[Any, str | None]:
    """Shrink ``data`` to fit in ``limit`` characters of JSON.

    Returns ``(data, note)``; ``note`` is set when something was cut.
    - ``{"data": [...], "pagination": ...}`` (list commands): keep the first items.
    - top-level arrays (progress frames from streaming ops): keep the last items.
    - anything else: return a truncated JSON string.
    """
    if _size(data) <= limit:
        return data, None

    if isinstance(data, dict) and isinstance(data.get("data"), list):
        items = data["data"]
        total = len(items)
        lo, hi = 0, total
        while lo < hi:  # largest prefix that fits
            mid = (lo + hi + 1) // 2
            if _size({**data, "data": items[:mid]}) <= limit:
                lo = mid
            else:
                hi = mid - 1
        if lo > 0:
            return {**data, "data": items[:lo]}, (
                f"Output truncated: showing {lo} of {total} items. "
                "Narrow it with --limit/--start or the command's filter flags (see arcane_cli_help)."
            )

    if isinstance(data, list) and data:
        total = len(data)
        lo, hi = 0, total
        while lo < hi:  # largest suffix that fits
            mid = (lo + hi + 1) // 2
            if _size(data[-mid:]) <= limit:
                lo = mid
            else:
                hi = mid - 1
        if lo > 0:
            return data[-lo:], f"Output truncated: showing the last {lo} of {total} entries."

    text = json.dumps(data, default=str)
    return text[:limit], f"Output truncated to {limit} of {len(text)} characters."


def truncate_text(text: str, limit: int) -> tuple[str, str | None]:
    if len(text) <= limit:
        return text, None
    return text[:limit], f"Output truncated to {limit} of {len(text)} characters."


def _limit(args: list[str]) -> tuple[int | None, list[str]]:
    """Return the ``--limit`` value and ``args`` without it."""
    out, value, i = [], None, 0
    while i < len(args):
        name, _, inline = args[i].partition("=")
        if name == "--limit":
            raw = inline if inline else (args[i + 1] if i + 1 < len(args) else "")
            i += 1 if inline else 2
            value = int(raw) if raw.isdigit() else None
            continue
        out.append(args[i])
        i += 1
    return value, out


def _wants_all(args: list[str]) -> bool:
    """True if ``args`` ask for every item (``--all``/``-a``), which the CLI won't combine with ``--limit``."""
    for tok in args:
        name, sep, value = tok.partition("=")
        if name in {"--all", "-a"} and (not sep or value.lower() not in {"false", "0"}):
            return True
    return False


@dataclass
class CliRunner:
    settings: Settings
    redactor: Redactor
    audit: AuditLog
    compat: Compat | None = None
    _env_cache: tuple[float, list[dict[str, Any]]] | None = field(default=None, init=False, repr=False)
    _env_cache_gen: int = field(default=0, init=False, repr=False)
    _compat_error: str | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.compat is None:
            self.compat = Compat(self.settings)

    @property
    def generation(self) -> Generation:
        """The arcane-cli generation matching the Arcane server (raises CompatError if none is installed)."""
        assert self.compat is not None
        return self.compat.generation()

    def env_args(self, env: str) -> list[str]:
        """``["--env", id]`` for Arcane v2, ``["--agent", id]`` for v3."""
        return self.generation.env_args(env)

    def base_argv(self) -> list[str]:
        assert self.compat is not None
        try:
            path = self.compat.cli_path()
            self._compat_error = None
        except CompatError as exc:
            # Callers build argv without expecting a failure here; exec() turns this into a clear error.
            path, self._compat_error = NO_CLI, str(exc)
        return [path, "--config", str(self.settings.cli_config_path), "--no-color"]

    def subprocess_env(self) -> dict[str, str]:
        # Deliberately minimal: the API key and MCP token never reach the child's environment.
        return {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(self.settings.cli_home),
            "LANG": "C.UTF-8",
            "NO_COLOR": "1",
            "TERM": "dumb",
        }

    def timeout_for(self, path: policy.Path) -> int:
        return self.settings.long_timeout_s if path in policy.LONG_RUNNING else self.settings.default_timeout_s

    def known_envs(self) -> list[dict[str, Any]] | None:
        """``[{id, name}]`` from `environments list`, cached for ENV_CACHE_TTL_S; None if unavailable."""
        now = time.monotonic()
        gen = self.generation
        if self._env_cache and self._env_cache_gen == gen.major and now - self._env_cache[0] < ENV_CACHE_TTL_S:
            return self._env_cache[1]
        code, stdout, _, timed_out = self.exec(self.base_argv() + [gen.env_group, "list", "--all", "--json"], 30)
        parsed, data = parse_json(stdout)
        items = data.get("data") if isinstance(data, dict) else data
        if code != 0 or timed_out or not parsed or not isinstance(items, list):
            return None
        envs = [{"id": str(i["id"]), "name": i.get("name")} for i in items
                if isinstance(i, dict) and i.get("id") is not None]
        if not envs:
            return None
        self._env_cache, self._env_cache_gen = (now, envs), gen.major
        return envs

    def resolve_env(self, env_id: str | None) -> str:
        """Validate ``env_id`` against Arcane's environments, accepting a name as well as an id."""
        if env_id in (None, ""):
            env = self.settings.default_env.strip()
        else:
            env = str(env_id).strip()
            if not _ENV_NAME.match(env):
                raise policy.PolicyError("env_id must be an environment id or name (from arcane_environments)")
            known = self.known_envs()
            if known is not None:
                if any(e["id"] == env for e in known):
                    return env
                by_name = [e for e in known if str(e.get("name") or "").lower() == env.lower()]
                if len(by_name) == 1:
                    return by_name[0]["id"]
                raise UnknownEnv(env, known)
        if not _ENV_ID.match(env):
            raise policy.PolicyError("env_id must be a short identifier (letters, digits, '.', '_' or '-')")
        return env

    # -- self-management guard -------------------------------------------------

    def _lookup(self, args: list[str], env: str) -> dict[str, Any] | None:
        code, stdout, _, _ = self.exec(self.base_argv() + args + self.env_args(env) + ["--json"],
                                       self.settings.default_timeout_s)
        parsed, data = parse_json(stdout)
        if code != 0 or not parsed or not isinstance(data, dict):
            return None
        data = data.get("data", data)
        return data if isinstance(data, dict) else None

    # -- project names ---------------------------------------------------------

    def resolve_project(self, project: str, env: str) -> dict[str, Any]:
        """The project whose ID is ``project`` or whose name is ``project`` (ignoring case). Raises LookupError.

        arcane-cli matches project names by substring: ``projects get mealie`` fails as ambiguous when
        ``mealie-mcp`` also exists, and silently returns ``mealie-mcp`` when no ``mealie`` exists. This only
        ever accepts an exact ID or name, and returns the project as ``projects get <id>`` shows it.
        """
        data, stderr = self._get_project(project, env)
        if data is not None:
            if self._is_exact(data, project):
                return data
            raise LookupError(f"no project is named {project!r} (arcane-cli's closest match is "
                              f"{data.get('name')!r}); use the exact project name or its ID")
        if "multiple" not in stderr.lower():
            raise LookupError(tail(stderr, 300) or f"project {project!r} not found")
        code, stdout, err, _ = self.exec(
            self.base_argv() + ["projects", "list", "--all", *self.env_args(env), "--json"],
            self.settings.default_timeout_s)
        parsed, listed = parse_json(stdout)
        if code != 0 or not parsed:
            raise LookupError(tail(self.redactor.text(err), 300) or "could not list projects")
        items = listed.get("data", listed) if isinstance(listed, dict) else listed
        items = [p for p in items or [] if isinstance(p, dict) and p.get("id")] if isinstance(items, list) else []
        exact = [p for p in items if self._is_exact(p, project)]
        if len(exact) > 1:
            raise LookupError(f"{len(exact)} projects are named {project!r}: use the project ID ("
                              + ", ".join(str(p["id"]) for p in exact) + ")")
        if not exact:
            similar = sorted(str(p.get("name")) for p in items if project.lower() in str(p.get("name", "")).lower())
            raise LookupError(f"no project is named {project!r}"
                              + (f" (similar: {', '.join(similar[:5])})" if similar else ""))
        data, stderr = self._get_project(str(exact[0]["id"]), env)
        if data is None:
            raise LookupError(tail(stderr, 300) or f"project {project!r} not found")
        return data

    def _get_project(self, target: str, env: str) -> tuple[dict[str, Any] | None, str]:
        code, stdout, stderr, _ = self.exec(
            self.base_argv() + ["projects", "get", target, *self.env_args(env), "--json"],
            self.settings.default_timeout_s)
        parsed, data = parse_json(stdout)
        if isinstance(data, dict):
            data = data.get("data", data)
        if code != 0 or not parsed or not isinstance(data, dict) or not data.get("id"):
            return None, self.redactor.text(stderr or "")
        return data, ""

    @staticmethod
    def _is_exact(project: dict[str, Any], wanted: str) -> bool:
        return str(project.get("id")) == wanted or str(project.get("name") or "").lower() == wanted.lower()

    def _is_self_project(self, target: str, env: str) -> bool:
        own = self.settings.self_project
        if not own:
            return False
        if target.lower() == own.lower():
            return True
        # arcane-cli also accepts an ID, or any unique part of a name ("arcane" may mean this server).
        if not (_UUID.match(target) or _HEX_ID.match(target) or target.lower() in own.lower()):
            return False
        found = self._lookup(["projects", "get", target], env)
        return bool(found) and str(found.get("name", "")).lower() == own.lower()

    def _is_self_container(self, target: str, env: str) -> bool:
        s = self.settings
        names = {n.lower() for n in s.self_containers}
        name = target.lstrip("/").lower()
        if name in names or (s.self_project and name.startswith(s.self_project.lower() + "-")):
            return True
        if not _HEX_ID.match(name):
            return False
        # Docker sets the hostname to the container's short id.
        own_id = (os.environ.get("HOSTNAME") or socket.gethostname()).lower()
        if _HEX_ID.match(own_id) and (name.startswith(own_id) or own_id.startswith(name)):
            return True
        found = self._lookup(["containers", "get", target], env)
        if not found:
            return False
        found_names = [str(n).lstrip("/").lower() for n in (found.get("names") or [found.get("name")]) if n]
        labels = found.get("labels") or (found.get("config") or {}).get("labels") or {}
        project = str(labels.get("com.docker.compose.project", "")).lower()
        return bool(set(found_names) & names) or bool(s.self_project and project == s.self_project.lower())

    def self_target(self, decision: policy.PolicyResult, env: str | None) -> str | None:
        """Describe what of the MCP server's own deployment ``decision`` would restart, if anything."""
        s = self.settings
        if env is None or env != (s.self_env or s.default_env):
            return None
        path = decision.command_path
        if path in policy.SELF_MUTATING_ALL:
            return "every container in this environment, including the MCP server"
        if path not in policy.SELF_MUTATING:
            return None
        for target in policy.positionals(decision.args, path):
            if path[0] == "projects" and self._is_self_project(target, env):
                return f"the MCP server's own project ({target})"
            if path[0] == "containers" and self._is_self_container(target, env):
                return f"the MCP server's own container ({target})"
        return None

    def exec(self, argv: list[str], timeout: int, stdin: str | None = None,
             cancellable: bool = True) -> tuple[int | None, str, str, bool]:
        """Run ``argv``. ``stdin`` is text for the command to read; it and ``cancellable=False`` keep the command out
        of reach of ``tasks/cancel`` (a write that must not be cut off halfway)."""
        if argv and argv[0] == NO_CLI:
            return 127, "", self._compat_error or "no arcane-cli is available for this Arcane server", False
        if cancellable and stdin is None and (job := tasks_mod.current_job()) is not None:
            # A background task's command: same result shape, but tasks/cancel can stop it.
            try:
                return tasks_mod.run_cancellable(argv, timeout, self.subprocess_env(), job)
            except FileNotFoundError:
                return 127, "", f"arcane-cli not found at {argv[0]}", False
        try:
            proc = subprocess.run(
                argv,
                **({"stdin": subprocess.DEVNULL} if stdin is None else {"input": stdin}),
                capture_output=True,
                text=True,
                timeout=timeout,
                env=self.subprocess_env(),
                check=False,
            )
            return proc.returncode, proc.stdout or "", proc.stderr or "", False
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return None, out, err, True
        except FileNotFoundError:
            return 127, "", f"arcane-cli not found at {argv[0]}", False

    def _secret_variable_update(self, args: list[str]) -> str | None:
        """Why a `variables update` may not run: its id isn't a plain variable's. Anything unclear is refused.

        `variables list` marks secrets, or (arcane-cli 3.4 and later) leaves them out, so only an id it shows as a
        plain variable passes."""
        blocked = "`variables update` is blocked: "
        target = policy.variable_update_id(args)
        if target is None:
            return blocked + "give exactly one variable id (from `variables list`), then the flags."
        code, stdout, _, _ = self.exec(self.base_argv() + ["variables", "list", "--json"],
                                       self.settings.default_timeout_s)
        parsed, data = parse_json(stdout)
        rows = data.get("data") if parsed and isinstance(data, dict) else data
        if code != 0 or not parsed or not isinstance(rows, list):
            return blocked + "Arcane's variables couldn't be listed, so this server can't tell whether it is a secret."
        row = next((r for r in rows if isinstance(r, dict) and str(r.get("id")) == target), None)
        if row is None or row.get("isSecret"):
            return f"{blocked}{target} is not the id of a plain global variable. {policy.GLOBAL_SECRETS}"
        if policy.names_a_credential(str(row.get("key") or ""), args):
            return f"{blocked}this variable's name says it holds a credential. {policy.GLOBAL_SECRETS}"
        return None

    def display(self, args: list[str]) -> str:
        return self.redactor.text("arcane-cli " + " ".join(redact_argv(args)))

    # -- tools -----------------------------------------------------------------

    def run(self, args: list[str], env_id: str | None = None, confirm: bool = False,
            compact: bool = True, allow_self: bool = False, exclude_types: list[str] | None = None,
            filters: dict[str, Any] | None = None) -> dict[str, Any]:
        started = time.monotonic()
        audit: dict[str, Any] = {"tool": "arcane_run", "argv": list(args) if isinstance(args, list) else args,
                                 "env_id": env_id, "confirm": confirm}
        if allow_self:
            audit["allow_self"] = True
        try:
            assert self.compat is not None
            args, translated = self.compat.translate_args(args) if isinstance(args, list) else (args, None)
            decision = policy.evaluate(args, confirm=confirm, readonly=effective_readonly(self.settings))
            if "(ARCANE_MCP_READONLY=true)" in decision.reason:
                # Name the setting that made this call read-only (the server's, or the caller's token setting).
                decision = dataclasses.replace(decision, reason=decision.reason.replace(
                    "ARCANE_MCP_READONLY=true", readonly_cause(self.settings)))
            if decision.help:
                # Same output as arcane_cli_help (no trailing padding, policy note), without the `--env` noise.
                return {**self.help(list(decision.command_path)), "note": "Answered by arcane_cli_help."}
            env = (self.resolve_env(env_id)
                   if policy.env_scoped(decision.command_path, self.generation.major) else None)
            audit["env_id"] = env
            if exclude_types and decision.command_path != ("activities", "list"):
                raise policy.PolicyError("exclude_types only applies to ['activities', 'list']")
        except UnknownEnv as exc:
            self.audit.record(**audit, outcome="rejected", reason=str(exc), exit_code=None, duration_ms=0)
            return {"ok": False, "error": "unknown env_id", "message": str(exc), "known": exc.known}
        except policy.PolicyError as exc:
            self.audit.record(**audit, outcome="rejected", reason=str(exc), exit_code=None, duration_ms=0)
            return {"ok": False, "error": str(exc)}

        run_args, keep, rest, fetch = decision.args, None, decision.args, 0
        if exclude_types:
            # `--limit N` means N rows in the result, after excluding and folding repeats, so over-fetch.
            requested, rest = _limit(decision.args)
            if not _wants_all(rest):
                keep = requested or ACTIVITIES_DEFAULT_LIMIT
                fetch = min(max(keep * 5, 50), ACTIVITIES_MAX_FETCH)
                run_args = rest + ["--limit", str(fetch)]

        def with_env(a: list[str]) -> list[str]:
            return a + (self.env_args(env) if env is not None else []) + ["--json"] + (["--yes"] if confirm else [])

        cmd_args = with_env(run_args)
        audit["argv"] = cmd_args
        base: dict[str, Any] = {"command": self.display(cmd_args)}
        if translated:
            base["compat_note"] = translated
        if decision.stripped:
            base["stripped_args"] = decision.stripped
            base["note"] = (
                "Removed confirmation/output flags from args. "
                "Confirmation is only given through confirm=true; --json is always added."
            )

        if decision.decision is policy.Decision.BLOCK:
            self.audit.record(**audit, outcome="blocked", reason=decision.reason, exit_code=None, duration_ms=0)
            return {**base, "ok": False, "blocked": True, "error": decision.reason}

        if decision.command_path == ("variables", "update"):
            refusal = self._secret_variable_update(decision.args)
            if refusal:
                # The value was meant for a secret, so it stays out of the log and the result.
                hidden = redact_argv(cmd_args, hide_values=True)
                self.audit.record(**{**audit, "argv": hidden}, outcome="blocked", reason=refusal, exit_code=None,
                                  duration_ms=0)
                return {**base, "command": self.display(hidden), "ok": False, "blocked": True, "error": refusal}

        hit = self.self_target(decision, env)
        if hit and not (confirm and allow_self):
            self.audit.record(**audit, outcome="self_target", reason=hit, exit_code=None, duration_ms=0)
            return {**base, "ok": False, "self_target": True, "target": hit, "message": SELF_TARGET_MESSAGE}

        if decision.decision is policy.Decision.NEEDS_CONFIRM:
            self.audit.record(**audit, outcome="needs_confirmation", exit_code=None, duration_ms=0)
            return {
                **base,
                "ok": False,
                "needs_confirmation": True,
                "reason": decision.reason,
                "message": "Nothing was changed. Ask the user to confirm this exact command, "
                           "then call arcane_run again with confirm=true.",
            }

        timeout = self.timeout_for(decision.command_path)
        # Every check above has passed. For a long command in a call the client can poll, this is where
        # it becomes a background task (see tasks.py); otherwise background_job does nothing.
        with tasks_mod.background_job(base["command"]) if decision.long_running else contextlib.nullcontext():
            code, stdout, stderr, timed_out = self.exec(self.base_argv() + cmd_args, timeout)
        duration_ms = int((time.monotonic() - started) * 1000)
        stderr = self.redactor.text(stderr)  # stdout is redacted in _shape, after JSON parsing
        result = self._shape(base, code, stdout, stderr, decision.command_path, compact=compact,
                             exclude=exclude_types, keep=keep, filters=filters)
        if (keep is not None and result["ok"] and not timed_out and fetch < ACTIVITIES_MAX_FETCH
                and result.get("_fetched") == fetch and result.get("_rows", keep) < keep):
            # A full page and still too few rows: there is more to look through, so fetch the maximum once.
            cmd_args = with_env(rest + ["--limit", str(ACTIVITIES_MAX_FETCH)])
            audit["argv"] = cmd_args
            base["command"] = self.display(cmd_args)
            code, stdout, stderr, timed_out = self.exec(self.base_argv() + cmd_args, timeout)
            duration_ms = int((time.monotonic() - started) * 1000)
            stderr = self.redactor.text(stderr)
            result = self._shape(base, code, stdout, stderr, decision.command_path, compact=compact,
                                 exclude=exclude_types, keep=keep, filters=filters)
        result.pop("_fetched", None)
        result.pop("_rows", None)
        if timed_out:
            result.update(ok=False, timed_out=True,
                          error=f"Timed out after {timeout}s. The operation may still be running in Arcane; "
                                "check `activities list` before retrying.")
        self.audit.record(**audit, outcome="ok" if result["ok"] else "error", exit_code=code,
                          duration_ms=duration_ms, timeout_s=timeout)
        return result

    def _shape(self, base: dict[str, Any], code: int | None, stdout: str, stderr: str,
               path: policy.Path = (), compact: bool = False, exclude: list[str] | None = None,
               keep: int | None = None, filters: dict[str, Any] | None = None) -> dict[str, Any]:
        limit = self.settings.max_output_chars
        result: dict[str, Any] = {**base, "ok": code == 0, "exit_code": code}
        parsed, data = parse_json(stdout)
        if parsed:
            data = compact_mod.cleanup(self.redactor.obj(data))
            if exclude:
                if isinstance(data, dict) and isinstance(data.get("data"), list):
                    result["_fetched"] = len(data["data"])
                data, result["excluded"] = compact_mod.exclude_types(data, exclude)
            if filters:
                data, matched = compact_mod.apply_filters(path, data, filters)
                if matched is not None:
                    result["filtered"] = matched
                elif any(v not in (None, "") for v in filters.values()):
                    result["filter_note"] = "Filters ignored: this command doesn't return a list."
            if compact:
                data, compacted = compact_mod.compact(path, data)
                if compacted:
                    result["compact"] = True
            if keep is not None and isinstance(data, dict) and isinstance(data.get("data"), list):
                result["_rows"] = len(data["data"])
                data = {**data, "data": data["data"][:keep]}
            data, note = fit_output(data, limit)
            result["data"] = data
        else:
            text = strip_ansi(self.redactor.text(data))
            text = "\n".join(line.rstrip() for line in text.splitlines())
            result["raw_stdout"], note = truncate_text(text, limit)
        if note:
            result["truncated"] = True
            result["truncation_note"] = note
        if stderr.strip():
            result["stderr_tail"] = tail(stderr)
        if code not in (0, None):
            result["error"] = clean_error(stderr) or f"arcane-cli exited with code {code}"
        if code != 0 and needs_confirmation(stderr):
            result["needs_confirmation"] = True
            result["message"] = ("arcane-cli asked for confirmation; nothing was changed. Ask the user, "
                                 "then retry with confirm=true.")
        return result

    def help(self, command: list[str]) -> dict[str, Any]:
        started = time.monotonic()
        try:
            policy.check_tokens(command)
            bad = [c for c in command if not _HELP_WORD.match(c)]
            if bad:
                raise policy.PolicyError(
                    f"not a subcommand: {', '.join(repr(b) for b in bad)}. command must contain only subcommand "
                    "words (lowercase letters, digits, '-'), e.g. ['projects', 'destroy']"
                )
        except policy.PolicyError as exc:
            self.audit.record(tool="arcane_cli_help", argv=command, outcome="rejected", reason=str(exc))
            return {"ok": False, "error": str(exc)}
        code, stdout, stderr, timed_out = self.exec(self.base_argv() + list(command) + ["--help"],
                                                    self.settings.default_timeout_s)
        text = strip_ansi(self.redactor.text(stdout or stderr))
        text = "\n".join(line.rstrip() for line in text.splitlines())
        text, note = truncate_text(text.strip(), self.settings.max_output_chars)
        self.audit.record(tool="arcane_cli_help", argv=command, exit_code=code,
                          duration_ms=int((time.monotonic() - started) * 1000))
        out: dict[str, Any] = {"ok": code == 0 and not timed_out, "help": text}
        if note:
            out["truncation_note"] = note
        path = policy.command_path(list(command))
        if command and tuple(command) not in policy.KNOWN_COMMANDS:
            out["warning"] = (f"`{' '.join(command)}` is not a known arcane-cli command; the help shown is for "
                              f"the nearest parent (`{' '.join(path[:-1] if path == tuple(command[:2]) else path)}`)"
                              " or the top level. Check the subcommand list before using it.")
        blocked =next((r for r in policy.BLOCKED if path[: len(r.prefix)] == r.prefix), None)
        if blocked:
            out["policy"] = f"Note: `{' '.join(path)}` is blocked through MCP: {blocked.reason}"
        return out

    def environments(self) -> dict[str, Any]:
        try:
            group = self.generation.env_group
        except CompatError as exc:
            return {"ok": False, "error": str(exc)}
        result = self.run([group, "list", "--all"], compact=False)
        if not result.get("ok"):
            return result
        payload = result.get("data")
        items = payload.get("data") if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            return result
        trimmed = [
            {k: item.get(k) for k in ("id", "name", "status") if k in item}
            for item in items
            if isinstance(item, dict)
        ]
        return {"ok": True, "default_env_id": self.settings.default_env, "environments": trimmed}

    def doctor(self) -> dict[str, Any]:
        code, stdout, stderr, timed_out = self.exec(self.base_argv() + ["doctor", "--json"], 30)
        parsed, data = parse_json(stdout)
        assert self.compat is not None
        return {
            "ok": code == 0 and not timed_out,
            "cli": self.compat.status(),
            "doctor": self.redactor.obj(data) if parsed else None,
            "stderr_tail": tail(self.redactor.text(stderr), 500) or None,
        }
