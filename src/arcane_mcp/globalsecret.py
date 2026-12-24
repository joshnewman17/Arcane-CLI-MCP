"""arcane_global_secret: create or replace an Arcane global secret whose value the user types on the one-time page.

The agent only names the secret. The value goes from the page (envfill.py: one-time link, ``PUBLIC_URL``, the
requester's Access login) to Arcane's API in one allowlisted request (writer.py), never as a command-line argument,
which other processes in the container could see. It never reaches a tool result, an error, the audit log or a file.

What the page says is what happens: the plan (create or replace, which agents, plain variable turned secret) is
frozen into the link, and ``write`` reads Arcane's variables again and refuses if any of it has changed.
"""

from __future__ import annotations

import html
import time
from dataclasses import dataclass
from typing import Any

import httpx

from .api import ApiClient
from .audit import AuditLog
from .caller import effective_readonly
from .cli import CliRunner
from .compat import CompatError
from .envcopy import _VAR_KEY
from .writer import ArcaneWriter, WriteRefused

TOOL = "arcane_global_secret"
ALL = "all"
NO_AGENT = ("",)  # a scoped variable whose agents are all gone
MAX_NAME_CHARS = 128
MAX_VALUE_CHARS = 4096


def list_variables(api: ApiClient) -> list[dict[str, Any]]:
    """Every global variable, secret ones included (Arcane never returns their values). Raises LookupError.

    Read from the API: since arcane-cli 3.4 `variables list` leaves secrets out, and `secrets list` fails on
    servers older than 3.4."""
    try:
        return api_rows(api, "/api/variables")
    except httpx.HTTPStatusError as exc:
        raise LookupError(f"could not list Arcane's global variables (HTTP {exc.response.status_code})") from None
    except (httpx.HTTPError, ValueError) as exc:
        raise LookupError(f"could not list Arcane's global variables ({type(exc).__name__})") from None


def api_rows(api: ApiClient, path: str) -> list[dict[str, Any]]:
    body = api.get_private(path)
    data = body.get("data") if isinstance(body, dict) else body
    if not isinstance(data, list):
        raise ValueError(f"unexpected answer from {path}")
    return [v for v in data if isinstance(v, dict)]


def _agents(row: dict[str, Any]) -> tuple[str, ...]:
    """The agent ids a variable is limited to; empty means every agent."""
    if row.get("allEnvironments"):
        return ()
    return tuple(sorted(str(e) for e in row.get("environmentIds") or [])) or NO_AGENT


@dataclass(frozen=True)
class SecretTarget:
    """What one link may write: exactly this name, on these agents, and (when replacing) this variable."""
    name: str
    agents: tuple[str, ...] = ()  # ids; empty: every agent
    where: str = "every agent"
    replaces_id: str | None = None
    was_plain: bool = False  # the variable exists as a plain one: saving also turns it into a secret

    @property
    def action(self) -> str:
        return "replace" if self.replaces_id else "create"

    def describe(self) -> str:
        if not self.replaces_id:
            return f"Creates a new global secret for {self.where}."
        if self.was_plain:
            return (f"{self.name} already exists as a plain variable for {self.where}. Saving replaces its value and "
                    "turns it into a secret.")
        return f"{self.name} already exists for {self.where}. Saving replaces its current value."


class GlobalSecrets:
    def __init__(self, runner: CliRunner, api: ApiClient, writer: ArcaneWriter, audit: AuditLog) -> None:
        self.runner = runner
        self.settings = runner.settings
        self.api = api
        self.writer = writer
        self.audit = audit

    def ui_link(self) -> str:
        # Arcane 3.4 moved the page to /variables and redirects this address there.
        return f"{(self.settings.arcane_ui_url or self.settings.arcane_url).rstrip('/')}/projects/variables"

    def plan(self, name: Any, scope: Any = None) -> tuple[SecretTarget | None, dict[str, Any]]:
        """The write a link for ``name`` would allow, or None and the refusal."""
        audit = {"tool": TOOL, "action": "plan", "name": name if isinstance(name, str) else None, "scope": scope}
        try:
            return self._plan(name, scope), {}
        except PermissionError as exc:
            self.audit.record(**audit, outcome="blocked", reason=str(exc))
            return None, {"ok": False, "blocked": True, "error": str(exc)}
        except (ValueError, LookupError, CompatError) as exc:  # an unknown scope is a PolicyError, a ValueError
            self.audit.record(**audit, outcome="rejected", reason=str(exc))
            return None, {"ok": False, "error": str(exc)}

    def _plan(self, name: Any, scope: Any) -> SecretTarget:
        if effective_readonly(self.settings):
            raise PermissionError("Setting global secrets is not permitted: the server is in read-only mode.")
        if not isinstance(name, str) or len(name) > MAX_NAME_CHARS or not _VAR_KEY.match(name):
            raise ValueError("name must be a variable name: letters, digits and underscores, not starting with a digit")
        if self.runner.generation.major < 3:
            raise ValueError("arcane_global_secret needs Arcane v3; set the secret in the Arcane UI.")
        if scope is not None and (not isinstance(scope, str) or not scope.strip()):
            raise ValueError('scope must be "all", or one agent\'s id or name')
        same = [v for v in list_variables(self.api) if v.get("key") == name]
        labels = self._labels()
        if scope is None:
            if len(same) > 1:
                scopes = "; ".join(self._where(_agents(v), labels) for v in same)
                raise ValueError(f"{name} exists more than once ({scopes}): pass scope to pick one")
            agents, row = (_agents(same[0]), same[0]) if same else ((), None)
        elif scope.strip().lower() == ALL:
            agents, row = (), next((v for v in same if not _agents(v)), None)
        else:
            agent = self.runner.resolve_env(scope)
            row = next((v for v in same if agent in _agents(v)), None)
            agents = _agents(row) if row else (agent,)
        return SecretTarget(name=name, agents=agents, where=self._where(agents, labels),
                            replaces_id=str(row["id"]) if row else None,
                            was_plain=bool(row) and not row.get("isSecret"))

    def _labels(self) -> dict[str, str]:
        known = self.runner.known_envs() or []
        return {str(e["id"]): str(e.get("name") or e["id"]) for e in known}

    @staticmethod
    def _where(agents: tuple[str, ...], labels: dict[str, str]) -> str:
        if not agents:
            return "every agent"
        if agents == NO_AGENT:
            return "no agent"
        return ("agent " if len(agents) == 1 else "agents ") + ", ".join(labels.get(a, a) for a in agents)

    def write(self, target: SecretTarget, value: str, link: str) -> dict[str, Any]:
        """Send the value the user typed. The result and the audit record never hold it, nor Arcane's own error
        text (which could repeat it)."""
        started = time.monotonic()
        audit = {"tool": TOOL, "action": "write", "name": target.name, "change": target.action,
                 "agents": list(target.agents) or ALL, "link": link}

        def fail(error: str, outcome: str = "error") -> dict[str, Any]:
            self.audit.record(**audit, outcome=outcome, reason=error,
                              duration_ms=int((time.monotonic() - started) * 1000))
            return {"ok": False, "error": error}

        if effective_readonly(self.settings):
            return fail("Setting global secrets is not permitted: the server is in read-only mode.", "blocked")
        try:
            changed = self._changed(target, list_variables(self.api))
        except LookupError as exc:
            return fail(str(exc))
        if changed:
            return fail(f"{changed} since this page was opened, so nothing was saved.", "rejected")
        try:
            res = (self.writer.replace_secret(target.replaces_id, value) if target.replaces_id
                   else self.writer.create_secret(target.name, value, target.agents))
        except WriteRefused as exc:
            return fail(str(exc), "rejected")
        if not res.get("ok"):
            return fail(self._why(target, res.get("status")))
        data = res.get("data")
        saved = data.get("variable") if isinstance(data, dict) else None
        if not isinstance(saved, dict) or saved.get("key") != target.name or saved.get("isSecret") is not True:
            return fail("Arcane accepted the request but didn't confirm the secret. Check it in the Arcane UI.")
        self.audit.record(**audit, outcome="ok", duration_ms=int((time.monotonic() - started) * 1000))
        return {"ok": True}

    @staticmethod
    def _changed(target: SecretTarget, rows: list[dict[str, Any]]) -> str | None:
        """What no longer matches the page, or None."""
        if target.replaces_id is None:
            clash = any(v.get("key") == target.name and (
                _agents(v) == target.agents or set(_agents(v)) & set(target.agents)) for v in rows)
            return f"{target.name} was created" if clash else None
        row = next((v for v in rows if str(v.get("id")) == target.replaces_id), None)
        if row is None:
            return f"{target.name} was deleted"
        if (row.get("key") != target.name or _agents(row) != target.agents
                or bool(row.get("isSecret")) == target.was_plain):
            return f"{target.name} was changed"
        return None

    @staticmethod
    def _why(target: SecretTarget, status: Any) -> str:
        if status in (401, 403):
            needs = "variables:update" if target.replaces_id else "variables:create"
            return f"Arcane refused (HTTP {status}): this server's API key needs the {needs} permission."
        if status == 409:
            return "Arcane already has a variable with this name for one of these agents (HTTP 409)."
        if status is None:
            return "Arcane couldn't be reached, or didn't answer in time. Check the secret in the Arcane UI."
        return f"Arcane answered HTTP {status}. Check the secret in the Arcane UI."


def check_value(value: Any) -> str | None:
    """Why the page can't send ``value`` (None when it can). Never repeats it."""
    if not isinstance(value, str) or any(c in value for c in "\r\n\x00"):
        return "The value can't contain line breaks."
    if len(value) > MAX_VALUE_CHARS:
        return f"The value is longer than {MAX_VALUE_CHARS} characters."
    return None


def form_body(target: SecretTarget, minutes: int, problem: str | None = None) -> str:
    """The page's body: the name, what saving does, and one password box."""
    verb = "Replace" if target.replaces_id else "Create"
    name = html.escape(target.name)
    return (
        f"<h1>{verb} global secret {name}</h1>"
        f"<p class={'w' if target.replaces_id else 'n'} id=what>{html.escape(target.describe())}</p>"
        "<p>What you type here goes straight to Arcane. It isn't shown to the assistant. Leave the box empty to "
        "change nothing.</p>"
        + (f"<ul><li>{html.escape(problem)}</li></ul>" if problem else "")
        + f"<form method=post autocomplete=off><label for=v>{name}</label>"
        f"<input id=v name=value type=password autocomplete=new-password spellcheck=false "
        f"maxlength={MAX_VALUE_CHARS} aria-describedby=what>"
        f"<button type=submit>{verb} secret</button></form>"
        f"<p class=m>This link works once and expires in about {minutes} minute(s). Projects that use "
        f"${{{name}}} get the value the next time they are deployed.</p>")
