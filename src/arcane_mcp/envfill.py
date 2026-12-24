"""arcane_env_fill: fill a project's unfilled .env values without the values passing through the model.

Two kinds of value, two ways in:

- Settings (ports, time zone, image tag, ...: names that don't look like credentials). On clients with MCP
  form elicitation the user types them in a form the host shows; elsewhere the model passes them as
  ``values`` and the usual confirm flow applies. They are written straight into the project's ``.env``.
- Secrets (passwords, tokens, keys). These are never asked for in a form (the MCP spec forbids sensitive data
  in form mode, and form answers can reach the model). With URL elicitation and ``PUBLIC_URL`` set, the user
  gets a one-time, short-lived link to a small page served by this server, behind its own tunnel and auth,
  and types the values there; the page writes them into the project's ``.env``. Otherwise the result points
  to the project in the Arcane web UI, where secrets have always been filled in.

The one-time link is a capability: it is never returned in a tool result, written to the audit log or logged
(only a short id is), it works once (consumed before the write starts), it expires after ``SECRET_LINK_TTL_S``
(600 s by default) and, behind Cloudflare Access, only for the person who asked for it.
"""

from __future__ import annotations

import hashlib
import html
import logging
import secrets as pysecrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .caller import effective_readonly
from .audit import AuditLog, Redactor, current_user
from .compose_edit import PLACEHOLDER, is_secret_name, unfilled
from .envcopy import _VAR_KEY, EnvTools, env_line, merge_env, read_env
from .globalsecret import SecretTarget

log = logging.getLogger(__name__)

MAX_KEYS = 30
MAX_SETTING_CHARS = 200
MAX_SECRET_CHARS = 4096
MAX_ACTIVE_LINKS = 8
MAX_BODY_BYTES = 64 * 1024
ENTRY_PATH = "/env-entry/"
HEADER = "Filled in by arcane-cli-mcp"


def _unfilled(text: str, compose: str | None = None) -> list[str]:
    """CHANGE_ME values, plus variables the compose file requires that the .env doesn't set (#40)."""
    return unfilled(text, compose)


def check_value(key: str, value: Any, limit: int) -> str | None:
    """Why ``value`` can't be written for ``key`` (None when it can)."""
    if not isinstance(value, str):
        return f"{key}: the value must be text"
    if len(value) > limit:
        return f"{key}: the value is longer than {limit} characters"
    if env_line(key, value) is None:
        return (f"{key}: the value can't be stored in a .env (no line breaks, and not both a single quote and "
                "one of $ \" \\)")
    return None


# -- one-time links --------------------------------------------------------------------------------------------

@dataclass
class Link:
    id: str
    digest: str  # sha256 of the token; the token itself is never stored
    project: str
    env: str
    keys: list[str]
    user: str | None
    expires: float
    replaces: list[str] = field(default_factory=list)  # keys that already hold a value (typing one replaces it)
    status: str = "open"  # open -> used (consumed) -> written | failed; or revoked/expired
    written: list[str] = field(default_factory=list)
    env_unfilled: list[str] | None = None
    error: str | None = None
    secret: SecretTarget | None = None  # a link of arcane_global_secret: writes this secret instead of a .env

    @property
    def _slot(self) -> tuple[Any, ...]:
        """What the link is for: a new link for the same thing replaces the old one."""
        return (self.project, self.env, self.secret and (self.secret.name, self.secret.agents))

    @property
    def short(self) -> str:
        return self.id[:8]


class LinkStore:
    """In-memory one-time links (the container is read-only and links must not outlive a restart anyway)."""

    def __init__(self, ttl_s: int, max_active: int = MAX_ACTIVE_LINKS, clock: Any = time.monotonic) -> None:
        self.ttl_s = ttl_s
        self.max_active = max_active
        self.clock = clock
        self._lock = threading.Lock()
        self._links: dict[str, Link] = {}  # by id

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def _sweep(self) -> None:
        now = self.clock()
        for link in list(self._links.values()):
            if link.status == "open" and link.expires <= now:
                link.status = "expired"
            if link.expires + self.ttl_s <= now:  # keep finished links a little while for status checks
                del self._links[link.id]

    def create(self, project: str, env: str, keys: list[str], user: str | None,
               replaces: list[str] | None = None, secret: SecretTarget | None = None) -> tuple[Link, str]:
        with self._lock:
            self._sweep()
            token = pysecrets.token_urlsafe(32)
            new = Link(id=uuid.uuid4().hex, digest=self._digest(token), project=project, env=env, keys=list(keys),
                       user=user, expires=self.clock() + self.ttl_s,
                       replaces=[k for k in (replaces or []) if k in keys], secret=secret)
            for link in self._links.values():  # one open link per project (or secret): a new one replaces the old
                if link.status == "open" and link._slot == new._slot:
                    link.status = "revoked"
            if sum(1 for link in self._links.values() if link.status == "open") >= self.max_active:
                raise ValueError("too many secret-entry links are open; wait for them to expire or be used")
            self._links[new.id] = new
            return new, token

    def get(self, link_id: str) -> Link | None:
        with self._lock:
            self._sweep()
            return self._links.get(link_id)

    def _find(self, token: str) -> Link | None:
        if not isinstance(token, str) or not 20 <= len(token) <= 100:
            return None
        digest = self._digest(token)
        for link in self._links.values():
            if pysecrets.compare_digest(link.digest, digest):
                return link
        return None

    def peek(self, token: str) -> Link | None:
        """The open link for ``token``, without using it up."""
        with self._lock:
            self._sweep()
            link = self._find(token)
            return link if link is not None and link.status == "open" else None

    def consume(self, token: str) -> Link | None:
        """Use the link up (atomically): only the first caller gets it."""
        with self._lock:
            self._sweep()
            link = self._find(token)
            if link is None or link.status != "open":
                return None
            link.status = "used"
            return link

    def revoke(self, link_id: str) -> None:
        with self._lock:
            link = self._links.get(link_id)
            if link is not None and link.status == "open":
                link.status = "revoked"


# -- the tool's work -------------------------------------------------------------------------------------------

class EnvFill:
    def __init__(self, env_tools: EnvTools, redactor: Redactor, audit: AuditLog) -> None:
        self.tools = env_tools
        self.runner = env_tools.runner
        self.settings = env_tools.settings
        self.redactor = redactor
        self.audit = audit
        self.links = LinkStore(self.settings.secret_link_ttl_s)

    def _target(self, project: str, env_id: str | None) -> tuple[str, str, str, str]:
        """(env, project id, raw .env, raw compose). Raises ValueError/LookupError with a message fit to show."""
        if effective_readonly(self.settings):
            raise PermissionError("Filling .env values is not permitted: the server is in read-only mode.")
        project, env = self.tools.editor._resolve(project, env_id)
        if self.tools._is_self("project", project, env):
            raise PermissionError("That is this MCP server's own project: its .env holds the server's credentials, "
                                  "so it is only edited in the Arcane UI.")
        return (env, *self._read(project, env))

    def _read(self, project: str, env: str) -> tuple[str, str, str]:
        """(project id, raw .env, raw compose), server-side only. Raises LookupError."""
        project_id = self.tools.editor._project_id(project, env)
        text, compose = self.tools.editor._env_state(env, project_id)
        if text is None:
            raise LookupError(f"Arcane didn't return the .env of project {project!r}")
        return project_id, text, compose

    @staticmethod
    def _keys(keys: Any) -> list[str]:
        if keys is None:
            return []
        if not isinstance(keys, list) or len(keys) > MAX_KEYS or not all(
                isinstance(k, str) and _VAR_KEY.match(k) for k in keys):
            raise ValueError(f"keys must be a list of at most {MAX_KEYS} variable names")
        return list(dict.fromkeys(keys))

    def plan(self, project: str, env_id: str | None, kind: str, keys: Any = None,
             values: Any = None) -> dict[str, Any]:
        """What would be asked for: names only (and, for settings, the model's suggested values)."""
        audit = {"tool": "arcane_env_fill", "action": "plan", "project": project, "kind": kind}
        try:
            if kind not in ("settings", "secrets"):
                raise ValueError('kind must be "settings" or "secrets"')
            asked = self._keys(keys)
            if values is not None and (not isinstance(values, dict) or kind != "settings"):
                raise ValueError("values is a map of setting names to values, only for kind=settings (secrets are "
                                 "never passed through the chat)")
            env, project_id, text, compose = self._target(project, env_id)
        except PermissionError as exc:
            self.audit.record(**audit, outcome="blocked", reason=str(exc))
            return {"ok": False, "blocked": True, "error": str(exc)}
        except (ValueError, LookupError) as exc:
            self.audit.record(**audit, outcome="rejected", reason=str(exc))
            return {"ok": False, "error": str(exc)}
        current, _ = read_env(text)
        open_names = _unfilled(text, compose)
        secret_open = [k for k in open_names if is_secret_name(k)]
        setting_open = [k for k in open_names if not is_secret_name(k)]
        out: dict[str, Any] = {"ok": True, "project": project, "env_id": env, "project_id": project_id}
        if kind == "settings":
            # `keys` picks the names; otherwise every unfilled setting, plus any name given a value.
            wanted = list(dict.fromkeys((asked or setting_open) + list(values or {})))
            refused = [k for k in wanted if is_secret_name(k)]
            if refused:
                return {"ok": False, "project": project, "env_id": env,
                        "error": ("These look like credentials, which are never filled through the chat or a form: "
                                  f"{', '.join(refused)}. Use kind=\"secrets\".")}
            suggested = {}
            for k, v in (values or {}).items():
                if (problem := check_value(k, v, MAX_SETTING_CHARS)) is not None:
                    return {"ok": False, "project": project, "env_id": env, "error": problem}
                suggested[k] = v
            out.update(keys=wanted[:MAX_KEYS], values=suggested,
                       present=[k for k in wanted if k in current and current[k] != PLACEHOLDER])
        else:
            out["keys"] = (asked or secret_open)[:MAX_KEYS]
            # A name the agent picked that already holds a real value: the page and prompt say it gets replaced.
            out["present"] = [k for k in out["keys"] if k in current and current[k] != PLACEHOLDER]
        out["unfilled_settings"] = setting_open
        out["unfilled_secrets"] = secret_open
        return out

    def write(self, project: str, env: str, updates: dict[str, str], kind: str, via: str,
              seal: list[str] | None = None) -> dict[str, Any]:
        """Merge ``updates`` into the project's .env (read fresh, server-side) and report names only."""
        started = time.monotonic()
        audit = {"tool": "arcane_env_fill", "action": "write", "project": project, "env_id": env, "kind": kind,
                 "via": via, "keys": sorted(updates)}
        if effective_readonly(self.settings):  # plan() refuses first; this keeps write() safe on its own
            self.audit.record(**audit, outcome="blocked", reason="read-only mode")
            return {"ok": False, "error": "Filling .env values is not permitted: the server is in read-only mode."}
        scrub = Redactor(self.settings.secrets() + [v for v in (seal or []) if len(v) >= 4])
        try:
            project_id, text = self.tools._project_env(project, env)
        except (ValueError, LookupError) as exc:
            self.audit.record(**audit, outcome="error", reason=scrub.text(str(exc)))
            return {"ok": False, "error": scrub.text(str(exc))}
        content = merge_env(text, updates, HEADER)
        code, _, stderr, timed_out = self.tools._with_files(
            "envfill-", {".env": content}, ["projects", "update", project_id, "--env-file", "{.env}"], env)
        ok = code == 0 and not timed_out
        self.audit.record(**audit, outcome="ok" if ok else "error", exit_code=code,
                          duration_ms=int((time.monotonic() - started) * 1000))
        if not ok:
            return {"ok": False, "project": project, "error": self.tools._error(
                stderr, scrub, "Timed out; check the project in the Arcane UI." if timed_out
                else f"arcane-cli exited with code {code}")}
        try:
            _, after, compose = self._read(project, env)
            values = read_env(after)[0]
            mismatched = sorted(k for k, v in updates.items() if values.get(k) != v)
            still = _unfilled(after, compose)
        except (ValueError, LookupError):
            mismatched, still = [], None
        result: dict[str, Any] = {"ok": True, "project": project, "env_id": env, "written": sorted(updates),
                                  "verified": not mismatched and still is not None}
        if mismatched:
            result["not_verified"] = mismatched
        if still is not None:
            result["env_unfilled"] = still
        return result

    def ui_link(self, env: str, project_id: str) -> str:
        base = (self.settings.arcane_ui_url or self.settings.arcane_url).rstrip("/")
        return f"{base}/projects/{project_id}"

    def entry_url(self, token: str) -> str:
        return f"{self.settings.public_url}{ENTRY_PATH}{token}"


# -- the entry page --------------------------------------------------------------------------------------------

PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'",
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "X-Robots-Tag": "noindex, nofollow",
}

_STYLE = ("body{font:16px/1.45 system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;color:#1b1b1b;"
          "background:#fff}h1{font-size:1.25rem}label{display:block;margin:1rem 0 .25rem;font-weight:600;"
          "font-family:ui-monospace,monospace}input{width:100%;box-sizing:border-box;padding:.55rem;font:inherit;"
          "border:1px solid #888;border-radius:6px}button{margin-top:1.25rem;padding:.6rem 1.2rem;font:inherit;"
          "border:0;border-radius:6px;background:#1b1b1b;color:#fff}p.m{color:#555;font-size:.9rem}p.w{margin:0 0 .35rem;color:#8a4b00;font-size:.9rem}"
          "@media(prefers-color-scheme:dark){body{background:#151515;color:#eee}input{background:#222;color:#eee}"
          "button{background:#eee;color:#151515}p.m{color:#aaa}p.w{color:#f0b46a}}")


def page(title: str, body: str) -> str:
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport "
            f"content='width=device-width,initial-scale=1'><meta name=referrer content=same-origin>"
            f"<title>{html.escape(title)}</title><style>{_STYLE}</style></head><body>{body}</body></html>")


def entry_form(link: Link, minutes: int) -> str:
    fields = "".join(
        f"<label for=f{i}>{html.escape(k)}</label>"
        + (f"<p class=w id=w{i}>Already set. A value typed here replaces the current one; leave it empty to "
           "keep it.</p>" if k in link.replaces else "")
        + f"<input id=f{i} name={html.escape(k)} type=password autocomplete=new-password spellcheck=false "
        f"maxlength={MAX_SECRET_CHARS}" + (f" aria-describedby=w{i}" if k in link.replaces else "") + ">"
        for i, k in enumerate(link.keys))
    return page("Enter secrets", (
        f"<h1>Secrets for project {html.escape(link.project)}</h1>"
        "<p>What you type here goes straight into the project's <code>.env</code> in Arcane. It isn't shown to "
        "the assistant. Leave a box empty to keep its current value.</p>"
        f"<form method=post autocomplete=off>{fields}<button type=submit>Save to .env</button></form>"
        f"<p class=m>This link works once and expires in about {minutes} minute(s). Redeploy the project "
        "afterwards for running containers to pick the values up.</p>"))


GONE = page("Link not valid", "<h1>This link has expired or was already used</h1><p>Ask the assistant for a new "
                              "one, or fill the values in the Arcane web UI.</p>")


def same_origin(origin: str | None, public_url: str | None) -> bool:
    """A browser POST must come from this page: Origin (when sent) must be the server's own."""
    if not origin or origin == "null":
        return origin is None
    if not public_url:
        return False
    a, b = urlsplit(origin), urlsplit(public_url)
    return (a.scheme, a.netloc.lower()) == (b.scheme, b.netloc.lower())


def submitted_values(link: Link, form: dict[str, list[str]]) -> tuple[dict[str, str], list[str]]:
    """The link's keys that were filled in (other names in the form are ignored) and any problems."""
    updates, problems = {}, []
    for key in link.keys:
        entries = form.get(key) or []
        value = entries[0] if entries else ""
        if value == "":
            continue
        if (problem := check_value(key, value, MAX_SECRET_CHARS)) is not None:
            problems.append(problem)
        else:
            updates[key] = value
    return updates, problems


def caller() -> str | None:
    return current_user.get()
