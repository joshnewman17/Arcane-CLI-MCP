"""Pieces shared by the screens: read-only command runner, hand-offs, payload envelope."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from .. import policy
from ..cli import CliRunner
from ..config import Settings

Item = dict[str, Any]

MAX_ROWS = 50  # server-side cap for ranked lists; the payload says when it cut something


def _items(result: Item) -> list[Item]:
    data = result.get("data")
    items = data.get("data") if isinstance(data, dict) else data
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


def _pick(item: Item, fields: tuple[str, ...]) -> Item:
    return {k: item[k] for k in fields if item.get(k) not in (None, "", [], {})}


# -- name filters (project / container) -------------------------------------------------------------

MAX_FILTER_CHARS = 100


class NameFilter:
    """Case-insensitive "name contains" filter on project and container names.

    The values only narrow what a board shows: they are never put into a command or an API path.
    """

    def __init__(self, project: str | None = None, container: str | None = None) -> None:
        self.project = _needle(project, "project")
        self.container = _needle(container, "container")

    def __bool__(self) -> bool:
        return bool(self.project or self.container)

    def project_ok(self, name: Any) -> bool:
        return not self.project or self.project in str(name or "").lower()

    def container_ok(self, name: Any, project: Any = None) -> bool:
        """A container passes when its name and its project both match what was asked."""
        if self.container and self.container not in str(name or "").lstrip("/").lower():
            return False
        return self.project_ok(project) if self.project else True

    def as_dict(self) -> Item:
        return {k: v for k, v in (("project", self.project), ("container", self.container)) if v}

    def describe(self) -> str:
        parts = [f"{k} name contains '{v}'" for k, v in self.as_dict().items()]
        return " and ".join(parts)


def filter_lists(names: NameFilter, containers: list[Item], projects: list[Item]) -> tuple[list[Item], list[Item]]:
    """The containers and projects a filter keeps. A container filter keeps a project only when one of
    its containers matches (so a stopped project with no containers drops out)."""
    if not names:
        return containers, projects
    kept = [c for c in containers if names.container_ok(c.get("name"), c.get("project"))]
    with_match = {str(c.get("project")) for c in kept if c.get("project")}
    projects = [p for p in projects if names.project_ok(p.get("name"))
                and (not names.container or str(p.get("name")) in with_match)]
    return kept, projects


def filter_line(payload: Item) -> str | None:
    """'Filtered: ...' for render_text, when the payload was filtered."""
    f = payload.get("filter")
    return f"Filtered: only items whose {NameFilter(**f).describe()}." if f else None


def more_line(total: int, shown: int) -> list[str]:
    """'... and N more' for render_text, so a cut list never reads as the whole list."""
    return [f"- ... and {total - shown} more"] if total > shown else []


def _needle(value: str | None, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise policy.PolicyError(f"{what} must be a string")
    v = value.strip().lstrip("/").lower()
    if len(v) > MAX_FILTER_CHARS:
        raise policy.PolicyError(f"{what} filter is too long (max {MAX_FILTER_CHARS} characters)")
    if any(ord(ch) < 32 for ch in v):
        raise policy.PolicyError(f"{what} filter has control characters")
    return v or None


def run_ro(runner: CliRunner, args: list[str], env: str | None) -> Item:
    """Run a command that must be read-only. Anything else is a programming error, not a runtime one."""
    decision = policy.evaluate(args, confirm=False, readonly=True)
    if decision.decision is not policy.Decision.ALLOW:
        raise AssertionError(f"screens may only run read-only commands, not {args!r}")
    return runner.run(args, env_id=env)


def error_of(result: Item) -> str:
    return str(result.get("error") or result.get("message") or "request failed")


# -- hand-offs --------------------------------------------------------------------------------------


def is_self_project(settings: Settings, name: str) -> bool:
    own = settings.self_project
    return bool(own) and name.lower() == own.lower()


def is_self_container(settings: Settings, name: str, project: str | None = None) -> bool:
    """Name-only match against this server's own project and containers (no CLI lookups)."""
    n = name.lstrip("/").lower()
    own = (settings.self_project or "").lower()
    if n in {c.lower() for c in settings.self_containers}:
        return True
    if own and (n.startswith(own + "-") or (project or "").lower() == own):
        return True
    return False


def handoff(label: str, args: list[str], env_id: str | None, *, self_target: bool = False,
            needs_input: bool = False) -> Item:
    """A command the user may paste into chat, or send there with a button in the view. Nothing here runs it.

    ``approval`` says how the real ``arcane_run`` would treat it (routine, or "asks first" with the reason).
    ``needs_input`` marks a template with placeholders the user must fill in (e.g. a reason); a view must not
    offer to send those to the chat as they are.
    """
    reason: str | None = None
    try:
        result = policy.evaluate(list(args), confirm=False, readonly=False)
    except policy.PolicyError as exc:
        approval, reason = "blocked", str(exc)
    else:
        if result.decision is policy.Decision.ALLOW:
            approval = "routine"
        elif result.decision is policy.Decision.NEEDS_CONFIRM:
            approval, reason = "asks first", result.reason
        else:
            approval, reason = "blocked", result.reason
    out: Item = {"label": label, "tool": "arcane_run", "args": list(args), "env_id": env_id,
                 "approval": approval, "reason": reason, "self": self_target}
    if needs_input:
        out["needs_input"] = True
    return out


def handoff_text(h: Item) -> str:
    if h.get("self"):
        return "(MCP server: use Arcane UI)"
    call: Item = {"args": h["args"]}
    if h.get("env_id") is not None:
        call["env_id"] = h["env_id"]
    return "arcane_run " + json.dumps(call, separators=(",", ":"))


# -- payload envelope ---------------------------------------------------------------------------------


def envelope(runner: CliRunner, env_id: str | None) -> tuple[Item, str | None]:
    """``({ok, generated_at, env_id, env_name}, env)``; on a bad env_id ``ok`` is false and env is None."""
    out: Item = {"ok": True, "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 "env_id": None, "env_name": None}
    try:
        env = runner.resolve_env(env_id)
    except policy.PolicyError as exc:
        return {**out, "ok": False, "error": str(exc)}, None
    known = runner.known_envs() or []
    name = next((e.get("name") for e in known if str(e.get("id")) == env), None)
    return {**out, "env_id": env, "env_name": name or env}, env


def failure(payload: Item, error: str) -> Item:
    return {**payload, "ok": False, "error": error}


# -- failed update checks ------------------------------------------------------------------------------

CHECK_ADVICE = {
    "network_unreachable": "The Docker host couldn't reach the registry on its last check. If it keeps happening, "
                           "check the host's network (over IPv6, a missing route; the Docker daemon can be set to "
                           "prefer IPv4).",
    "dns": "The Docker host couldn't resolve the registry's name on its last check; check its DNS.",
    "rate_limit": "The registry is limiting anonymous checks; add registry credentials in Arcane or check less often.",
    "auth": "The registry refused the credentials; check the registry credentials in Arcane.",
    "timeout": "The registry was too slow to answer on the last check; it often clears by itself.",
    "refused": "The registry refused the connection on the last check; it often clears by itself.",
    "not_found": "The registry doesn't have that image or tag, or the image was built locally and can't be checked.",
    "other": "Arcane's error is shown as is.",
}


def group_check_failures(rows: list[Item]) -> list[Item]:
    """Failed update checks grouped by cause, largest first: one line per cause instead of one per item.

    Each row needs ``name`` and ``updateError``; ``updateErrorCause`` / ``updateErrorLabel`` come from
    compact.check_failure (a row without them, such as a stopped project that only has an error count, is
    grouped as ``other``). The label says what the last check hit, not that it always fails.
    """
    groups: dict[str, Item] = {}
    for r in rows:
        if not r.get("updateError"):
            continue
        cause = str(r.get("updateErrorCause") or "other")
        label = str(r.get("updateErrorLabel") or "update check failed")
        g = groups.setdefault(f"{cause}|{label}", {
            "cause": cause, "label": label, "advice": CHECK_ADVICE.get(cause, CHECK_ADVICE["other"]),
            "names": [], "example": r.get("updateError")})
        g["names"].append(str(r.get("name")))
    out = sorted(groups.values(), key=lambda g: (-len(g["names"]), g["label"]))
    for g in out:
        g["count"] = len(g["names"])
        g["names"] = sorted(g["names"], key=str.lower)
    return out


# -- which agent an app lives on ----------------------------------------------------------------------------

def name_hits(names: NameFilter, projects: list[Item], containers: list[Item]) -> tuple[int, int]:
    """``(matches, running matches)`` of a name filter in one agent's lists."""
    ctrs = [c for c in containers if names.container_ok(c.get("name"), c.get("project"))]
    with_ctr = {str(c.get("project")) for c in ctrs if c.get("project")}
    projs = [p for p in projects if names.project_ok(p.get("name"))
             and (not names.container or str(p.get("name")) in with_ctr)]
    running = sum(1 for c in ctrs if c.get("state") == "running") + \
        sum(1 for p in projs if p.get("status") == "running")
    return len(ctrs) + len(projs), running


def project_hits(project: str) -> Any:
    """A matcher for one compose project by its exact name (any case) or ID, as the project view takes it."""
    want = project.lower()

    def match(projects: list[Item], containers: list[Item]) -> tuple[int, int]:
        mine = [p for p in projects if str(p.get("name") or "").lower() == want or str(p.get("id")) == project]
        return len(mine), sum(1 for p in mine if p.get("status") == "running")
    return match


def find_home(runner: CliRunner, match: Any) -> Item | None:
    """Where an app lives, for a one-app question asked without an environment.

    The one-environment boards default to DEFAULT_ENV. When the app doesn't run there, answering from it
    would be wrong ("everything that matches is up to date" about a host the app has left), so the other
    online agents are asked too. Returns None to stay on the default (the app runs there, or a stopped copy
    there is the only match), ``{"found": False, "searched": [...]}`` when nothing matches anywhere, or
    ``{"found": True, "env_id", "env_name", "from_env_name", "also_on"}`` for the agent where it runs (or
    where it is, when it runs nowhere). Only read-only list commands run.
    """
    try:
        default = runner.resolve_env(None)
    except policy.PolicyError:
        return None
    listed = runner.environments()
    envs = [e for e in listed.get("environments") or [] if isinstance(e, dict)] if listed.get("ok") else []
    label = {str(e.get("id")): str(e.get("name") or e.get("id")) for e in envs}
    order = [default] + [str(e.get("id")) for e in envs
                         if str(e.get("id")) != default and e.get("status") in (None, "online")]
    seen: list[tuple[str, int, int]] = []
    for env in order:
        projects_r = run_ro(runner, ["projects", "list", "--all"], env)
        containers_r = run_ro(runner, ["containers", "list", "--all"], env)
        hits, running = match(_items(projects_r), _items(containers_r))
        if env == default and running:
            return None
        seen.append((env, hits, running))
    best = next((x for x in seen if x[2]), None) or next((x for x in seen if x[1]), None)
    if best is None:
        return {"found": False, "searched": [label.get(e, e) for e, _, _ in seen]}
    if best[0] == default:
        return None
    also = [{"env_name": label.get(e, e), "running": bool(r)} for e, h, r in seen if h and e != best[0]]
    return {"found": True, "env_id": best[0], "env_name": label.get(best[0], best[0]),
            "from_env_name": label.get(default, default), "running": bool(best[2]), "also_on": also}


def located_lines(p: Item) -> list[str]:
    """render_text lines for a payload that find_home moved to another agent (or found nowhere)."""
    loc = p.get("located")
    if not loc:
        return []
    if not loc.get("found"):
        return [f"Nothing by that name on any agent (looked on {', '.join(loc.get('searched') or [])})."]
    how = "runs" if loc.get("running") else "is"
    out = [f"Answered from {loc['env_name']}: it {how} there, not on {loc['from_env_name']} (the default)."]
    if loc.get("also_on"):
        out.append("Also on: " + ", ".join(f"{a['env_name']} ({'running' if a['running'] else 'stopped'})"
                                           for a in loc["also_on"]) + ".")
    return out
