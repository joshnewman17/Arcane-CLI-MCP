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
