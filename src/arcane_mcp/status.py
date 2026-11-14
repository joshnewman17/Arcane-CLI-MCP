"""Read-only status board: environments, projects and containers at a glance.

``StatusBoard.collect`` builds one JSON payload for the ``arcane_status_board`` tool. It only runs
read-only list commands through ``CliRunner.run`` (so output is redacted and audited exactly like
``arcane_run``), and keeps the few fields a status board needs. ``render_text`` turns the same
payload into the plain-text answer for clients that don't render MCP Apps (Claude Code) and for
the model.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from . import policy
from .cli import CliRunner

Item = dict[str, Any]

CONTAINER_FIELDS = ("name", "image", "image_untagged", "state", "status", "health", "hasUpdate")
PROJECT_FIELDS = ("name", "status", "running", "hasUpdate", "imagesWithUpdates", "updateErrors")
MAX_ATTENTION_LINES = 15


def _items(result: Item) -> list[Item]:
    data = result.get("data")
    items = data.get("data") if isinstance(data, dict) else data
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


def _pick(item: Item, fields: tuple[str, ...]) -> Item:
    return {k: item[k] for k in fields if item.get(k) not in (None, "", [], {})}


def container_issues(c: Item) -> list[str]:
    """Why a container needs a look, in display order (empty when it is fine)."""
    issues = []
    if c.get("health") == "unhealthy":
        issues.append("unhealthy")
    if c.get("state") and c.get("state") != "running":
        issues.append(str(c["state"]))
    if c.get("hasUpdate"):
        issues.append("update available")
    return issues


def project_issues(p: Item) -> list[str]:
    issues = []
    if p.get("status") and p.get("status") != "running":
        issues.append(str(p["status"]))
    if p.get("hasUpdate"):
        issues.append("update available")
    if p.get("updateErrors"):
        issues.append("update check failed")
    return issues


class StatusBoard:
    def __init__(self, runner: CliRunner) -> None:
        self.runner = runner

    def collect(self, env_id: str | None = None) -> Item:
        board: Item = {"ok": True, "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        envs = self.runner.environments()
        if not envs.get("ok"):
            return {**board, "ok": False, "error": envs.get("error") or "could not list environments",
                    "environments": []}
        board["default_env_id"] = envs.get("default_env_id")
        known: list[Item] = envs.get("environments") or []
        if env_id not in (None, ""):
            try:
                wanted = self.runner.resolve_env(env_id)
            except policy.PolicyError as exc:
                return {**board, "ok": False, "error": str(exc), "environments": []}
            known = [e for e in known if str(e.get("id")) == wanted] or [{"id": wanted, "name": wanted}]
        board["environments"] = [self._environment(e) for e in known]
        return board

    def _environment(self, env: Item) -> Item:
        out: Item = {"id": str(env.get("id")), "name": env.get("name") or str(env.get("id")),
                     "status": env.get("status")}
        if env.get("status") not in (None, "online"):
            # An offline agent can't answer; listing it would only wait for the CLI's timeout.
            return {**out, "ok": False, "error": f"environment is {env.get('status')}"}

        projects_result = self.runner.run(["projects", "list", "--all"], env_id=out["id"])
        containers_result = self.runner.run(["containers", "list", "--all"], env_id=out["id"])
        errors = [r.get("error") or r.get("message") or "request failed"
                  for r in (projects_result, containers_result) if not r.get("ok")]
        if errors:
            out.update(ok=False, error="; ".join(str(e) for e in errors))
        else:
            out["ok"] = True
        if projects_result.get("truncated") or containers_result.get("truncated"):
            out["truncated"] = True

        containers = _items(containers_result)
        by_project: dict[str, list[Item]] = {}
        loose: list[Item] = []
        for c in containers:
            row = _pick(c, CONTAINER_FIELDS)
            row["issues"] = container_issues(row)
            if c.get("project"):
                by_project.setdefault(str(c["project"]), []).append(row)
            else:
                loose.append(row)

        projects = []
        for p in _items(projects_result):
            row = _pick(p, PROJECT_FIELDS)
            row["issues"] = project_issues(row)
            row["containers"] = sorted(by_project.pop(str(p.get("name")), []), key=_name_key)
            projects.append(row)
        # Containers labelled with a compose project Arcane doesn't manage (started outside Arcane).
        for name, rows in by_project.items():
            projects.append({"name": name, "external": True, "issues": [],
                             "containers": sorted(rows, key=_name_key)})
        projects.sort(key=lambda p: (not _flagged(p), _name_key(p)))

        out["counts"] = {
            "projects": len(projects),
            "containers": len(containers),
            "running": sum(1 for c in containers if c.get("state") == "running"),
            "stopped": sum(1 for c in containers if c.get("state") and c.get("state") != "running"),
            "unhealthy": sum(1 for c in containers if c.get("health") == "unhealthy"),
            "updates": sum(1 for c in containers if c.get("hasUpdate")),
        }
        out["projects"] = projects
        out["containers"] = sorted(loose, key=lambda c: (not c["issues"], _name_key(c)))
        return out


def _name_key(row: Item) -> str:
    return str(row.get("name", "")).lower()


def _flagged(project: Item) -> bool:
    return bool(project["issues"]) or any(c["issues"] for c in project["containers"])


def render_text(board: Item) -> str:
    """A complete plain-text version of the board, for text-only clients and the model."""
    if not board.get("ok"):
        return f"Arcane status board unavailable: {board.get('error')}"
    envs = board.get("environments") or []
    lines = [f"Arcane status, {len(envs)} environment{'s' if len(envs) != 1 else ''} "
             f"(as of {board.get('generated_at')})"]
    for env in envs:
        lines.append("")
        title = f"{env.get('name')} [{env.get('id')}]"
        if "counts" not in env:
            lines.append(f"{title}: not checked, {env.get('error')}")
            continue
        n = env["counts"]
        lines.append(f"{title}: {n['running']}/{n['containers']} containers running, {n['stopped']} stopped, "
                     f"{n['unhealthy']} unhealthy, {n['updates']} with updates, {n['projects']} projects")
        if env.get("error"):
            lines.append(f"  Partial data: {env['error']}")
        if env.get("truncated"):
            lines.append("  Some items were cut to fit the output limit (MAX_OUTPUT_CHARS).")

        attention = []
        for p in env.get("projects") or []:
            if p.get("issues"):
                attention.append(f"project {p.get('name')}: {', '.join(p['issues'])}")
            for c in p.get("containers") or []:
                if c.get("issues"):
                    attention.append(f"{c.get('name')} ({p.get('name')}): {', '.join(c['issues'])}")
        for c in env.get("containers") or []:
            if c.get("issues"):
                attention.append(f"{c.get('name')}: {', '.join(c['issues'])}")
        if attention:
            lines.append("  Needs a look:")
            lines += [f"  - {a}" for a in attention[:MAX_ATTENTION_LINES]]
            if len(attention) > MAX_ATTENTION_LINES:
                lines.append(f"  - ... and {len(attention) - MAX_ATTENTION_LINES} more")
        else:
            lines.append("  Everything is running, healthy and up to date.")

        projects = sorted((p for p in env.get("projects") or [] if not p.get("external")), key=_name_key)
        if projects:
            lines.append("  Projects: " + ", ".join(
                f"{p.get('name')} {p.get('status', '?')} {p.get('running', '')}".rstrip() for p in projects))
    return "\n".join(lines)
