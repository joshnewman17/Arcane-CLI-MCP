"""Project view: one compose project's state, its containers, and (optionally) recent logs of one of them.

Fed by ``projects get <project>`` and ``containers list --all`` (filtered to the project). Logs go
through the same ``LogCollector`` as ``arcane_logs``, so LOGS_ENABLED, LOGS_EXCLUDE, redaction and
the output cap all apply. Restart, redeploy, upgrade and down are display-only hand-offs; they are
left out for this MCP server's own project.
"""

from __future__ import annotations

import re
from typing import Any

from .. import compact
from ..cli import CliRunner
from ..logs import LogCollector
from ..status import container_issues
from . import _common as common
from ._common import Item, _items, _pick

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
DEFAULT_TAIL = 100
MAX_TAIL = 500
PROJECT_FIELDS = ("name", "status", "running", "hasUpdate", "imagesWithUpdates", "updateErrors", "services")
CONTAINER_FIELDS = ("name", "state", "health", "status", "image", "ports", "hasUpdate")


def _project_data(result: Item) -> Item | None:
    data = result.get("data")
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]
    return data if isinstance(data, dict) else None


def collect(runner: CliRunner, collector: LogCollector, project: str, env_id: str | None = None,
            container: str | None = None, tail: int | None = None) -> Item:
    settings = runner.settings
    payload, env = common.envelope(runner, env_id)
    if env is None:
        return payload
    if not isinstance(project, str) or not _NAME.match(project):
        return common.failure(payload, "project must be a project name (letters, digits, '.', '_', '-')")
    payload["logs_available"] = bool(settings.logs_enabled)
    if container is not None:
        if not isinstance(container, str) or not _NAME.match(container):
            return common.failure(payload, "container must be a container name (letters, digits, '.', '_', '-')")
        if not settings.logs_enabled:
            return common.failure(payload, "logs are disabled on this server (LOGS_ENABLED=false)")
        want_tail = DEFAULT_TAIL if tail is None else tail
        if not isinstance(want_tail, int) or isinstance(want_tail, bool) or not 1 <= want_tail <= MAX_TAIL:
            return common.failure(payload, f"tail must be an integer between 1 and {MAX_TAIL}")
    if env_id in (None, ""):
        # A project that moved: the stopped copy on the default agent isn't the one the user means.
        located = common.find_home(runner, common.project_hits(project))
        if located and located.get("found"):  # not found: `projects get` below says so in its own words
            payload, env = common.envelope(runner, located["env_id"])
            if env is None:
                return payload
            payload["logs_available"] = bool(settings.logs_enabled)
            payload["located"] = located

    project_r = common.run_ro(runner, ["projects", "get", project], env)
    target = project  # what hand-offs name: the ID when the name alone is ambiguous to arcane-cli
    if not project_r.get("ok") and "multiple" in common.error_of(project_r).lower():
        try:
            target = str(runner.resolve_project(project, env)["id"])
        except LookupError as exc:
            return common.failure(payload, str(exc))
        project_r = common.run_ro(runner, ["projects", "get", target], env)
    containers_r = common.run_ro(runner, ["containers", "list", "--all"], env)
    if not project_r.get("ok"):
        return common.failure(payload, common.error_of(project_r))
    raw = _project_data(project_r)
    name = str((raw or {}).get("name") or project)
    if raw and str(raw.get("id")) != project and name.lower() != project.lower():
        # arcane-cli matched part of another project's name.
        return common.failure(payload, f"no project is named {project!r} (arcane-cli's closest match is "
                                       f"{name!r}); use the exact project name or its ID")
    info = _pick(compact.project(raw), PROJECT_FIELDS) if raw else {"name": project}
    info.setdefault("name", name)

    # Containers carry the project's name (com.docker.compose.project), even when it was looked up by ID.
    mine = [c for c in _items(containers_r) if str(c.get("project") or "").lower() == name.lower()]
    rows = []
    for c in sorted(mine, key=lambda c: str(c.get("name", "")).lower()):
        row = _pick(c, CONTAINER_FIELDS)
        row["issues"] = container_issues(row)
        rows.append(row)

    is_self = common.is_self_project(settings, name) or any(
        common.is_self_container(settings, str(r.get("name")), name) for r in rows)
    handoffs: list[Item] = []
    if not is_self:
        handoffs = [
            common.handoff("Restart project", ["projects", "restart", target], env),
            common.handoff("Redeploy project", ["projects", "redeploy", target], env),
            common.handoff("Upgrade project (pull newer images)", ["projects", "upgrade", target], env),
            common.handoff("Stop project", ["projects", "down", target], env),
        ]
    payload.update(project=info, containers=rows, handoffs=handoffs, self=is_self,
                   counts={"containers": len(rows), "running": sum(1 for r in rows if r.get("state") == "running"),
                           "issues": sum(1 for r in rows if r["issues"])})
    if containers_r.get("truncated"):
        payload["truncated"] = True
    if not containers_r.get("ok"):
        return common.failure(payload, common.error_of(containers_r))

    if container is not None:
        if container not in {str(r.get("name")) for r in rows}:
            return common.failure(payload, f"container {container!r} is not part of project {name!r}")
        res = collector.collect(container=container, env_id=env, tail=want_tail)
        if not res.get("ok"):
            return common.failure(payload, str(res.get("error") or "could not read logs"))
        section = (res.get("logs") or [{}])[0]
        logs: Item = {"container": container, "tail": want_tail, "lines": section.get("lines") or [],
                      "matched": section.get("matched")}
        for key in ("truncated", "scan_truncated"):
            if section.get(key):
                logs[key] = section[key]
        payload["logs"] = logs
    return payload


def render_text(p: Item) -> str:
    if "project" not in p:
        where = " ".join(common.located_lines(p))
        return f"Project view unavailable: {p.get('error')}" + (f" {where}" if where else "")
    info, n = p["project"], p["counts"]
    head = f"Project {info.get('name')} in {p.get('env_name')}: {info.get('status', '?')} {info.get('running', '')}".rstrip()
    if info.get("hasUpdate"):
        head += ", update available"
    if info.get("updateErrors"):
        head += ", update check failed"
    lines = [head + f" ({n['containers']} containers, {n['issues']} need a look)"]
    lines += common.located_lines(p)
    if p.get("error"):
        lines.append(f"Problem: {p['error']}")
    for c in p["containers"]:
        issues = f" [{', '.join(c['issues'])}]" if c["issues"] else ""
        lines.append(f"- {c.get('name')}: {c.get('status') or c.get('state')}, {c.get('image', '?')}{issues}")
    if not p["containers"]:
        lines.append("No containers found for this project.")
    logs = p.get("logs")
    if logs:
        lines.append(f"Logs for {logs['container']} (last {logs['tail']} lines, {len(logs['lines'])} returned):")
        lines += logs["lines"] or ["(no log lines)"]
        for key in ("truncated", "scan_truncated"):
            if logs.get(key):
                lines.append(f"Note: {logs[key]}")
    if p["self"]:
        lines.append("This is the MCP server's own project: change it from the Arcane UI.")
    elif p["handoffs"]:
        lines.append("Commands (shown, not run):")
        lines += [f"- {h['label']} [{h['approval']}]: {common.handoff_text(h)}" for h in p["handoffs"]]
    if not p.get("logs_available"):
        lines.append("Logs are disabled on this server.")
    return "\n".join(lines)
