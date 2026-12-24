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
from .screens._common import NameFilter, _items, _pick, group_check_failures  # noqa: F401 - re-exported here
from .screens.updates import is_moving_tag

Item = dict[str, Any]

CONTAINER_FIELDS = ("name", "image", "image_untagged", "state", "status", "health", "hasUpdate")
PROJECT_FIELDS = ("name", "status", "running", "hasUpdate", "imagesWithUpdates", "updateErrors", "updateError",
                  "updateErrorCause", "updateErrorLabel")
MAX_ATTENTION_LINES = 15
MAX_MATCH_LINES = 30  # with a filter, each matching container gets a line (state, health, image)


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
    # A failed update check is reported once per cause for the whole environment (check_failures), not as an
    # issue on every project it touched: one registry outage would otherwise flag half the board.
    return issues


class StatusBoard:
    def __init__(self, runner: CliRunner) -> None:
        self.runner = runner

    def collect(self, env_id: str | None = None, project: str | None = None,
                container: str | None = None) -> Item:
        board: Item = {"ok": True, "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        try:
            names = NameFilter(project, container)
        except policy.PolicyError as exc:
            return {**board, "ok": False, "error": str(exc), "environments": []}
        if names:
            board["filter"] = names.as_dict()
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
        board["environments"] = [self._environment(e, names) for e in known]
        _mark_moves(board["environments"])
        return board

    def _environment(self, env: Item, names: NameFilter | None = None) -> Item:
        names = names or NameFilter()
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

        # With a filter, everything below (lists and counts) is about the matching items only.
        containers = [c for c in _items(containers_result) if names.container_ok(c.get("name"), c.get("project"))]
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
            if not names.project_ok(p.get("name")):
                continue
            if names.container and str(p.get("name")) not in by_project:
                continue  # a container filter keeps only projects with a matching container
            row = _pick(p, PROJECT_FIELDS)
            row["issues"] = project_issues(row)
            row["containers"] = sorted(by_project.pop(str(p.get("name")), []), key=_name_key)
            projects.append(row)
        # Containers labelled with a compose project Arcane doesn't manage (started outside Arcane).
        for name, rows in by_project.items():
            projects.append({"name": name, "external": True, "issues": [],
                             "containers": sorted(rows, key=_name_key)})
        projects.sort(key=lambda p: (not _flagged(p), _name_key(p)))

        out["projects"] = projects
        out["containers"] = sorted(loose, key=lambda c: (not c["issues"], _name_key(c)))
        out["check_failures"] = [{k: g[k] for k in ("cause", "label", "advice", "count", "names")}
                                 for g in group_check_failures([p for p in projects if p.get("updateErrors")])]
        out["counts"] = _counts(out)
        return out


def _counts(env: Item) -> Item:
    """The tiles: computed from the rows, so later passes (moves) only have to change the rows."""
    projects, loose = env.get("projects") or [], env.get("containers") or []
    containers = [c for p in projects for c in p.get("containers") or []] + loose
    managed = [p for p in projects if not p.get("external")]
    here = [p for p in managed if not p.get("runs_on")]  # a stopped copy of a project running elsewhere isn't down
    # A project's update counts on its own only when none of its containers already shows it
    # (a stopped project has no containers, so its update would otherwise be missed).
    project_updates = sum(1 for p in here
                          if p.get("hasUpdate") and not any(c.get("hasUpdate") for c in p["containers"]))
    counts = {
        "projects": len(projects),
        "containers": len(containers),
        "running": sum(1 for c in containers if c.get("state") == "running"),
        "stopped": sum(1 for c in containers if c.get("state") and c.get("state") != "running"),
        "projects_down": sum(1 for p in here if p.get("status") and p.get("status") != "running"),
        "unhealthy": sum(1 for c in containers if c.get("health") == "unhealthy"),
        "updates": sum(1 for c in containers if c.get("hasUpdate")) + project_updates,
        # Same items as the "Needs a look" list: projects with their own issues, containers, then one per
        # failed-check cause.
        "attention": sum(1 for p in projects if p["issues"]) + sum(1 for c in containers if c.get("issues"))
        + len(env.get("check_failures") or []),
    }
    if env.get("elsewhere"):
        counts["elsewhere"] = len(env["elsewhere"])
    return counts


def _mark_moves(envs: list[Item]) -> None:
    """A stopped project whose namesake runs on another agent: a copy left after a move, or one not started yet.

    Its row gets ``runs_on`` (the other agents' names) and loses its issues, so it doesn't count as down or
    as needing a look; the environment lists them in ``elsewhere``. Only a *running* namesake counts, and the
    pair is always shown, so a name clash can't hide an outage silently.
    """
    running: dict[str, list[tuple[str, str]]] = {}
    for env in envs:
        for p in env.get("projects") or []:
            if not p.get("external") and p.get("status") == "running":
                running.setdefault(str(p.get("name")).lower(), []).append((str(env.get("id")), str(env.get("name"))))
    for env in envs:
        if "counts" not in env:
            continue
        moved = []
        for p in env.get("projects") or []:
            if p.get("external") or not p.get("status") or p.get("status") == "running":
                continue
            others = [name for eid, name in running.get(str(p.get("name")).lower(), []) if eid != str(env.get("id"))]
            if not others:
                continue
            p["runs_on"] = others
            p["issues"] = []
            for c in p.get("containers") or []:
                c["issues"] = [i for i in c.get("issues") or [] if i == "unhealthy"]
            moved.append({"name": p.get("name"), "runs_on": others})
        if moved:
            env["elsewhere"] = sorted(moved, key=lambda m: str(m["name"]).lower())
            env["projects"].sort(key=lambda p: (not _flagged(p), bool(p.get("runs_on")), _name_key(p)))
            env["counts"] = _counts(env)


def _name_key(row: Item) -> str:
    return str(row.get("name", "")).lower()


def _flagged(project: Item) -> bool:
    return bool(project["issues"]) or any(c["issues"] for c in project["containers"])


def render_text(board: Item) -> str:
    """A complete plain-text version of the board, for text-only clients and the model."""
    if not board.get("ok"):
        return f"Arcane status unavailable: {board.get('error')}"
    envs = board.get("environments") or []
    lines = [f"Arcane status, {len(envs)} environment{'s' if len(envs) != 1 else ''} "
             f"(as of {board.get('generated_at')})"]
    names = NameFilter(**board["filter"]) if board.get("filter") else None
    if names:
        lines.append(f"Filtered: only items whose {names.describe()}.")
    no_match = []
    for env in envs:
        title = f"{env.get('name')} [{env.get('id')}]"
        if "counts" not in env:
            lines += ["", f"{title}: not checked, {env.get('error')}"]
            continue
        n = env["counts"]
        if names and not n["projects"] and not n["containers"] and not env.get("error"):
            no_match.append(title)  # said once at the end, so the matches stay on top
            continue
        lines.append("")
        down = f"{n['projects_down']} project{'s' if n['projects_down'] != 1 else ''} down, " \
            if n.get("projects_down") else ""
        lines.append(f"{title}: {n['running']}/{n['containers']} containers running, {n['stopped']} stopped, "
                     f"{down}{n['unhealthy']} unhealthy, {n['updates']} with updates, {n['projects']} projects")
        if env.get("error"):
            lines.append(f"  Partial data: {env['error']}")
        if env.get("truncated"):
            lines.append("  Some items were cut to fit the output limit (MAX_OUTPUT_CHARS).")

        attention = [f"update checks: {g['label']} on the last check ({g['count']} project"
                     f"{'s' if g['count'] != 1 else ''}: {', '.join(g['names'][:8])}"
                     f"{' and more' if g['count'] > 8 else ''}). {g['advice']}"
                     for g in env.get("check_failures") or []]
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
            lines.append("  Everything " + ("that matches " if names else "")
                         + "is running, healthy and up to date.")

        if env.get("elsewhere"):
            lines.append("  Stopped here but running on another agent (a copy left after a move, or one not started "
                         "yet; review before removing either): "
                         + ", ".join(f"{m['name']} (runs on {', '.join(m['runs_on'])})" for m in env["elsewhere"]))

        if names:
            # A question about one app ("what version of Frigate?") needs each match's image, not just counts.
            matches = _match_lines(env)
            if matches:
                lines.append("  Matching containers:")
                lines += [f"  - {m}" for m in matches[:MAX_MATCH_LINES]]
                if len(matches) > MAX_MATCH_LINES:
                    lines.append(f"  - ... and {len(matches) - MAX_MATCH_LINES} more")

        projects = sorted((p for p in env.get("projects") or [] if not p.get("external")), key=_name_key)
        if projects:
            lines.append("  Projects: " + ", ".join(
                f"{p.get('name')} {p.get('status', '?')} {p.get('running', '')}".rstrip()
                + (f" (runs on {', '.join(p['runs_on'])})" if p.get("runs_on") else "") for p in projects))
    if no_match:
        lines += ["", "No match in " + ", ".join(no_match) + "."]
        if len(no_match) == len(envs):
            lines.append("Nothing matches the filter. Try a shorter name, or project= instead of container= "
                         "(or the other way round).")
    return "\n".join(lines)


def _match_lines(env: Item) -> list[str]:
    rows = [(c, p.get("name")) for p in env.get("projects") or [] for c in p.get("containers") or []]
    rows += [(c, None) for c in env.get("containers") or []]
    out = []
    for c, project_name in rows:
        where = f" ({project_name})" if project_name else ""
        state = c.get("status") or c.get("state") or "?"
        image = c.get("image")
        if image:
            note = ", a moving tag, so the tag is not a version number" if is_moving_tag(image) else ""
            state += f", image {image}{note}"
        out.append(f"{c.get('name')}{where}: {state}")
    return out
