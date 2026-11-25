"""Update review: what has a newer image, how risky each update is, and what to run for it.

Fed by ``containers list --all``, ``projects list --all`` and ``jobs list`` (all read-only). Risk tags
are heuristics copied from the arcane-safe-updates playbook; they say "look closer", not "unsafe".
"""

from __future__ import annotations

import re

from .. import policy
from ..cli import CliRunner
from ..config import Settings
from . import _common as common
from ._common import Item, _items

MAX_UPDATE_ROWS = 100
MOVING_TAGS = frozenset({"latest", "stable", "nightly", "dev", "edge"})
_MOVING_PREFIX = re.compile(r"^(main|develop)(-|$)")
_DATABASE = re.compile(r"postgres|mysql|mariadb|mongo|redis")
_INFRA = re.compile(r"traefik|caddy|nginx-proxy|cloudflared|pihole|adguard|authelia|authentik")


def split_image(ref: str) -> tuple[str, str | None]:
    """``(basename, tag)`` of an image reference; the tag is None when the reference has none."""
    ref = ref.split("@", 1)[0]
    name, sep, tag = ref.rpartition(":")
    if not sep or "/" in tag:  # no colon, or the colon belongs to a registry port
        name, tag = ref, None
    return name.rsplit("/", 1)[-1].lower(), (tag or None)


def is_moving_tag(image: str) -> bool:
    """True when the image's tag follows a branch (latest, stable, nightly, main-...) or there is no tag."""
    tag = split_image(image)[1]
    return tag is None or tag.lower() in MOVING_TAGS or bool(_MOVING_PREFIX.match(tag.lower()))


def risk_tags(image: str | None) -> list[str]:
    if not image:
        return []
    base, _tag = split_image(image)
    tags = []
    if is_moving_tag(image):
        tags.append("moving tag")
    if _DATABASE.search(base):
        tags.append("database")
    if _INFRA.search(base):
        tags.append("core infra")
    return tags


def _rank(item: Item) -> int:
    risk = item["risk"]
    return 2 if "core infra" in risk else 1 if "database" in risk else 0


def _auto_update(result: Item) -> Item | None:
    data = result.get("data")
    jobs = data.get("jobs") if isinstance(data, dict) else None
    for job in jobs if isinstance(jobs, list) else []:
        if isinstance(job, dict) and job.get("id") == "auto-update":
            return {"enabled": bool(job.get("enabled")), "unmet": list(job.get("unmetPrerequisites") or [])}
    return None


def collect(runner: CliRunner, env_id: str | None = None, project: str | None = None,
            container: str | None = None) -> Item:
    settings: Settings = runner.settings
    payload, env = common.envelope(runner, env_id)
    if env is None:
        return payload
    try:
        names = common.NameFilter(project, container)
    except policy.PolicyError as exc:
        return common.failure(payload, str(exc))
    if names:
        payload["filter"] = names.as_dict()
    containers_r = common.run_ro(runner, ["containers", "list", "--all"], env)
    projects_r = common.run_ro(runner, ["projects", "list", "--all"], env)
    jobs_r = common.run_ro(runner, ["jobs", "list"], env)

    errors = [common.error_of(r) for r in (containers_r, projects_r) if not r.get("ok")]
    containers, projects = common.filter_lists(names, _items(containers_r), _items(projects_r))
    managed = {str(p.get("name")): p for p in projects}
    flagged_projects = {n for n, p in managed.items() if p.get("hasUpdate") or p.get("updateErrors")}

    items: list[Item] = []
    untagged: list[Item] = []
    by_project: dict[str, list[Item]] = {}
    for c in containers:
        name, project = str(c.get("name") or "?"), c.get("project")
        if c.get("image_untagged"):
            untagged.append({"name": name, "image": c.get("image"), **({"project": project} if project else {})})
        if not (c.get("hasUpdate") or c.get("updateError")):
            continue
        if project and str(project) in flagged_projects:
            by_project.setdefault(str(project), []).append(c)
            continue
        items.append(_container_item(settings, c, env))

    for name in sorted(flagged_projects):
        items.append(_project_item(settings, name, managed[name], by_project.get(name, []), env))

    items.sort(key=lambda i: (_rank(i), i["name"].lower()))
    # One per thing to update: a project counts once (even with no containers, e.g. a stopped one),
    # and a container only when it isn't already covered by its project. Check errors aren't updates.
    to_update = sum(1 for c in containers if c.get("hasUpdate") and str(c.get("project")) not in flagged_projects) \
        + sum(1 for n in flagged_projects
              if managed[n].get("hasUpdate") or any(c.get("hasUpdate") for c in by_project.get(n, [])))
    counts = {"updates": to_update,
              "containers": sum(1 for c in containers if c.get("hasUpdate")),
              "risky": sum(1 for i in items if i["risk"]),
              "errors": sum(1 for i in items if i.get("updateError")),
              "untagged": len(untagged)}
    payload.update(items=items[:MAX_UPDATE_ROWS], untagged=untagged[:MAX_UPDATE_ROWS], counts=counts,
                   auto_update=_auto_update(jobs_r) if jobs_r.get("ok") else None)
    if len(items) > MAX_UPDATE_ROWS or any(r.get("truncated") for r in (containers_r, projects_r)):
        payload["truncated"] = True
    if errors:
        payload.update(ok=False, error="; ".join(errors))
    return payload


def _container_item(settings: Settings, c: Item, env: str) -> Item:
    name, project = str(c.get("name") or "?"), c.get("project")
    is_self = common.is_self_container(settings, name, str(project) if project else None)
    item: Item = {"kind": "container", "name": name, "image": c.get("image") or "",
                  "risk": risk_tags(c.get("image")), "self": is_self,
                  "handoff": common.handoff(f"Update {name}", ["containers", "update", name], env,
                                            self_target=is_self)}
    for key in ("project", "latestVersion", "updateError", "autoUpdate"):
        if c.get(key) not in (None, "", [], {}):
            item[key] = c[key]
    return item


def _project_item(settings: Settings, name: str, p: Item, updating: list[Item], env: str) -> Item:
    images = [str(c["image"]) for c in updating if c.get("image")]
    risk: list[str] = []
    for image in images:
        risk += [t for t in risk_tags(image) if t not in risk]
    errors = [str(c["updateError"]) for c in updating if c.get("updateError")]
    is_self = common.is_self_project(settings, name) or any(
        common.is_self_container(settings, str(c.get("name") or ""), name) for c in updating)
    item: Item = {"kind": "project", "name": name, "project": name, "image": ", ".join(images[:3]),
                  "risk": risk, "self": is_self, "containers": [str(c.get("name")) for c in updating],
                  "handoff": common.handoff(f"Upgrade {name}", ["projects", "upgrade", name], env,
                                            self_target=is_self)}
    latest = next((c["latestVersion"] for c in updating if c.get("latestVersion")), None)
    if latest:
        item["latestVersion"] = latest
    if errors:
        item["updateError"] = errors[0]
    elif p.get("updateErrors"):
        item["updateError"] = f"{p['updateErrors']} image update check(s) failed"
    return item


def render_text(p: Item) -> str:
    if "counts" not in p:
        return f"Update review unavailable: {p.get('error')}"
    n = p["counts"]
    lines = [f"Updates in {p.get('env_name')}: {n['updates']} to update ({n.get('containers', 0)} containers), "
             f"{n['risky']} risky, {n['errors']} check errors"]
    if common.filter_line(p):
        lines.append(common.filter_line(p))
    if p.get("error"):
        lines.append(f"Partial data: {p['error']}")
    for i in p.get("items") or []:
        where = f" ({i['project']})" if i.get("project") and i["kind"] == "container" else \
            " (project)" if i["kind"] == "project" else ""
        latest = i.get("latestVersion") or "newer image"
        risk = f" [{', '.join(i['risk'])}]" if i["risk"] else ""
        err = f" (check failed: {i['updateError']})" if i.get("updateError") else ""
        image = i["image"] or ("its images" if i["kind"] == "project" else "?")
        lines.append(f"- {i['name']}{where}: {image} -> {latest}{risk}{err} | run: "
                     f"{common.handoff_text(i['handoff'])}")
    if not p.get("items"):
        lines.append("Everything that matches is up to date." if p.get("filter") else "Everything is up to date.")
    if p.get("truncated"):
        lines.append("Some items were cut to fit the output limit.")
    if p.get("untagged"):
        lines.append("Untagged images (Arcane can't check them for updates): "
                     + ", ".join(f"{u['name']} ({u['image']})" for u in p["untagged"]))
    auto = p.get("auto_update")
    if auto:
        unmet = f" (needs: {', '.join(auto['unmet'])})" if auto["unmet"] else ""
        lines.append(f"Auto-update job: {'on' if auto['enabled'] else 'off'}{unmet}")
    lines.append("Risk tags are heuristics (moving tag, database, core infra); follow the arcane-safe-updates "
                 "playbook before running anything.")
    return "\n".join(lines)
