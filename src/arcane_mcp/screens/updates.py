"""Update review: what has a newer image, how risky each update is, and what to run for it.

Fed by ``containers list --all``, ``projects list --all``, ``jobs list`` and ``activities list --status failed``
(all read-only). Risk levels and notes are heuristics from the arcane-safe-updates playbook; they say "look
closer", not "unsafe".

Each item gets a ``level`` (low / medium / high) from what kind of update it is (``updateType``: a new digest of the
same tag, or a different tag), the kind of image (database, core infrastructure) and whether its tag moves. A
Postgres major-version change is never offered as an update ("needs migration"). Items also say when Arcane last
checked them (``checkedAt``, ``stale`` past UPDATE_STALE_MINUTES), which other items share their image, whether a
project is stopped or has a container-name conflict, and the last failed automatic update.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from .. import policy
from ..cli import CliRunner
from ..config import Settings
from . import _common as common
from ._common import Item, _items

MAX_UPDATE_ROWS = 100
MOVING_TAGS = frozenset({"latest", "stable", "nightly", "dev", "edge"})
# Moving tags that track unreleased builds: an update there is an unreviewed snapshot.
PRERELEASE_TAGS = frozenset({"nightly", "dev", "edge"})
_MOVING_PREFIX = re.compile(r"^(main|develop)(-|$)")
_DATABASE = re.compile(r"postgres|postgis|timescale|mysql|mariadb|mongo|redis")
_POSTGRES = re.compile(r"postgres|postgis|timescale")
_INFRA = re.compile(r"traefik|caddy|nginx-proxy|cloudflared|pihole|adguard|authelia|authentik")
_MAJOR = re.compile(r"^v?(\d+)")
_NAME_CONFLICT = re.compile(r'container name \\?"/?([\w.-]+)\\?" is already in use')
LEVELS = ("low", "medium", "high")
FAILED_ACTIVITY_LIMIT = 50
_UPDATE_ACTIVITY_TYPES = {"auto_update", "project_deploy", "project_redeploy", "container_redeploy"}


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


def is_database(image: str | None) -> bool:
    return bool(image) and bool(_DATABASE.search(split_image(image)[0]))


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


def _major(version: str | None) -> int | None:
    m = _MAJOR.match(str(version or "").strip())
    return int(m.group(1)) if m else None


def major_change(image: str | None, current: str | None, latest: str | None) -> tuple[int, int] | None:
    """``(from, to)`` when an update moves to another major version (from the versions, else the tag)."""
    old = _major(current) if _major(current) is not None else _major(split_image(image or "")[1])
    new = _major(latest)
    return (old, new) if old is not None and new is not None and old != new else None


def assess(image: str | None, update_type: str | None = None, current: str | None = None,
           latest: str | None = None) -> Item:
    """``{level, notes, migration?}`` for one image's update. Heuristic only."""
    if not image:
        return {"level": "medium", "notes": []}
    base, tag = split_image(image)
    moving, db, infra = is_moving_tag(image), bool(_DATABASE.search(base)), bool(_INFRA.search(base))
    notes: list[str] = []
    level = 0 if update_type == "digest" else 1  # a rebuild of the same tag vs. a new tag (or unknown)
    if update_type == "digest":
        notes.append("same tag, new build")
    elif update_type == "tag":
        notes.append("new tag")
    if moving:
        notes.append("moving tag")
        if (tag or "").lower() in PRERELEASE_TAGS or _MOVING_PREFIX.match((tag or "").lower()):
            level = max(level, 1)
            notes.append("pre-release build")
    out: Item = {}
    jump = major_change(image, current, latest)
    if db:
        notes.append("database")
        if moving:  # a database on :latest can be any version next, including a new major
            level = 2
            notes.append("database on a moving tag can jump major versions")
        elif update_type != "digest":
            level = 2
    if jump:
        level = 2
        notes.append(f"major version {jump[0]} -> {jump[1]}")
        if _POSTGRES.search(base):
            out["migration"] = (f"Postgres {jump[0]} -> {jump[1]} won't start on the old data directory: it needs "
                                "a dump and restore (or pg_upgrade), not an image update. See "
                                "https://www.postgresql.org/docs/current/upgrading.html")
    if infra:
        level = max(level + 1, 1)
        notes.append("core infra")
    return {"level": LEVELS[min(level, 2)], "notes": notes, **out}


def backup_hint(name: str, image: str | None) -> str | None:
    """A dump command for a database container, to run on the Docker host before updating it.

    arcane-cli has no exec command, so this is never a hand-off: the user runs it themselves."""
    base = split_image(image or "")[0]
    stamp = "$(date +%Y%m%d-%H%M)"
    if _POSTGRES.search(base):
        cmd = f"docker exec {name} sh -c 'pg_dumpall -U \"${{POSTGRES_USER:-postgres}}\"' > {name}-{stamp}.sql"
    elif "mariadb" in base or "mysql" in base:
        tool = "mariadb-dump" if "mariadb" in base else "mysqldump"
        cmd = (f"docker exec {name} sh -c '{tool} --all-databases -uroot "
               f"-p\"${{MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}}\"' > {name}-{stamp}.sql")
    elif "mongo" in base:
        cmd = f"docker exec {name} mongodump --archive > {name}-{stamp}.archive"
    elif "redis" in base:
        cmd = f"docker exec {name} redis-cli SAVE  # then copy dump.rdb out of its data volume"
    else:
        return None
    return cmd


def _rank(item: Item) -> int:
    notes = item["risk"]
    return 2 if "core infra" in notes else 1 if "database" in notes else 0


def _auto_update(result: Item) -> Item | None:
    data = result.get("data")
    jobs = data.get("jobs") if isinstance(data, dict) else None
    for job in jobs if isinstance(jobs, list) else []:
        if isinstance(job, dict) and job.get("id") == "auto-update":
            return {"enabled": bool(job.get("enabled")), "unmet": list(job.get("unmetPrerequisites") or [])}
    return None


def _age_minutes(stamp: Any, now: datetime) -> int | None:
    if not isinstance(stamp, str) or not stamp:
        return None
    try:
        then = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    if then.tzinfo is None:
        then = then.replace(tzinfo=timezone.utc)
    return max(int((now - then).total_seconds() // 60), 0)


def _failures(result: Item) -> dict[str, Item]:
    """The newest failed update-type activity per resource name (``activities list`` compact rows)."""
    out: dict[str, Item] = {}
    for a in _items(result):
        if str(a.get("type")) not in _UPDATE_ACTIVITY_TYPES:
            continue
        name = str(a.get("resourceName") or "")
        when = a.get("lastAt") or a.get("startedAt")
        entry = {k: v for k, v in (("type", a.get("type")), ("at", when), ("message", a.get("error") or a.get("message")),
                                   ("repeated", a.get("repeated")), ("id", a.get("id"))) if v}
        if name and name not in out:
            out[name] = entry
    return out


def collect(runner: CliRunner, env_id: str | None = None, project: str | None = None,
            container: str | None = None) -> Item:
    settings: Settings = runner.settings
    located = None
    if env_id in (None, "") and (project or container):
        try:
            located = common.find_home(runner, lambda ps, cs: common.name_hits(common.NameFilter(project, container),
                                                                               ps, cs))
        except policy.PolicyError:
            located = None  # the filter is reported below
        if located and located.get("found"):
            env_id = located["env_id"]
    payload, env = common.envelope(runner, env_id)
    if env is None:
        return payload
    if located:
        payload["located"] = located
    try:
        names = common.NameFilter(project, container)
    except policy.PolicyError as exc:
        return common.failure(payload, str(exc))
    if names:
        payload["filter"] = names.as_dict()
    containers_r = common.run_ro(runner, ["containers", "list", "--all"], env)
    projects_r = common.run_ro(runner, ["projects", "list", "--all"], env)
    jobs_r = common.run_ro(runner, ["jobs", "list"], env)
    failed_r = common.run_ro(runner, ["activities", "list", "--status", "failed", "--limit",
                                      str(FAILED_ACTIVITY_LIMIT)], env)

    errors = [common.error_of(r) for r in (containers_r, projects_r) if not r.get("ok")]
    all_containers = _items(containers_r)
    containers, projects = common.filter_lists(names, all_containers, _items(projects_r))
    managed = {str(p.get("name")): p for p in projects}
    flagged_projects = {n for n, p in managed.items() if p.get("hasUpdate") or p.get("updateErrors")}
    failures = _failures(failed_r) if failed_r.get("ok") else {}
    ctx = _Context(settings, env, datetime.now(timezone.utc), all_containers, failures)

    items: list[Item] = []
    untagged: list[Item] = []
    # A failed check is not an update: with no update known it goes to `unchecked`, grouped by cause,
    # never to `items` with an Upgrade hand-off.
    unchecked: list[Item] = []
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
        if c.get("hasUpdate"):
            items.append(_container_item(ctx, c))
        else:
            unchecked.append(_unchecked(c, "container", name, [str(c.get("image") or "")]))

    for name in sorted(flagged_projects):
        p, updating = managed[name], by_project.get(name, [])
        if p.get("hasUpdate") or any(c.get("hasUpdate") for c in updating):
            items.append(_project_item(ctx, name, p, updating))
        else:
            source = next((c for c in updating if c.get("updateError")), p)
            unchecked.append(_unchecked(source, "project", name, [str(c.get("image") or "") for c in updating],
                                        stopped=_is_stopped(p), errors=p.get("updateErrors")))

    _link_shared_images(items)
    items.sort(key=lambda i: (_rank(i), i["name"].lower()))
    # One per thing to update: a project counts once (even with no containers, e.g. a stopped one),
    # and a container only when it isn't already covered by its project. Check errors aren't updates.
    to_update = sum(1 for c in containers if c.get("hasUpdate") and str(c.get("project")) not in flagged_projects) \
        + sum(1 for n in flagged_projects
              if managed[n].get("hasUpdate") or any(c.get("hasUpdate") for c in by_project.get(n, [])))
    counts = {"updates": to_update,
              "containers": sum(1 for c in containers if c.get("hasUpdate")),
              "risky": sum(1 for i in items if i["level"] == "high"),
              "by_level": {lvl: sum(1 for i in items if i["level"] == lvl) for lvl in LEVELS},
              "errors": sum(1 for i in items if i.get("updateError")) + len(unchecked),
              "unchecked": len(unchecked),
              "stale": sum(1 for i in items if i.get("stale")),
              "blocked": sum(1 for i in items if i.get("blockers")),
              "untagged": len(untagged)}
    failures = common.group_check_failures([*items, *unchecked])
    for g in failures:
        images = sorted({img for r in [*items, *unchecked] if r["name"] in g["names"]
                         for img in r.get("check_images") or [] if img})
        if images:
            g["recheck"] = common.handoff("Re-check these", ["images", "updates", "check", *images[:3]], env)
    for r in unchecked:
        r.pop("check_images", None)
    payload.update(items=items[:MAX_UPDATE_ROWS], untagged=untagged[:MAX_UPDATE_ROWS], counts=counts,
                   unchecked=unchecked[:MAX_UPDATE_ROWS], check_failures=failures,
                   matched=bool(containers or projects),
                   auto_update=_auto_update(jobs_r) if jobs_r.get("ok") else None,
                   stale_after_minutes=settings.update_stale_minutes)
    if len(items) > MAX_UPDATE_ROWS or len(unchecked) > MAX_UPDATE_ROWS or any(r.get("truncated") for r in (containers_r, projects_r)):
        payload["truncated"] = True
    if errors:
        payload.update(ok=False, error="; ".join(errors))
    return payload


def _is_stopped(p: Item) -> bool:
    return str(p.get("status") or "").lower() not in ("running", "") and str(p.get("running", "")).startswith("0/")


def _unchecked(source: Item, kind: str, name: str, images: list[str], *, stopped: bool = False,
               errors: Any = None) -> Item:
    """An item whose update check failed and that has no known update: what failed, never a hand-off."""
    error = source.get("updateError") or (f"{errors} image update check(s) failed" if errors else "update check failed")
    row: Item = {"kind": kind, "name": name, "updateError": error,
                 "updateErrorCause": source.get("updateErrorCause") or "other",
                 "updateErrorLabel": source.get("updateErrorLabel") or "update check failed",
                 "check_images": [i for i in images if i]}
    if kind == "container" and source.get("project"):
        row["project"] = source["project"]
    if images and any(images):
        row["image"] = ", ".join(i for i in images[:3] if i)
    if stopped:
        row["stopped"] = True
    return row


class _Context:
    def __init__(self, settings: Settings, env: str, now: datetime, containers: list[Item],
                 failures: dict[str, Item]) -> None:
        self.settings, self.env, self.now, self.failures = settings, env, now, failures
        # Every container by name (unfiltered), to spot name conflicts with a project's services.
        self.by_name = {str(c.get("name") or "").lstrip("/"): c for c in containers if c.get("name")}


def _checked(ctx: _Context, item: Item, stamp: Any, images: list[str]) -> None:
    """``checkedAt`` / ``stale`` and, for a stale flag, a re-check hand-off (``images updates check``)."""
    age = _age_minutes(stamp, ctx.now)
    if age is None:
        return
    item["checkedAt"] = stamp
    item["checkedMinutesAgo"] = age
    if age > ctx.settings.update_stale_minutes and images:
        item["stale"] = True
        item["recheck"] = common.handoff(f"Re-check {item['name']}", ["images", "updates", "check", *images[:3]],
                                         ctx.env)


def _container_item(ctx: _Context, c: Item) -> Item:
    name, project = str(c.get("name") or "?"), c.get("project")
    image = c.get("image") or ""
    is_self = common.is_self_container(ctx.settings, name, str(project) if project else None)
    risk = assess(image, c.get("updateType"), c.get("currentVersion"), c.get("latestVersion"))
    item: Item = {"kind": "container", "name": name, "image": image, "level": risk["level"],
                  "risk": risk["notes"], "self": is_self,
                  "handoff": common.handoff(f"Update {name}", ["containers", "update", name], ctx.env,
                                            self_target=is_self)}
    for key in ("project", "updateType", "currentVersion", "latestVersion", "updateError", "updateErrorCause",
                "updateErrorLabel", "autoUpdate"):
        if c.get(key) not in (None, "", [], {}):
            item[key] = c[key]
    _finish(ctx, item, risk, [(name, image)], c.get("checkedAt"), [image] if image else [])
    return item


def _project_item(ctx: _Context, name: str, p: Item, updating: list[Item]) -> Item:
    # Per-service details from the project when it has them (a stopped project has no containers).
    service_updates = [s for s in p.get("serviceUpdates") or [] if isinstance(s, dict)]
    images = [str(c["image"]) for c in updating if c.get("image")] or \
        [str(s["image"]) for s in service_updates if s.get("image")]
    sources = updating or service_updates
    level, notes, migration = 0, [], None
    for src in sources:
        risk = assess(src.get("image"), src.get("updateType"), src.get("currentVersion"), src.get("latestVersion"))
        level = max(level, LEVELS.index(risk["level"]))
        notes += [t for t in risk["notes"] if t not in notes]
        migration = migration or risk.get("migration")
    if not sources:
        level = 1  # nothing known about what changes
    is_self = common.is_self_project(ctx.settings, name) or any(
        common.is_self_container(ctx.settings, str(c.get("name") or ""), name) for c in updating)
    item: Item = {"kind": "project", "name": name, "project": name, "image": ", ".join(images[:3]),
                  "level": LEVELS[level], "risk": notes, "self": is_self,
                  "containers": [str(c.get("name")) for c in updating],
                  "handoff": common.handoff(f"Upgrade {name}", ["projects", "upgrade", name], ctx.env,
                                            self_target=is_self)}
    first = next((s for s in sources if s.get("latestVersion")), None)
    if first:
        item["latestVersion"] = first["latestVersion"]
        if first.get("currentVersion"):
            item["currentVersion"] = first["currentVersion"]
    erred = next((c for c in updating if c.get("updateError")), None) or (p if p.get("updateError") else None)
    if erred:
        item["updateError"] = str(erred["updateError"])
        for key in ("updateErrorCause", "updateErrorLabel"):
            if erred.get(key):
                item[key] = erred[key]
    elif p.get("updateErrors"):
        item["updateError"] = f"{p['updateErrors']} image update check(s) failed"
    if _is_stopped(p):
        item["stopped"] = True
        item["risk"] = [*item["risk"], "stopped: upgrade will start it"]
    conflicts = _name_conflicts(ctx, name, p)
    if conflicts:
        item["conflicts"] = conflicts
    members = [(str(c.get("name")), str(c.get("image") or "")) for c in updating] or \
        [(str(s.get("service")), str(s.get("image") or "")) for s in service_updates]
    _finish(ctx, item, {"migration": migration}, members, p.get("checkedAt"), images)
    return item


def _name_conflicts(ctx: _Context, project: str, p: Item) -> list[str]:
    """Explicit container names in the project's services that another container already uses."""
    found = []
    for s in p.get("services") or []:
        cname = s.get("container") if isinstance(s, dict) else None
        other = ctx.by_name.get(str(cname)) if cname else None
        if other is not None and str(other.get("project") or "") != project:
            found.append(str(cname))
    return found


def _finish(ctx: _Context, item: Item, risk: Item, members: list[tuple[str, str]], checked: Any,
            images: list[str]) -> None:
    """Shared by both item kinds: check age, last failure, blockers, database backup."""
    _checked(ctx, item, checked, images)
    failure = ctx.failures.get(item["name"])
    if failure:
        item["lastFailure"] = failure
        m = _NAME_CONFLICT.search(str(failure.get("message") or ""))
        if m and m.group(1) not in item.get("conflicts", []):
            item["conflicts"] = [*item.get("conflicts", []), m.group(1)]
    blockers = []
    if risk.get("migration"):
        blockers.append(risk["migration"])
        item["migration"] = True
    for cname in item.get("conflicts", []):
        blockers.append(f"Container name '{cname}' is already used by another container, so this upgrade fails "
                        "until one of them is renamed or removed.")
    if blockers:
        item["blockers"] = blockers
        item["level"] = "high"
        item.pop("handoff", None)  # nothing to run until it's resolved
    dumps = [h for h in (backup_hint(n, img) for n, img in members if is_database(img)) if h]
    if dumps:
        item["backup"] = dumps[:3]


def _link_shared_images(items: list[Item]) -> None:
    """``sameImage``: the other items that use one of this item's images (one pull serves them all)."""
    users: dict[str, list[str]] = {}
    for i in items:
        for image in {s.strip() for s in str(i.get("image") or "").split(",") if s.strip()}:
            users.setdefault(image, []).append(i["name"])
    for i in items:
        others = sorted({n for image in str(i.get("image") or "").split(",")
                         for n in users.get(image.strip(), []) if n != i["name"]}, key=str.lower)
        if others:
            i["sameImage"] = others


def _versions(i: Item) -> str:
    if i.get("currentVersion") and i.get("latestVersion"):
        return f"{i['currentVersion']} -> {i['latestVersion']}"
    return f"-> {i['latestVersion']}" if i.get("latestVersion") else "-> newer image"


def render_text(p: Item) -> str:
    if "counts" not in p:
        return f"Update review unavailable: {p.get('error')}"
    n = p["counts"]
    lv = n.get("by_level") or {}
    lines = [f"Updates in {p.get('env_name')}: {n['updates']} to update ({n.get('containers', 0)} containers), "
             f"{n['risky']} high risk ({lv.get('medium', 0)} medium, {lv.get('low', 0)} low), "
             f"{n['errors']} check errors"]
    if n.get("stale") or n.get("blocked"):
        lines.append(f"{n.get('stale', 0)} with an update flag older than {p.get('stale_after_minutes')} min "
                     f"(unverified), {n.get('blocked', 0)} blocked")
    if common.filter_line(p):
        lines.append(common.filter_line(p))
    lines += common.located_lines(p)
    if p.get("error"):
        lines.append(f"Partial data: {p['error']}")
    for i in p.get("items") or []:
        where = f" ({i['project']})" if i.get("project") and i["kind"] == "container" else \
            " (project)" if i["kind"] == "project" else ""
        notes = f" [{i['level']}: {', '.join(i['risk'])}]" if i["risk"] else f" [{i['level']}]"
        err = f" (another image's check failed: {i.get('updateErrorLabel') or i['updateError']})" \
            if i.get("updateError") else ""
        image = i["image"] or ("its images" if i["kind"] == "project" else "?")
        line = f"- {i['name']}{where}: {image} {_versions(i)}{notes}{err}"
        if i.get("stale"):
            line += f" (unverified: checked {i['checkedMinutesAgo']} min ago)"
        if i.get("sameImage"):
            line += f" (same image as {', '.join(i['sameImage'])})"
        if i.get("blockers"):
            lines.append(line + " | BLOCKED")
            lines += [f"    {b}" for b in i["blockers"]]
        else:
            lines.append(f"{line} | run: {common.handoff_text(i['handoff'])}")
        if i.get("lastFailure"):
            f = i["lastFailure"]
            times = f" x{f['repeated']}" if f.get("repeated") else ""
            lines.append(f"    last failed {f.get('type', 'update')}{times} at {f.get('at', '?')}: {f.get('message', '')}")
        if i.get("recheck"):
            lines.append(f"    re-check first: {common.handoff_text(i['recheck'])}")
        for b in i.get("backup") or []:
            lines.append(f"    back up first (on the Docker host): {b}")
    if p.get("check_failures"):
        lines.append("Update checks that failed (what the last check hit; no update is known for these unless "
                     "listed above):")
        for g in p["check_failures"]:
            names = ", ".join(g["names"][:12]) + (f" and {len(g['names']) - 12} more" if len(g["names"]) > 12 else "")
            lines.append(f"- {g['label']}: {g['count']} ({names}). {g['advice']}")
            if g.get("recheck"):
                lines.append(f"    re-check: {common.handoff_text(g['recheck'])}")
    if not p.get("items"):
        if p.get("filter") and p.get("matched") is False:
            lines.append(f"Nothing matches the filter on {p.get('env_name')}.")
        elif p.get("unchecked"):
            lines.append(f"No update is known, but {len(p['unchecked'])} couldn't be checked (above).")
        else:
            lines.append("Everything that matches is up to date." if p.get("filter") else "Everything is up to date.")
    if p.get("truncated"):
        lines.append("Some items were cut to fit the output limit.")
    if p.get("untagged"):
        lines.append("Untagged images (Arcane can't check them for updates): "
                     + ", ".join(f"{u['name']} ({u['image']})" for u in p["untagged"]))
    auto = p.get("auto_update")
    narrow = bool(p.get("filter"))  # a one-app answer: only the lines that bear on it
    if auto and (not narrow or not auto["enabled"] or auto["unmet"]):
        unmet = f" (needs: {', '.join(auto['unmet'])})" if auto["unmet"] else ""
        lines.append(f"Auto-update job: {'on' if auto['enabled'] else 'off'}{unmet}")
    if p.get("items"):
        lines.append("Risk levels are heuristics (update type, database, core infra, moving tag); follow the "
                     "arcane-safe-updates playbook before running anything.")
    return "\n".join(lines)
