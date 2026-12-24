"""Image patching review: Arcane's Scheduled Image Patching for one agent, read-only.

Fed by five REST ``GET``s through ``ApiClient.get_private``: the agent's jobs (what ``jobs list`` shows, read in full
so every failed target of the ``auto-patch`` job's last run is kept), its settings (only the patching keys are
kept), ``images/patches/targets`` (scanned images with fixable counts and their latest patch),
``images/patches`` (patch history, newest first) and ``updater/patches`` (patch deployments). Everything read
over REST passes through the shared ``Redactor`` before it is shaped, and every list is capped.

Failures are grouped by a stable cause code (``patching.classify``) with advice per group, deployments come
pending first, and each deployment lists the decisions Arcane would accept. ``images list --all`` marks targets that
have a newer upstream image (``recommend: "update"``, with the ``containers update`` hand-offs), because a plain
update often fixes more than a patch. With ``all_agents`` the deployments
(and each agent's job and "After verification" mode) come from every agent, like Arcane's Security > Deployments
tab. The only hand-off is ``jobs run auto-patch``; nothing here runs anything.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from .. import patching, policy
from ..api import ApiClient, ApiPathError
from ..audit import Redactor
from ..cli import CliRunner
from . import _common as common
from ._common import MAX_ROWS, Item

PAGE = 100
MAX_PAGES = 5
HISTORY_ROWS = 20
MAX_FAILURES = 200
MAX_AGENTS = 20


class _Fetch:
    """Read-only REST reads for one board: redacted, paged, capped, errors collected instead of raised."""

    def __init__(self, api: ApiClient, redactor: Redactor) -> None:
        self.api = api
        self.redactor = redactor
        self.warnings: list[str] = []

    def get(self, path: str, query: dict[str, Any] | None, what: str) -> Any:
        try:
            return self.redactor.obj(self.api.get_private(path, query))
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code
            hint = (" (Arcane older than v3.4 has no image patching)" if code == 404
                    else " (the API key lacks this permission)" if code == 403 else "")
            self.warnings.append(f"{what} unavailable: HTTP {code}{hint}")
        except (httpx.HTTPError, ApiPathError, ValueError) as exc:
            self.warnings.append(f"{what} unavailable: {self.redactor.text(type(exc).__name__ + ': ' + str(exc))}")
        return None

    def pages(self, path: str, query: dict[str, Any], what: str, limit: int) -> tuple[list[Item], bool]:
        """Up to ``limit`` items of a paginated list, and whether more exist."""
        out: list[Item] = []
        start = 0
        for _ in range(MAX_PAGES):
            data = self.get(path, {**query, "start": start, "limit": PAGE}, what)
            if not isinstance(data, dict):
                return out, False
            page = [i for i in data.get("data") or [] if isinstance(i, dict)]
            out.extend(page)
            pg = data.get("pagination") or {}
            total = pg.get("totalItems")
            more = bool(pg.get("hasNextPage")) or (isinstance(total, int) and total > start + len(page))
            start += len(page)
            if len(out) >= limit:
                return out[:limit], more or len(out) > limit
            if not page or not more:
                return out, False
        return out, True


def _env_path(env: str, rest: str) -> str:
    # /api/environments/... is rewritten to /api/agents/... on Arcane v3 (compat.py).
    return f"/api/environments/{env}/{rest}"


# -- the job -----------------------------------------------------------------------------------------------

def _job(result: Item) -> tuple[Item | None, list[Item]]:
    """``(job summary, [{image, message}] failed targets of its last run)`` from ``{"data": <jobs response>}``."""
    data = result.get("data")
    for job in (data.get("jobs") if isinstance(data, dict) else None) or []:
        if not (isinstance(job, dict) and job.get("id") == patching.JOB_ID):
            continue
        last = job.get("lastRun") if isinstance(job.get("lastRun"), dict) else None
        outcome = (last or {}).get("outcome") or {}
        failures = [
            {"image": t.get("id"), "message": t.get("message")}
            for t in outcome.get("targets") or []
            if isinstance(t, dict) and t.get("status") == "failed" and t.get("resourceType") != "workflow"
        ][:MAX_FAILURES]
        summary: Item = {
            "enabled": job.get("enabled"),
            "schedule": job.get("schedule"),
            "next_run": job.get("nextRun"),
            "unmet": [p.get("label") or p.get("settingKey") for p in job.get("prerequisites") or []
                      if isinstance(p, dict) and p.get("isMet") is False],
        }
        if last:
            message = outcome.get("message") or job.get("lastError")
            summary["last_run"] = {k: v for k, v in {
                "status": last.get("status") or outcome.get("status"),
                "finished_at": last.get("finishedAt"),
                "message": patching.clip(message),
                "counts": patching.run_counts(message) or None,
            }.items() if v not in (None, "", {})}
        running = job.get("currentRun") or job.get("activeRun")
        if isinstance(running, dict):
            summary["running_since"] = running.get("startedAt")
        return {k: v for k, v in summary.items() if v not in (None, [], "")}, failures
    return None, []


# -- rows ----------------------------------------------------------------------------------------------------

def _record(r: Item) -> Item:
    out: Item = {"id": r.get("id"), "at": r.get("createdAt"), "image": r.get("originalRef"),
                 "status": r.get("status"), "patched_ref": r.get("patchedRef"),
                 "packages": r.get("packagesUpdated"), "duration_s": None}
    if isinstance(r.get("durationMs"), int):
        out["duration_s"] = round(r["durationMs"] / 1000)
    if r.get("error"):
        out["cause"] = patching.classify(r["error"])
        out["error"] = patching.clip(r["error"])
    return {k: v for k, v in out.items() if v not in (None, "")}


def _target(t: Item) -> Item:
    out: Item = {"image": t.get("imageRef"), "image_id": t.get("imageId"), "fixable": t.get("fixableCount"),
                 "total": t.get("totalCount"), "scanned_at": t.get("scanTime")}
    if t.get("localOnly"):
        out["local_only"] = True
    last = t.get("lastPatch")
    if isinstance(last, dict):
        out["last_patch"] = _record(last)
    return {k: v for k, v in out.items() if v not in (None, "")}


MAX_UPDATE_HANDOFFS = 3
UPDATE_NOTE = ("A newer upstream image exists: updating usually clears more than a patch (application dependencies "
               "too) and keeps the original tag. How many CVEs the new image clears is unknown until it is pulled and "
               "scanned.")


def _update_index(result: Item) -> tuple[dict[str, Item], dict[str, Item]]:
    """``({short image id: update}, {tag: update})`` for images with a newer upstream image (``images list``)."""
    by_id: dict[str, Item] = {}
    by_tag: dict[str, Item] = {}
    for i in common._items(result):
        if not i.get("hasUpdate"):
            continue
        info = {k: v for k, v in {
            "current_version": i.get("currentVersion"), "latest_version": i.get("latestVersion"),
            "update_type": i.get("updateType"), "checked_at": i.get("checkedAt"),
            "used_by": [str(u).lstrip("/") for u in i.get("usedBy") or [] if isinstance(u, str)],
        }.items() if v not in (None, "", [])}
        if isinstance(i.get("id"), str):
            by_id[i["id"]] = info
        for tag in i.get("tags") or []:
            if isinstance(tag, str):
                by_tag[tag] = info
    return by_id, by_tag


def _short_id(image_id: Any) -> str:
    v = str(image_id or "")
    return v.split(":", 1)[1][:12] if v.startswith("sha256:") else v[:12]


class _Needle:
    """Case-insensitive "image reference contains" filter. Never put into a path or command."""

    def __init__(self, image: str | None) -> None:
        if image is not None and not isinstance(image, str):
            raise policy.PolicyError("image must be a string")
        v = (image or "").strip().lower()
        if len(v) > common.MAX_FILTER_CHARS or any(ord(ch) < 32 for ch in v):
            raise policy.PolicyError(f"image filter must be at most {common.MAX_FILTER_CHARS} printable characters")
        self.value = v or None

    def ok(self, *refs: Any) -> bool:
        return not self.value or any(self.value in str(r or "").lower() for r in refs)


# -- collect -------------------------------------------------------------------------------------------------

def _agent_patching(fetch: _Fetch, env: str) -> tuple[Item, list[Item] | None]:
    """``(settings, deployments)`` of one agent. ``deployments`` is None when it couldn't be read."""
    values, locked = patching.setting_values(fetch.get(_env_path(env, "settings"), None, "patching settings"))
    deployments = fetch.get(_env_path(env, "updater/patches"), None, "patch deployments")
    rows = None
    if isinstance(deployments, dict):
        rows = [patching.deployment_row(d) for d in deployments.get("data") or [] if isinstance(d, dict)]
    return patching.describe_settings(values, locked), rows


def collect(runner: CliRunner, api: ApiClient, redactor: Redactor, env_id: str | None = None,
            image: str | None = None, all_agents: bool = False) -> Item:
    payload, env = common.envelope(runner, env_id)
    if env is None:
        return payload
    try:
        needle = _Needle(image)
    except policy.PolicyError as exc:
        return common.failure(payload, str(exc))
    if needle.value:
        payload["filter"] = {"image": needle.value}
    fetch = _Fetch(api, redactor)

    # The jobs endpoint behind `jobs list`, read in full: the CLI's compact summary keeps only five failures.
    jobs = fetch.get(_env_path(env, "jobs"), None, "job state")
    job, failures = _job({"data": jobs}) if isinstance(jobs, dict) else (None, [])
    if isinstance(jobs, dict) and job is None:
        fetch.warnings.append("this Arcane has no Image Auto Patch job (image patching needs Arcane v3.4 or newer)")

    settings, deployments = _agent_patching(fetch, env)
    targets_raw, targets_more = fetch.pages(_env_path(env, "images/patches/targets"), {}, "patch targets",
                                            MAX_PAGES * PAGE)
    history_raw, history_more = fetch.pages(_env_path(env, "images/patches"),
                                            {"sort": "createdAt", "order": "desc"}, "patch history", PAGE)

    images_r = common.run_ro(runner, ["images", "list", "--all"], env)
    if not images_r.get("ok"):
        fetch.warnings.append(f"update check unavailable: {common.error_of(images_r)}")
    upd_id, upd_tag = _update_index(images_r) if images_r.get("ok") else ({}, {})

    def update_of(image_id: Any, ref: Any) -> Item | None:
        return upd_id.get(_short_id(image_id)) or upd_tag.get(str(ref or ""))

    targets = [_target(t) for t in targets_raw if needle.ok(t.get("imageRef"))]
    for t in targets:
        upd = update_of(t.get("image_id"), t.get("image"))
        if upd:
            t["update"] = upd
            t["recommend"] = "update"
            t["update_handoffs"] = [
                common.handoff(f"Update {name}", ["containers", "update", name], env,
                               self_target=common.is_self_container(runner.settings, name))
                for name in (upd.get("used_by") or [])[:MAX_UPDATE_HANDOFFS]]
    targets.sort(key=lambda t: (-(t.get("fixable") or 0), str(t.get("image") or "").lower()))
    history = [_record(r) for r in history_raw if needle.ok(r.get("originalRef"), r.get("patchedRef"))]

    # The last scheduled run's failed targets are the current state. Without a job run, fall back to the newest
    # record of each image, when that one failed (manual patches included).
    if not failures and not (job or {}).get("last_run"):
        seen: set[str] = set()
        for r in history_raw:
            ref = str(r.get("originalRef") or "")
            if ref in seen:
                continue
            seen.add(ref)
            if r.get("status") == "failed":
                failures.append({"image": ref, "message": r.get("error")})
    failures = [f for f in failures if needle.ok(f.get("image"))]
    groups = patching.group_failures(failures)
    for g in groups:
        with_update = [i for i in g["images"] if upd_tag.get(i)]
        if with_update:
            g["with_update"] = with_update

    agents: list[Item] = []
    rows: list[Item] = []
    if deployments is not None:
        name = payload.get("env_name")
        rows.extend({**d, "agent": name, "agent_id": env} for d in deployments)
    if all_agents:
        known = [e for e in (runner.known_envs() or []) if str(e.get("id")) != env][:MAX_AGENTS]
        agents.append({"env_id": env, "name": payload.get("env_name"),
                       "after_verification": settings["after_verification"], "enabled": settings["enabled"],
                       "deployments": len(deployments or [])})
        for e in known:
            other = str(e["id"])
            other_settings, other_rows = _agent_patching(fetch, other)
            agents.append({"env_id": other, "name": e.get("name") or other,
                           "after_verification": other_settings["after_verification"],
                           "enabled": other_settings["enabled"], "deployments": len(other_rows or [])})
            rows.extend({**d, "agent": e.get("name") or other, "agent_id": other} for d in other_rows or [])
    rows = patching.sort_deployments([d for d in rows if needle.ok(d.get("source"), d.get("previous"),
                                                                    d.get("target"), d.get("workload"))])

    by_status: dict[str, int] = {}
    for d in rows:
        by_status[str(d.get("status"))] = by_status.get(str(d.get("status")), 0) + 1
    payload.update(
        job=job,
        settings=settings,
        counts={"targets": len(targets), "fixable": sum(t.get("fixable") or 0 for t in targets),
                "local_only": sum(1 for t in targets if t.get("local_only")),
                "update_instead": sum(1 for t in targets if t.get("update")),
                "failures": len(failures), "deployments": len(rows),
                "pending": by_status.get("pending", 0), "deployments_failed": by_status.get("failed", 0)},
        deployments_by_status=by_status,
        failure_groups=groups,
        deployments=rows[:MAX_ROWS],
        targets=targets[:MAX_ROWS],
        history=history[:HISTORY_ROWS],
    )
    if all_agents:
        payload["all_agents"] = True
        payload["agents"] = agents
    if any(t.get("update") for t in targets):
        payload["update_note"] = UPDATE_NOTE
    # Proposals: the exact patch tool calls an agent (or the user) can make next. Like hand-offs, only shown; each
    # tool previews first and asks before it changes anything.
    for d in payload["deployments"]:
        d["propose"] = [_propose("arcane_patch_deployment", {"deployment_id": d.get("id"), "action": a,
                                                            "env_id": d.get("agent_id")}) for a in d.get("actions") or []]
    patchable = [t["image"] for t in targets if t.get("image") and not t.get("update") and not t.get("local_only")
                 and "@" not in t["image"] and not _hopeless(t)]
    if patchable:
        payload["propose_patch"] = _propose("arcane_patch_image", {"images": patchable[:MAX_PATCH_PROPOSAL],
                                                                   "env_id": env})
    if not rows:
        payload["deployments_empty"] = _empty_reason(settings, all_agents, agents)
    prerequisites = _prerequisites(job, groups)
    if prerequisites:
        payload["prerequisites"] = prerequisites
    if job is not None:
        payload["handoffs"] = [common.handoff("Run image patching now", ["jobs", "run", patching.JOB_ID], env)]
    if fetch.warnings:
        payload["warnings"] = fetch.warnings
    if len(targets) > MAX_ROWS or len(rows) > MAX_ROWS or targets_more or history_more:
        payload["truncated"] = True
    return payload


MAX_PATCH_PROPOSAL = 10


def _propose(tool: str, args: Item) -> Item:
    return {"tool": tool, "args": {k: v for k, v in args.items() if v not in (None, "")}}


def _hopeless(t: Item) -> bool:
    """The target's last patch failed for a cause a retry doesn't fix."""
    cause = (t.get("last_patch") or {}).get("cause")
    return bool(cause) and not patching.cause_info(cause)["retryable"]


def _propose_text(prop: Item) -> str:
    return f"{prop['tool']} {json.dumps(prop['args'], separators=(',', ':'))}"


def _empty_reason(settings: Item, all_agents: bool, agents: list[Item]) -> str:
    if all_agents:
        off = [a["name"] for a in agents if a.get("after_verification") == "patch_only"]
        if off and len(off) == len(agents):
            return ("No deployments yet. Every agent has After verification set to Patch only, so verified patches "
                    "are not deployed.")
        return "No deployments yet. Verified patches appear here once an agent with deployment on patches a running image."
    if settings.get("after_verification") == "patch_only":
        return ("No deployments yet. After verification is set to Patch only, so verified patches are kept as "
                "-patched images and never deployed.")
    return "No deployments yet. Verified patches of running images appear here after the next patch run."


def _prerequisites(job: Item | None, groups: list[Item]) -> list[Item]:
    out = [{"label": label, "met": False} for label in (job or {}).get("unmet") or []]
    if any(g["cause"] == "containerd_store" for g in groups):
        out.append({"label": "Docker containerd image store", "met": False,
                    "advice": patching.cause_info("containerd_store")["advice"]})
    return out


# -- text ------------------------------------------------------------------------------------------------------

def render_text(p: Item) -> str:
    if "counts" not in p:
        return f"Image patching review unavailable: {p.get('error')}"
    s, c, job = p["settings"], p["counts"], p.get("job") or {}
    mode = patching.AFTER_VERIFICATION_LABELS.get(s["after_verification"], s["after_verification"])
    head = (f"Image patching in {p.get('env_name')}: {'on' if s['enabled'] else 'off'} ({s['schedule']}), "
            f"after verification: {mode}; {c['targets']} targets with {c['fixable']} fixable CVEs, "
            f"{c['failures']} failures, {c['pending']} pending deployments")
    lines = [head]
    if p.get("filter"):
        lines.append(f"Filtered: only images whose reference contains '{p['filter']['image']}'.")
    last = job.get("last_run")
    if last:
        lines.append(f"Last run {last.get('status')} at {last.get('finished_at', '?')}: {last.get('message') or ''}".rstrip())
    if job.get("running_since"):
        lines.append(f"Running now (since {job['running_since']}).")
    for pre in p.get("prerequisites") or []:
        lines.append(f"Missing prerequisite: {pre['label']}" + (f". {pre['advice']}" if pre.get("advice") else ""))
    if s.get("sources"):
        lines.append(f"Image sources: {', '.join(s['sources'])}")
    if s.get("project_policies"):
        lines.append("Project policies: " + ", ".join(f"{k}={v}" for k, v in s["project_policies"].items()))
    if s.get("locked"):
        lines.append(f"Locked by environment variables: {', '.join(s['locked'])}")
    for w in p.get("warnings") or []:
        lines.append(f"Note: {w}")
    if p.get("failure_groups"):
        lines.append("Failures by cause:")
        for g in p["failure_groups"]:
            more = f" (+{g['more_images']} more)" if g.get("more_images") else ""
            lines.append(f"- {g['cause']} x{g['count']}: {g['label']}. {g['advice']} Images: "
                         f"{', '.join(g['images'])}{more}")
            if g.get("with_update"):
                lines.append(f"  A newer upstream image exists for: {', '.join(g['with_update'])} (update instead)")
    lines.append("Deployments (pending first):")
    for d in p["deployments"][:15]:
        agent = f"{d['agent']}: " if p.get("all_agents") else ""
        acts = f" [can: {', '.join(d['actions'])}]" if d.get("actions") else ""
        err = f" error: {d['error']}" if d.get("error") else ""
        lines.append(f"- {agent}{d.get('workload')} {d.get('status')}: {d.get('previous')} -> {d.get('target')}"
                     f"{acts} id={d.get('id')}{err}")
        for prop in d.get("propose") or []:
            lines.append(f"  propose (asks first): {_propose_text(prop)}")
    lines += common.more_line(c["deployments"], 15)
    if not p["deployments"]:
        lines.append(f"- none. {p.get('deployments_empty', '')}".rstrip())
    if p.get("agents"):
        lines.append("Agents: " + "; ".join(
            f"{a['name']} {'on' if a['enabled'] else 'off'}, "
            f"{patching.AFTER_VERIFICATION_LABELS.get(a['after_verification'])}, {a['deployments']} deployments"
            for a in p["agents"]))
    lines.append("Top targets (fixable CVEs):")
    for t in p["targets"][:10]:
        lp = t.get("last_patch") or {}
        tail = f", last patch {lp.get('status')}" + (f" ({lp['cause']})" if lp.get("cause") else "") if lp else ""
        local = " local build" if t.get("local_only") else ""
        upd = t.get("update")
        newer = ""
        if upd:
            ver = f" ({upd.get('current_version', '?')} -> {upd['latest_version']})" if upd.get("latest_version") else ""
            newer = f"; UPDATE AVAILABLE{ver}, update instead of patching"
        lines.append(f"- {t.get('image')} {t.get('fixable')}/{t.get('total')} fixable{local}{tail}{newer}")
        for h in t.get("update_handoffs") or []:
            lines.append(f"  {h['label']} [{h['approval']}]: {common.handoff_text(h)}")
    lines += common.more_line(c["targets"], 10)
    if not p["targets"]:
        lines.append("- none (no scanned image has a fixable CVE, or scanning is off)")
    if p.get("update_note"):
        lines.append(f"{c.get('update_instead', 0)} target(s) have a newer upstream image. {p['update_note']}")
    if p.get("propose_patch"):
        lines.append(f"Patch now (no newer image; asks first): {_propose_text(p['propose_patch'])}")
    for h in p.get("handoffs") or []:
        lines.append(f"{h['label']} [{h['approval']}]: {common.handoff_text(h)}")
    if p.get("truncated"):
        lines.append("Some items were cut to fit the output limit.")
    return "\n".join(lines)
