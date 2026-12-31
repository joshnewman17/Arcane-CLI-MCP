"""The image patching write tools: patch images now, decide patch deployments, change patching settings.

Each tool previews with ``confirm=false`` (nothing is sent) and returns ``needs_confirmation`` so ``gated`` asks
the user, in a form where the client has one. Every write goes through ``ArcaneWriter`` (an explicit allowlist); reads use ``ApiClient.get_private`` plus the ``Redactor``. Read-only mode (server-wide or for a
read-only bearer caller) refuses before anything is planned.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from typing import Any

import httpx

from . import patching
from . import tasks as tasks_mod
from .api import ApiClient
from .audit import AuditLog, Redactor
from .caller import effective_readonly, readonly_cause
from .cli import CliRunner
from .policy import PolicyError
from .screens import _common as common
from .screens import patches as patch_screen
from .writer import ArcaneWriter, WriteRefused

Item = dict[str, Any]

MAX_PATCH_BATCH = 10
TARGET_PAGES = 5
PAGE = 100
POLL_INTERVAL_S = 5.0
WAIT_SLACK_S = 120  # on top of imagePatchTimeoutSec, for Arcane to record the result
MAX_WAIT_S = 3600
_IMAGE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9./_:@-]{0,254}$")
_SUFFIX = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
ON_FAILURE = ("stop", "continue")


def _env_path(env: str, rest: str) -> str:
    return f"/api/environments/{env}/{rest}"


def patched_ref(ref: str, suffix: str) -> str | None:
    """The tag Arcane will give the patched image (``repo:tag`` -> ``repo:tag-suffix``); None for a digest ref."""
    if "@" in ref:
        return None
    slash = ref.rfind("/")
    colon = ref.rfind(":")
    repo, tag = (ref[:colon], ref[colon + 1:]) if colon > slash else (ref, "latest")
    return f"{repo}:{tag}-{suffix}"


# -- cron (what Arcane accepts: robfig/cron ParseStandard, five fields or a descriptor) -------------------------

_DESCRIPTORS = {"@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly"}
_EVERY = re.compile(r"^@every (?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h))+$")
_FIELDS = ((0, 59, None), (0, 23, None), (1, 31, None),
           (1, 12, {"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"}),
           (0, 6, {"sun", "mon", "tue", "wed", "thu", "fri", "sat"}))


def _cron_field(text: str, lo: int, hi: int, names: set[str] | None) -> bool:
    def value(v: str) -> bool:
        if names and v.lower() in names:
            return True
        return v.isdigit() and lo <= int(v) <= hi

    for part in text.split(","):
        base, _, step = part.partition("/")
        if step and not (step.isdigit() and int(step) > 0):
            return False
        if base in ("*", "?"):
            continue
        a, dash, b = base.partition("-")
        if not value(a) or (dash and not value(b)):
            return False
    return True


def valid_cron(expr: str) -> bool:
    expr = expr.strip()
    if expr in _DESCRIPTORS or _EVERY.match(expr):
        return True
    fields = expr.split()
    return len(fields) == 5 and all(_cron_field(f, *spec) for f, spec in zip(fields, _FIELDS))


class PatchTools:
    def __init__(self, runner: CliRunner, api: ApiClient, writer: ArcaneWriter, redactor: Redactor,
                 audit: AuditLog, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.runner = runner
        self.api = api
        self.writer = writer
        self.redactor = redactor
        self.audit = audit
        self.settings = runner.settings
        self.clock = clock
        self.sleep = sleep

    # -- shared --------------------------------------------------------------------------------------------

    def _refuse_readonly(self) -> Item | None:
        if effective_readonly(self.settings):
            return {"ok": False, "blocked": True, "error": f"This server is read-only ({readonly_cause(self.settings)})."}
        return None

    def _env(self, env_id: str | None) -> tuple[str, str]:
        env = self.runner.resolve_env(env_id)
        known = self.runner.known_envs() or []
        return env, next((str(e.get("name")) for e in known if str(e.get("id")) == env and e.get("name")), env)

    def _get(self, path: str, query: dict[str, Any] | None = None) -> Any:
        return self.redactor.obj(self.api.get_private(path, query))

    def _settings(self, env: str) -> tuple[dict[str, str], list[str]]:
        return patching.setting_values(self._get(_env_path(env, "settings")))

    def _targets(self, env: str) -> list[Item]:
        out: list[Item] = []
        start = 0
        for _ in range(TARGET_PAGES):
            data = self._get(_env_path(env, "images/patches/targets"), {"start": start, "limit": PAGE})
            page = [t for t in (data or {}).get("data") or [] if isinstance(t, dict)]
            out.extend(page)
            pg = (data or {}).get("pagination") or {}
            start += len(page)
            if not page or not (pg.get("hasNextPage") or (isinstance(pg.get("totalItems"), int)
                                                          and pg["totalItems"] > start)):
                break
        return out

    def _http_error(self, exc: Exception, what: str) -> Item:
        if isinstance(exc, httpx.HTTPStatusError):
            code = exc.response.status_code
            hint = (" Image patching needs Arcane v3.4 or newer." if code == 404
                    else " The API key lacks this permission." if code == 403 else "")
            return {"ok": False, "error": f"Could not read {what}: HTTP {code}.{hint}"}
        return {"ok": False, "error": f"Could not read {what}: {self.redactor.text(f'{type(exc).__name__}: {exc}')}"}

    # -- arcane_patch_image ----------------------------------------------------------------------------------

    def plan_images(self, images: Any, env_id: str | None) -> Item:
        if not isinstance(images, list) or not images or not all(isinstance(i, str) and i.strip() for i in images):
            return {"ok": False, "error": "images must be a non-empty list of image references or IDs"}
        if len(images) > MAX_PATCH_BATCH:
            return {"ok": False, "error": f"At most {MAX_PATCH_BATCH} images per call (got {len(images)})."}
        try:
            env, env_name = self._env(env_id)
        except PolicyError as exc:
            return {"ok": False, "error": str(exc)}
        try:
            values, _ = self._settings(env)
            targets = self._targets(env)
        except (httpx.HTTPError, ValueError) as exc:
            return self._http_error(exc, "the patch targets")
        suffix = values.get("imagePatchSuffix") or "patched"
        images_r = common.run_ro(self.runner, ["images", "list", "--all"], env)
        upd_id, upd_tag = patch_screen._update_index(images_r) if images_r.get("ok") else ({}, {})
        plan: list[Item] = []
        refused: list[Item] = []
        seen: set[str] = set()
        for raw in images:
            want = raw.strip()
            if not _IMAGE_REF.match(want):
                refused.append({"image": raw, "reason": "not an image reference or ID"})
                continue
            matches = [t for t in targets if t.get("imageRef") == want or t.get("imageId") == want
                       or (len(want) >= 12 and str(t.get("imageId") or "").removeprefix("sha256:").startswith(
                           want.removeprefix("sha256:")))]
            if len(matches) != 1:
                refused.append({"image": raw, "reason": "not a patch target (no completed scan with fixable "
                                                        "CVEs on this agent; see arcane_check what=patching, targets)"
                                if not matches else "matches more than one image: use the image ID"})
                continue
            t = matches[0]
            image_id = str(t.get("imageId") or "")
            if image_id in seen:
                refused.append({"image": raw, "reason": "listed twice"})
                continue
            seen.add(image_id)
            last = t.get("lastPatch") if isinstance(t.get("lastPatch"), dict) else {}
            if last.get("status") == "patching":
                refused.append({"image": raw, "reason": "a patch of this image is already running"})
                continue
            ref = str(t.get("imageRef") or "")
            item: Item = {"image": ref, "image_id": image_id, "fixable": t.get("fixableCount"),
                          "total": t.get("totalCount"), "scanned_at": t.get("scanTime"),
                          "patched_ref": patched_ref(ref, suffix)}
            warnings: list[str] = []
            if t.get("localOnly"):
                warnings.append("locally built: Arcane will likely refuse it (local_build)")
            if "@" in ref:
                warnings.append("pinned to a digest: there is no tag to patch next to (digest_pinned)")
            if last.get("status") == "failed":
                cause = patching.classify(last.get("error"))
                info = patching.cause_info(cause)
                item["last_failure"] = {"cause": cause, "at": last.get("createdAt"),
                                        "error": patching.clip(last.get("error"))}
                if not info["retryable"]:
                    warnings.append(f"failed last time ({cause}), which a retry doesn't fix")
            elif last.get("status") == "completed":
                item["last_patch"] = {"at": last.get("createdAt"), "patched_ref": last.get("patchedRef"),
                                      "packages": last.get("packagesUpdated")}
            upd = upd_id.get(patch_screen._short_id(image_id)) or upd_tag.get(ref)
            if upd:
                item["update"] = upd
                item["recommend"] = "update"
                item["update_handoffs"] = [
                    common.handoff(f"Update {name}", ["containers", "update", name], env,
                                   self_target=common.is_self_container(self.settings, name))
                    for name in (upd.get("used_by") or [])[:patch_screen.MAX_UPDATE_HANDOFFS]]
                warnings.append("a newer upstream image exists: updating usually fixes more than patching "
                                "(see update_handoffs)")
            if warnings:
                item["warnings"] = warnings
            plan.append({k: v for k, v in item.items() if v not in (None, "")})
        out_update = [i["image"] for i in plan if i.get("update")]
        extra: Item = {"update_instead": out_update} if out_update else {}
        return {**extra, "ok": not refused, "env_id": env, "env_name": env_name, "plan": plan, "refused": refused,
                "would_fix": sum(i.get("fixable") or 0 for i in plan),
                "timeout_s": int(values.get("imagePatchTimeoutSec") or 600)}

    def patch_images(self, images: Any, env_id: str | None = None, wait: bool = True, on_failure: str = "stop",
                     confirm: bool = False) -> Item:
        blocked = self._refuse_readonly()
        if blocked:
            return blocked
        if on_failure not in ON_FAILURE:
            return {"ok": False, "error": 'on_failure must be "stop" or "continue"'}
        planned = self.plan_images(images, env_id)
        if not planned.get("ok"):
            msg = planned.get("error") or "Nothing was patched: fix or remove the refused images and call again."
            return {**planned, "message": msg}
        n = len(planned["plan"])
        how = ("one at a time, waiting for each result" if wait
               else "all at once: Arcane runs them in parallel and this call returns right away")
        if not confirm:
            return {**planned, "ok": False, "needs_confirmation": True, "wait": wait, "on_failure": on_failure,
                    "reason": f"Builds {n} patched image(s) ({how}). Running containers are not touched; a "
                              "deployment follows only as After verification allows."
                              + (f" A newer upstream image exists for {', '.join(planned['update_instead'])}: "
                                 "consider updating instead." if planned.get("update_instead") else ""),
                    "message": "Nothing was patched. Show the user this preview and call again with confirm=true "
                               "only after they approve it."}
        env = planned["env_id"]
        results: list[Item] = []
        stopped: Item | None = None
        wait_s = min(planned["timeout_s"] + WAIT_SLACK_S, MAX_WAIT_S)
        with tasks_mod.background_job(f"patch {n} image(s)"):
            for item in planned["plan"]:
                if tasks_mod.cancel_requested():
                    stopped = {"image": item["image"], "reason": "cancelled"}
                    break
                result = self._patch_one(env, item, wait, wait_s)
                results.append(result)
                if result["status"] not in ("completed", "submitted") and on_failure == "stop":
                    stopped = {"image": item["image"], "reason": result["status"]}
                    break
        remaining = [i["image"] for i in planned["plan"][len(results):]]
        counts: dict[str, int] = {}
        for r in results:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        out: Item = {"ok": all(r["status"] in ("completed", "submitted") for r in results) and not remaining,
                     "env_id": env, "env_name": planned["env_name"], "results": results,
                     "counts": {**counts, "not_run": len(remaining)}}
        groups = patching.group_failures([{"image": r["image"], "message": r.get("error")}
                                          for r in results if r["status"] == "failed"])
        if groups:
            out["failure_groups"] = groups
        if stopped:
            out["stopped"] = stopped
            out["not_run"] = remaining
            out["message"] = (f"Stopped at {stopped['image']} ({stopped['reason']}); the images after it were not "
                              "patched. Call again with the rest, or with on_failure=\"continue\".")
        elif not wait:
            out["message"] = "Submitted. Follow the results with arcane_check what=patching (history), or call with wait=true."
        self.audit.record(tool="arcane_patch_image", env_id=env, images=[i["image"] for i in planned["plan"]],
                          outcome="ok" if out["ok"] else "stopped" if stopped else "failed", wait=wait,
                          on_failure=on_failure, counts=out["counts"])
        return out

    def _patch_one(self, env: str, item: Item, wait: bool, wait_s: float) -> Item:
        out: Item = {"image": item["image"], "image_id": item["image_id"]}
        try:
            res = self.writer.patch_image(env, item["image_id"])
        except WriteRefused as exc:
            return {**out, "status": "refused", "error": str(exc)}
        if not res.get("ok"):
            return {**out, "status": "refused", "error": res.get("error")}
        record = res.get("data") if isinstance(res.get("data"), dict) else {}
        out["patch_id"] = record.get("id")
        out["patched_ref"] = record.get("patchedRef") or item.get("patched_ref")
        if not wait:
            return {**out, "status": "submitted"}
        deadline = self.clock() + wait_s
        while True:
            if record.get("status") in ("completed", "failed"):
                break
            if self.clock() >= deadline:
                return {**out, "status": "timeout",
                        "error": "still patching when this call stopped waiting; check arcane_check what=patching later"}
            if tasks_mod.cancel_requested():
                return {**out, "status": "cancelled",
                        "error": "stopped waiting; Arcane keeps patching on its side"}
            self.sleep(POLL_INTERVAL_S)
            found = self._find_record(env, out.get("patch_id"))
            if found:
                record = found
        status = str(record.get("status"))
        out["status"] = status
        if status == "completed":
            if record.get("packagesUpdated") is not None:
                out["packages"] = record["packagesUpdated"]
            out["patched_ref"] = record.get("patchedRef") or out.get("patched_ref")
        else:
            out["cause"] = patching.classify(record.get("error"))
            out["error"] = patching.clip(record.get("error")) or "failed without a message"
        if isinstance(record.get("durationMs"), int):
            out["duration_s"] = round(record["durationMs"] / 1000)
        return {k: v for k, v in out.items() if v not in (None, "")}

    def _find_record(self, env: str, patch_id: Any) -> Item | None:
        try:
            data = self._get(_env_path(env, "images/patches"),
                             {"sort": "createdAt", "order": "desc", "limit": 50})
        except (httpx.HTTPError, ValueError):
            return None
        for r in (data or {}).get("data") or []:
            if isinstance(r, dict) and r.get("id") == patch_id:
                return r
        return None

    # -- arcane_patch_deployment ------------------------------------------------------------------------------

    def decide(self, deployment_id: Any, action: Any, env_id: str | None = None, confirm: bool = False) -> Item:
        blocked = self._refuse_readonly()
        if blocked:
            return blocked
        if action not in patching.DEPLOYMENT_ACTIONS:
            return {"ok": False, "error": f"action must be one of {', '.join(patching.DEPLOYMENT_ACTIONS)} "
                                          "(approve also retries a failed deployment)"}
        if not isinstance(deployment_id, str) or not deployment_id.strip():
            return {"ok": False, "error": "deployment_id is required (from arcane_check what=patching, deployments)"}
        try:
            env, env_name = self._env(env_id)
        except PolicyError as exc:
            return {"ok": False, "error": str(exc)}
        try:
            rows = self._get(_env_path(env, "updater/patches"))
        except (httpx.HTTPError, ValueError) as exc:
            return self._http_error(exc, "the patch deployments")
        row = next((d for d in (rows or {}).get("data") or [] if isinstance(d, dict) and d.get("id") == deployment_id),
                   None)
        if row is None:
            return {"ok": False, "env_id": env, "error": "No such patch deployment on this agent (it may have been "
                                                         "replaced by a newer one): read arcane_check what=patching again."}
        shown = patching.deployment_row(row)
        base: Item = {"env_id": env, "env_name": env_name, "deployment": shown, "action": action}
        if action not in shown["actions"]:
            allowed = ", ".join(shown["actions"]) or "nothing"
            return {**base, "ok": False, "error": f"{action} doesn't apply to a {shown.get('status')} deployment "
                                                  f"(Arcane accepts: {allowed})."}
        workload = str(row.get("workload") or "")
        project = workload.split("/", 1)[0] if "/" in workload else None
        if action != "reject" and (common.is_self_project(self.settings, project or "")
                                   or common.is_self_container(self.settings, workload, project)):
            return {**base, "ok": False, "self_target": True,
                    "error": "This would recreate the MCP server's own containers and drop this call. Decide it in "
                             "the Arcane UI (Security > Deployments)."}
        effect = {
            "approve": f"Recreates {workload} on {row.get('patchedRef')} (from {row.get('previousRef')})"
                       + (" again: this is the retry of a failed deployment" if row.get("status") == "failed" else ""),
            "reject": f"Marks the proposed {row.get('patchedRef')} for {workload} as rejected; nothing restarts",
            "rollback": f"Recreates {workload} on its previous image {row.get('rollbackRef')}",
        }[action]
        if not confirm:
            return {**base, "ok": False, "needs_confirmation": True, "effect": effect,
                    "reason": effect + ".",
                    "message": "Nothing was changed. Show the user this deployment and call again with "
                               "confirm=true only after they approve it."}
        try:
            if action == "reject":
                res = self.writer.decide_deployment(env, deployment_id, action)
            else:
                with tasks_mod.background_job(f"{action} patch deployment for {workload}"):
                    res = self.writer.decide_deployment(env, deployment_id, action)
        except WriteRefused as exc:
            return {**base, "ok": False, "error": str(exc)}
        out: Item = {**base, "ok": bool(res.get("ok")), "effect": effect}
        if res.get("ok"):
            out["message"] = (f"Arcane accepted {action}. Check the workload with arcane_check what=status"
                              + ("" if action == "reject" else " and that it is healthy") + ".")
        else:
            out["error"] = res.get("error")
            out["status"] = res.get("status")
        self.audit.record(tool="arcane_patch_deployment", env_id=env, deployment=deployment_id, action=action,
                          workload=workload, outcome="ok" if out["ok"] else "error")
        return out

    # -- arcane_patch_settings -------------------------------------------------------------------------------

    def plan_settings(self, env_id: Any, changes: Item) -> Item:
        if not isinstance(env_id, str) or not env_id.strip():
            return {"ok": False, "error": "env_id is required: Arcane applies settings without an agent to every "
                                          "agent, so this tool always names one."}
        try:
            env, env_name = self._env(env_id)
        except PolicyError as exc:
            return {"ok": False, "error": str(exc)}
        try:
            current, locked = self._settings(env)
        except (httpx.HTTPError, ValueError) as exc:
            return self._http_error(exc, "the patching settings")
        new: dict[str, str] = {}
        errors: list[str] = []
        c = changes

        def flag(name: str, key: str) -> None:
            if c.get(name) is None:
                return
            if not isinstance(c[name], bool):
                errors.append(f"{name} must be true or false")
            else:
                new[key] = "true" if c[name] else "false"

        flag("enabled", "imageAutoPatchEnabled")
        flag("refresh_upstream", "imageAutoPatchRefresh")
        flag("all_platforms", "imagePatchAllPlatforms")
        if c.get("schedule") is not None:
            if not isinstance(c["schedule"], str) or not valid_cron(c["schedule"]):
                errors.append("schedule must be a 5-field cron expression (minute hour day month weekday), "
                              "e.g. '0 3 * * *', or a descriptor such as @daily")
            else:
                new["imageAutoPatchInterval"] = c["schedule"].strip()
        if c.get("after_verification") is not None:
            mode = c["after_verification"]
            if mode not in patching.AFTER_VERIFICATION:
                errors.append(f"after_verification must be one of {', '.join(patching.AFTER_VERIFICATION)}")
            else:
                new.update(patching.AFTER_VERIFICATION[mode])
        if c.get("sources") is not None:
            srcs = c["sources"]
            if not isinstance(srcs, list) or len(srcs) > 100 or not all(
                    isinstance(s, str) and _IMAGE_REF.match(s.strip()) and "," not in s for s in srcs):
                errors.append("sources must be a list of at most 100 image references ([] means every eligible image)")
            else:
                new["imageAutoPatchSources"] = ",".join(dict.fromkeys(s.strip() for s in srcs))
        if c.get("project_policies") is not None:
            pol = c["project_policies"]
            merged = {} if c.get("replace_project_policies") else patching.project_policies(
                current.get("imageAutoPatchProjects", "{}"))
            if not isinstance(pol, dict) or len(pol) > 200:
                errors.append("project_policies must be an object of project name -> automatic, approval, disabled "
                              "or null (null removes the override)")
            else:
                for name, value in pol.items():
                    if not isinstance(name, str) or not _PROJECT.match(name):
                        errors.append(f"project name {name!r} isn't a Compose project name")
                    elif value is None or value == "default":
                        merged.pop(name, None)
                    elif value not in patching.PROJECT_POLICIES:
                        errors.append(f"project {name}: policy must be automatic, approval, disabled or null")
                    else:
                        merged[name] = value
                new["imageAutoPatchProjects"] = json.dumps(dict(sorted(merged.items())), separators=(",", ":"))
        elif c.get("replace_project_policies"):
            errors.append("replace_project_policies only applies with project_policies")
        if c.get("suffix") is not None:
            if not isinstance(c["suffix"], str) or not _SUFFIX.match(c["suffix"]):
                errors.append("suffix must be a tag fragment: letters, digits, _ . - (not starting with . or -), "
                              "at most 64 characters")
            else:
                new["imagePatchSuffix"] = c["suffix"]
        if c.get("timeout_s") is not None:
            t = c["timeout_s"]
            if not isinstance(t, int) or isinstance(t, bool) or not 1 <= t <= 86400:
                errors.append("timeout_s must be a whole number of seconds from 1 to 86400")
            else:
                new["imagePatchTimeoutSec"] = str(t)
        if errors:
            return {"ok": False, "env_id": env, "error": "; ".join(errors)}
        changed = {k: v for k, v in new.items() if current.get(k) != v}
        mode_keys = patching.AFTER_VERIFICATION.get(c.get("after_verification") or "", {})
        if set(changed) & set(mode_keys):
            changed.update(mode_keys)  # both flags travel together, so the pair can't end up inconsistent
        stuck = sorted(set(changed) & set(locked))
        if stuck:
            return {"ok": False, "env_id": env, "error": f"Locked by environment variables on the agent, so they "
                                                         f"can't be changed here: {', '.join(stuck)}"}
        diff = [{"key": k, "from": current.get(k), "to": v} for k, v in sorted(changed.items())]
        before = patching.describe_settings(current, locked)
        after = patching.describe_settings({**current, **changed}, locked)
        return {"ok": True, "env_id": env, "env_name": env_name, "changes": changed, "diff": diff,
                "before": before, "after": after}

    def change_settings(self, env_id: Any, changes: Item, confirm: bool = False) -> Item:
        blocked = self._refuse_readonly()
        if blocked:
            return blocked
        planned = self.plan_settings(env_id, changes)
        if not planned.get("ok"):
            return planned
        changed = planned.pop("changes")
        if not changed:
            return {**planned, "message": "Nothing to change: the settings already have these values."}
        if not confirm:
            notes = []
            if planned["after"]["after_verification"] == "deploy_automatically" and \
                    planned["before"]["after_verification"] != "deploy_automatically":
                notes.append("deployment becomes automatic: patch runs will recreate running workloads")
            return {**planned, "ok": False, "needs_confirmation": True,
                    "reason": f"Changes {len(changed)} patching setting(s) on {planned['env_name']}"
                              + (f" ({'; '.join(notes)})" if notes else "") + ".",
                    "message": "Nothing was changed. Show the user this diff and call again with confirm=true only "
                               "after they approve it."}
        # The schedule has its own endpoint. It goes first: on its own it is the harmless half if the other fails.
        env = planned["env_id"]
        settings = {k: v for k, v in changed.items() if k != patching.SCHEDULE_KEY}
        applied: list[str] = []
        try:
            res: Item = {"ok": True}
            if patching.SCHEDULE_KEY in changed:
                res = self.writer.patch_schedule(env, changed[patching.SCHEDULE_KEY])
                if res.get("ok"):
                    applied.append(patching.SCHEDULE_KEY)
            if res.get("ok") and settings:
                res = self.writer.patch_settings(env, settings)
        except WriteRefused as exc:
            res = {"ok": False, "error": str(exc)}
        out = {**planned, "ok": bool(res.get("ok"))}
        if not res.get("ok"):
            out["error"] = res.get("error")
            out.pop("after", None)
            if applied:
                out["applied"] = applied
                out["message"] = "Only the schedule was changed; the other settings in this request were not."
        self.audit.record(tool="arcane_patch_settings", env_id=planned["env_id"], keys=sorted(changed),
                          outcome="ok" if out["ok"] else "error")
        return out
