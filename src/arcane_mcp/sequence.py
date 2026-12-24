"""``arcane_update_sequence``: update a list of containers/projects one at a time, on the server.

For each item, in the order given: update it (``containers update`` / ``projects upgrade``), wait until its
containers are running and, where they have a healthcheck, healthy (up to UPDATE_HEALTH_TIMEOUT_S), and stop
at the first failure or timeout with that item's recent logs and failed activity. The answer is one summary:
each item's image and old -> new version, its health, the update's activity id and how to roll back.

The plan is checked before anything runs, from the same data as ``arcane_updates_board``: an item must have
an update pending, must not be this server's own deployment, and must not be blocked (a Postgres major-version
change, a container-name conflict). Databases and core infrastructure are only updated with confirm=true;
everything else is a routine update, like ``arcane_run ["containers", "update", ...]``.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from .caller import effective_readonly, readonly_cause
from . import tasks as tasks_mod
from .audit import AuditLog
from .cli import CliRunner
from .logs import LogCollector
from .screens import updates
from .screens._common import _items

Item = dict[str, Any]

MAX_ITEMS = 20
POLL_S = 5
FAILURE_LOG_TAIL = 40
RISKY_NOTES = ("database", "core infra")


def _inner(data: Any) -> Item:
    """The UpdaterResult inside a (possibly enveloped) ``containers update`` result."""
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        return data["data"]
    return data if isinstance(data, dict) else {}


def _nothing_applied(inner: Item, rows: list[Item]) -> bool:
    """True when an UpdaterResult says nothing was updated, restarted or failed (its counts are all zero).

    Only counts the server actually sent decide it: an older or enveloped result without them is left to the
    health wait as before.
    """
    counts = [inner.get(k) for k in ("updated", "restarted", "failed")]
    if inner.get("updated") is None or not all(isinstance(c, int) or c is None for c in counts):
        return False
    if any(c for c in counts):
        return False
    return not any(r.get("status") in ("updated", "restarted") for r in rows)


def _risky(item: Item) -> list[str]:
    return [n for n in RISKY_NOTES if n in item.get("risk", [])]


class UpdateSequence:
    def __init__(self, runner: CliRunner, collector: LogCollector | None, audit: AuditLog,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> None:
        self.runner = runner
        self.collector = collector
        self.audit = audit
        self.sleep = sleep
        self.clock = clock

    # -- planning --------------------------------------------------------------------------------------

    def plan(self, names: Any, env_id: str | None) -> Item:
        """``{ok, env_id, plan: [...], refused: [...], risky: [...]}`` from the updates board. Runs nothing."""
        if not isinstance(names, list) or not names or not all(isinstance(n, str) and n.strip() for n in names):
            return {"ok": False, "error": "items must be a non-empty list of container or project names"}
        if len(names) > MAX_ITEMS:
            return {"ok": False, "error": f"at most {MAX_ITEMS} items per sequence"}
        if effective_readonly(self.runner.settings):
            return {"ok": False,
                    "error": f"This server is read-only ({readonly_cause(self.runner.settings)})."}
        board = updates.collect(self.runner, env_id)
        if not board.get("ok") and "items" not in board:
            return {"ok": False, "error": board.get("error") or "could not read pending updates"}
        env = board.get("env_id")
        pending = board.get("items") or []
        plan: list[Item] = []
        refused: list[Item] = []
        seen: set[tuple[str, str]] = set()
        for raw in names:
            kind, _, name = raw.strip().partition(":") if raw.strip().startswith(("container:", "project:")) \
                else ("", "", raw.strip())
            matches = [i for i in pending if i["name"] == name and (not kind or i["kind"] == kind)] or \
                [i for i in pending if i["name"].lower() == name.lower() and (not kind or i["kind"] == kind)]
            if len(matches) > 1:
                refused.append({"item": raw, "reason": "both a container and a project have this name; "
                                                       "write container:<name> or project:<name>"})
                continue
            if not matches:
                refused.append({"item": raw, "reason": "no pending update for it in arcane_check what=updates "
                                                       "(already up to date, or not found)"})
                continue
            item = matches[0]
            key = (item["kind"], item["name"])
            if key in seen:
                refused.append({"item": raw, "reason": "listed twice"})
                continue
            seen.add(key)
            if item.get("self"):
                refused.append({"item": raw, "reason": "this is the MCP server's own deployment: update it from "
                                                       "the Arcane UI"})
                continue
            if item.get("blockers"):
                refused.append({"item": raw, "reason": " ".join(item["blockers"])})
                continue
            plan.append(item)
        return {"ok": not refused, "env_id": env, "env_name": board.get("env_name"),
                "plan": [self._planned(i) for i in plan], "refused": refused,
                "risky": [i["name"] for i in plan if _risky(i)], "_items": plan}

    @staticmethod
    def _planned(i: Item) -> Item:
        out = {k: i[k] for k in ("kind", "name", "image", "currentVersion", "latestVersion", "level") if i.get(k)}
        if _risky(i):
            out["needs_approval"] = ", ".join(_risky(i))
        if i.get("stale"):
            out["note"] = "update flag is unverified (checked a while ago); it may turn out to be up to date"
        if i.get("backup"):
            out["backup_first"] = i["backup"]
        return out

    # -- running ---------------------------------------------------------------------------------------

    def run(self, names: Any, env_id: str | None = None, confirm: bool = False) -> Item:
        planned = self.plan(names, env_id)
        items = planned.pop("_items", [])
        if not planned.get("ok"):
            return {**planned, "message": planned.get("error") or "Nothing was updated: fix or remove the refused "
                                                                     "items and call again."}
        if planned["risky"] and not confirm:
            return {**planned, "ok": False, "needs_confirmation": True,
                    "reason": f"Includes databases or core infrastructure: {', '.join(planned['risky'])}.",
                    "message": "Nothing was updated. Show the user this plan (back up databases first), and call "
                               "again with confirm=true only after they approve it."}
        env = planned["env_id"]
        results: list[Item] = []
        stopped: Item | None = None
        with tasks_mod.background_job(f"update sequence ({len(items)} items)"):
            for item in items:
                if tasks_mod.cancel_requested():
                    stopped = {"item": item["name"], "reason": "cancelled"}
                    break
                result = self._one(item, env, confirm)
                results.append(result)
                if result["status"] not in ("updated", "already up to date"):
                    stopped = {"item": item["name"], "reason": result["status"]}
                    break
        remaining = [i["name"] for i in items[len(results):]]
        out: Item = {"ok": stopped is None, "env_id": env, "env_name": planned.get("env_name"), "results": results,
                     "counts": {"updated": sum(1 for r in results if r["status"] == "updated"),
                                "already_up_to_date": sum(1 for r in results if r["status"] == "already up to date"),
                                "failed": sum(1 for r in results if r["status"] not in ("updated", "already up to date")),
                                "not_run": len(remaining)}}
        if stopped:
            out["stopped"] = stopped
            out["not_run"] = remaining
            out["message"] = (f"Stopped at {stopped['item']} ({stopped['reason']}); the items after it were not "
                              "touched. Show the user the failure and ask how to proceed.")
        self.audit.record(tool="arcane_update_sequence", env_id=env, items=[i["name"] for i in items],
                          outcome="ok" if stopped is None else "stopped", confirm=confirm,
                          updated=out["counts"]["updated"])
        return out

    def _one(self, item: Item, env: str, confirm: bool) -> Item:
        name, kind = item["name"], item["kind"]
        args = ["containers", "update", name] if kind == "container" else ["projects", "upgrade", name]
        started = self.clock()
        res = self.runner.run(args, env_id=env, confirm=confirm)
        out: Item = {"kind": kind, "name": name, "image": item.get("image")}
        if item.get("currentVersion") or item.get("latestVersion"):
            out["version"] = f"{item.get('currentVersion') or '?'} -> {item.get('latestVersion') or 'newer image'}"
        inner = _inner(res.get("data"))
        if inner.get("activityId"):
            out["activityId"] = inner["activityId"]
        rows = [r for r in inner.get("items") or [] if isinstance(r, dict)]
        for row in rows:
            for key in ("previousImage", "rollback"):
                if row.get(key) and key not in out:
                    out[key] = row[key]
            new = (row.get("newImages") or {}).get("main") if isinstance(row.get("newImages"), dict) else None
            if new and "newImage" not in out:
                out["newImage"] = new
        if not res.get("ok") or res.get("needs_confirmation") or res.get("self_target"):
            out.update(status="update failed", error=res.get("error") or res.get("message") or "update failed")
            return self._with_failure_details(out, item, env)
        bad = next((r for r in rows if r.get("status") in ("failed", "blocked")), None)
        if bad:
            out.update(status="update failed", error=bad.get("error") or bad.get("status"))
            return self._with_failure_details(out, item, env)
        if rows and not any(r.get("status") == "updated" for r in rows) \
                and all(r.get("status") == "skipped" for r in rows):
            note = next((r["note"] for r in rows if r.get("note")), None) or \
                next((r.get("error") for r in rows if r.get("error")), None) or "nothing to update"
            out.update(status="already up to date", note=note)
            return out
        if _nothing_applied(inner, rows):
            # Since Arcane 3.2 `projects upgrade` only runs the updater, which changes nothing when no newer
            # image exists; the result then has no rows (or none updated) and zero counts.
            out.update(status="already up to date", note="Arcane found no newer image to apply")
            return out
        health = self._wait_healthy(item, env, started)
        out["health"] = health
        if health["ok"]:
            out["status"] = "updated"
            return out
        out["status"] = "unhealthy after update" if not health.get("timed_out") else "not healthy before the timeout"
        return self._with_failure_details(out, item, env, health.get("container"))

    def _containers(self, item: Item, env: str) -> list[Item]:
        res = self.runner.run(["containers", "list", "--all"], env_id=env)
        rows = _items(res)
        if item["kind"] == "container":
            return [c for c in rows if str(c.get("name")) == item["name"]]
        return [c for c in rows if str(c.get("project")) == item["name"]]

    def _wait_healthy(self, item: Item, env: str, started: float) -> Item:
        """Poll until every container of the item runs (and is healthy where it has a healthcheck)."""
        timeout = self.runner.settings.update_health_timeout_s
        deadline = self.clock() + timeout
        last: Item = {}
        while True:
            rows = self._containers(item, env)
            state = self._assess(item, rows)
            last = state
            if state["ok"] or state.get("failed"):
                break
            if self.clock() >= deadline or tasks_mod.cancel_requested():
                last = {**state, "timed_out": True}
                break
            self.sleep(POLL_S)
        last["waited_s"] = int(self.clock() - started)
        last.pop("failed", None)
        return last

    @staticmethod
    def _assess(item: Item, rows: list[Item]) -> Item:
        if not rows:
            return {"ok": False, "state": "no containers found yet"}
        summary = {str(c.get("name")): (c.get("health") or c.get("state") or "?") for c in rows}
        for c in rows:
            state, health, status = c.get("state"), c.get("health"), str(c.get("status") or "")
            exited_ok = item["kind"] == "project" and state == "exited" and status.startswith("Exited (0)")
            if health == "unhealthy":
                return {"ok": False, "failed": True, "containers": summary, "container": c.get("name")}
            if state in ("exited", "dead") and not exited_ok:
                return {"ok": False, "failed": True, "containers": summary, "container": c.get("name")}
        waiting = [c for c in rows if not (c.get("state") == "running" and c.get("health") in (None, "healthy"))
                   and not (item["kind"] == "project" and c.get("state") == "exited"
                            and str(c.get("status") or "").startswith("Exited (0)"))]
        if waiting:
            return {"ok": False, "containers": summary, "container": waiting[0].get("name")}
        return {"ok": True, "containers": summary}

    def _with_failure_details(self, out: Item, item: Item, env: str, container: Any = None) -> Item:
        failed = self.runner.run(["activities", "list", "--status", "failed", "--limit", "10"], env_id=env)
        mine = [a for a in _items(failed) if str(a.get("resourceName") or "") in (item["name"], str(container or ""))]
        if mine:
            out["failedActivity"] = mine[0]
        target = str(container or (item["name"] if item["kind"] == "container" else ""))
        if target and self.collector is not None and self.runner.settings.logs_enabled:
            logs = self.collector.collect(container=target, env_id=env, tail=FAILURE_LOG_TAIL)
            if logs.get("ok"):
                section = (logs.get("logs") or [{}])[0]
                out["logs"] = {"container": target, "lines": section.get("lines") or []}
            else:
                out["logs_error"] = str(logs.get("error") or "could not read logs")
        return out

