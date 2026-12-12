"""arcane_update_sequence: plan checks, one-at-a-time updates, health waits and stop-on-failure."""

import io
import json
from types import SimpleNamespace

import pytest
from mcp import Client

from arcane_mcp import cli as cli_mod
from arcane_mcp import server as server_mod
from arcane_mcp.audit import AuditLog, Redactor
from arcane_mcp.sequence import UpdateSequence

from .test_screens import ctr, proj


def healthy(c, health="healthy"):
    return {**c, "status": f"Up 1 minute ({health})"}


class Fake:
    """subprocess.run stand-in. ``containers list`` answers come from a queue (the last one repeats)."""

    def __init__(self, containers, projects=(), updates=None, failed=()):
        self.calls = []
        self.containers = list(containers)
        self.projects = {"data": list(projects)}
        self.updates = updates or {}
        self.failed = {"data": list(failed)}

    def __call__(self, argv, **kw):
        args = argv[4:]
        self.calls.append(args)

        def out(data, code=0, err=""):
            return SimpleNamespace(returncode=code, stderr=err, stdout=json.dumps(data))

        if args[:2] == ["environments", "list"]:
            return out({"data": [{"id": "0", "name": "homelab", "status": "online"}]})
        if args[:2] == ["containers", "list"]:
            page = self.containers[0] if len(self.containers) == 1 else self.containers.pop(0)
            return out({"data": page})
        if args[:2] == ["projects", "list"]:
            return out(self.projects)
        if args[:2] == ["activities", "list"]:
            return out(self.failed)
        if args[:2] in (["containers", "update"], ["projects", "upgrade"]):
            code, data = self.updates.get(args[2], (0, {"data": {"activityId": f"act-{args[2]}", "items": [
                {"resourceName": args[2], "status": "updated", "oldImages": {"main": f"{args[2]}@sha256:old"},
                 "newImages": {"main": f"{args[2]}:new"}}]}}))
            return out(data, code, "" if code == 0 else "Error\nupdate failed")
        return out({"data": {}})

    def updated(self):
        return [a[:3] for a in self.calls if a[:2] in (["containers", "update"], ["projects", "upgrade"])]


@pytest.fixture
def seq(runner, monkeypatch):
    def make(fake, timeout=None):
        monkeypatch.setattr(cli_mod.subprocess, "run", fake)
        clock = {"t": 0.0}
        if timeout:
            monkeypatch.setattr(runner, "settings", runner.settings.__class__(
                **{**runner.settings.__dict__, "update_health_timeout_s": timeout}))
        s = UpdateSequence(runner, None, AuditLog(None, Redactor([]), io.StringIO()),
                           sleep=lambda n: clock.__setitem__("t", clock["t"] + n), clock=lambda: clock["t"])
        return s
    return make


APP = ctr("app", "example/app:1.0", update=True, latest="1.1")
WEB = ctr("web", "example/web:2.0", update=True)
DB = ctr("db", "postgres:18", update=True)


def test_updates_in_order_and_waits_for_health(seq):
    starting = [healthy(APP, "health: starting"), healthy(WEB)]
    fake = Fake([[APP, WEB], starting, [healthy(APP), healthy(WEB)]])
    r = seq(fake).run(["web", "app"])
    assert r["ok"] and fake.updated() == [["containers", "update", "web"], ["containers", "update", "app"]]
    web, app = r["results"]
    assert web["status"] == app["status"] == "updated" and app["health"]["ok"]
    assert app["activityId"] == "act-app" and app["previousImage"] == "app@sha256:old"
    assert app["version"] == "current -> 1.1" and "roll back" in app["rollback"]
    assert r["counts"] == {"updated": 2, "already_up_to_date": 0, "failed": 0, "not_run": 0}


def test_stops_at_the_first_unhealthy_item(seq):
    failure = {"id": "act-9", "type": "container_redeploy", "status": "failed", "resourceName": "web",
               "latestMessage": "healthcheck failed"}
    fake = Fake([[APP, WEB], [healthy(WEB, "unhealthy")]], failed=[failure])
    r = seq(fake).run(["web", "app"])
    assert r["ok"] is False and fake.updated() == [["containers", "update", "web"]]
    assert r["stopped"] == {"item": "web", "reason": "unhealthy after update"} and r["not_run"] == ["app"]
    assert r["results"][0]["failedActivity"]["id"] == "act-9"
    assert r["counts"]["not_run"] == 1 and "ask how to proceed" in r["message"]


def test_stops_when_health_never_arrives(seq):
    fake = Fake([[APP, WEB], [healthy(WEB, "health: starting")]])
    r = seq(fake, timeout=30).run(["web", "app"])
    assert r["stopped"]["reason"] == "not healthy before the timeout" and r["results"][0]["health"]["timed_out"]
    assert fake.updated() == [["containers", "update", "web"]]


def test_failed_update_stops(seq):
    fake = Fake([[APP, WEB]], updates={"web": (1, {})})
    r = seq(fake).run(["web", "app"])
    assert r["results"][0]["status"] == "update failed" and r["not_run"] == ["app"]


def test_stale_flag_is_already_up_to_date_and_continues(seq):
    stale = (0, {"data": {"items": [{"resourceName": "web", "status": "skipped",
                                      "error": "image digest unchanged after pull"}]}})
    fake = Fake([[APP, WEB], [healthy(APP)]], updates={"web": stale})
    r = seq(fake).run(["web", "app"])
    assert r["ok"] and [x["status"] for x in r["results"]] == ["already up to date", "updated"]
    assert r["results"][0]["note"].startswith("already up to date")


def test_plan_is_checked_before_anything_runs(seq):
    me = ctr("arcane-cli-mcp", "ghcr.io/joshnewman17/arcane-cli-mcp:latest", update=True)
    fake = Fake([[APP, me, ctr("fine", "example/fine:1")]])
    r = seq(fake).run(["app", "arcane-cli-mcp", "fine", "app"])
    assert r["ok"] is False and fake.updated() == []
    reasons = {x["item"]: x["reason"] for x in r["refused"]}
    assert "own deployment" in reasons["arcane-cli-mcp"] and "no pending update" in reasons["fine"]
    assert reasons["app"] == "listed twice"
    assert seq(fake).run([])["ok"] is False and seq(fake).run(["x"] * 21)["ok"] is False


def test_blocked_items_are_refused(seq):
    pg17 = ctr("pg", "postgres:17", update=True, latest="18")
    pg17["updateInfo"]["updateType"] = "tag"
    fake = Fake([[pg17]])
    r = seq(fake).run(["pg"])
    assert r["ok"] is False and "pg_upgrade" in r["refused"][0]["reason"] and fake.updated() == []


def test_databases_need_confirmation(seq):
    fake = Fake([[APP, DB], [healthy(APP), healthy(DB)]])
    s = seq(fake)
    r = s.run(["app", "db"])
    assert r["needs_confirmation"] is True and r["risky"] == ["db"] and fake.updated() == []
    assert r["plan"][1]["needs_approval"] == "database" and "pg_dumpall" in r["plan"][1]["backup_first"][0]
    r = s.run(["app", "db"], confirm=True)
    assert r["ok"] and fake.updated() == [["containers", "update", "app"], ["containers", "update", "db"]]


def test_project_items_and_prefixes(seq):
    paperless = [ctr("paperless-web", "example/paperless:2.1", project="paperless", update=True)]
    fake = Fake([paperless + [APP], [healthy(c) for c in paperless]], projects=[proj("paperless", update=True)])
    r = seq(fake).run(["project:paperless"])
    assert r["ok"] and fake.updated() == [["projects", "upgrade", "paperless"]]
    assert r["results"][0]["health"]["containers"] == {"paperless-web": "healthy"}


def test_readonly_server_runs_nothing(seq, runner, monkeypatch):
    fake = Fake([[APP]])
    s = seq(fake)
    monkeypatch.setattr(runner, "settings", runner.settings.__class__(**{**runner.settings.__dict__, "readonly": True}))
    assert "read-only" in s.run(["app"])["error"] and fake.updated() == []


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_tool_is_registered_and_gated(settings, monkeypatch):
    fake = Fake([[APP, DB]])
    monkeypatch.setattr(cli_mod.subprocess, "run", fake)
    async with Client(server_mod.build_server(settings)) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
        assert set(tools["arcane_update_sequence"].input_schema["properties"]) == {"items", "env_id", "confirm"}
        r = (await c.call_tool("arcane_update_sequence", {"items": ["db"]})).structured_content
    assert r["needs_confirmation"] is True and fake.updated() == []


def test_project_upgrade_with_no_newer_image_is_already_up_to_date(seq):
    # Arcane 3.2+: `projects upgrade` runs the updater, which applies nothing when no newer image exists.
    nothing = (0, {"data": {"activityId": "act-p", "items": [], "checked": 1, "updated": 0, "restarted": 0,
                            "skipped": 0, "failed": 0, "duration": "1s"}})
    paperless = [ctr("paperless-web", "example/paperless:2.1", project="paperless", update=True)]
    fake = Fake([paperless + [APP], [healthy(APP)]], projects=[proj("paperless", update=True)],
                updates={"paperless": nothing})
    r = seq(fake).run(["project:paperless", "app"])
    assert r["ok"] and [x["status"] for x in r["results"]] == ["already up to date", "updated"]
    assert "no newer image" in r["results"][0]["note"]
    assert r["counts"]["already_up_to_date"] == 1 and r["counts"]["updated"] == 1


def test_counts_with_an_update_still_wait_for_health(seq):
    applied = (0, {"data": {"items": [], "checked": 1, "updated": 1, "skipped": 0, "failed": 0}})
    fake = Fake([[APP, WEB], [healthy(WEB)]], updates={"web": applied})
    r = seq(fake).run(["web"])
    assert r["ok"] and r["results"][0]["status"] == "updated" and r["results"][0]["health"]["ok"]
