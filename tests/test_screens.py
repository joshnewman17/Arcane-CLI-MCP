"""The interactive screens: payloads, text fallbacks and the hand-offs they display."""

import json
from datetime import datetime, timezone

import pytest

from arcane_mcp import policy
from arcane_mcp.screens import _common as common

from .conftest import API_KEY, make_settings  # noqa: F401
from .test_shaping import cli  # noqa: F401 - fixture


# -- _common ------------------------------------------------------------------------------------------


def test_handoff_routine_and_asks_first():
    routine = common.handoff("Update mealie", ["containers", "update", "mealie"], "0")
    assert routine == {"label": "Update mealie", "tool": "arcane_run", "args": ["containers", "update", "mealie"],
                       "env_id": "0", "approval": "routine", "reason": None, "self": False}
    asks = common.handoff("Delete unused volumes", ["volumes", "prune"], "0")
    assert asks["approval"] == "asks first" and "unused volumes" in asks["reason"]
    # Computed only: the hand-off carries no way to approve itself.
    assert not {"confirm", "allow_self"} & set(asks)


def test_handoff_blocked_command_is_labelled():
    assert common.handoff("x", ["auth", "login"], "0")["approval"] == "blocked"


def test_template_handoffs_are_flagged_so_views_never_send_them(runner, cli):  # noqa: F811
    assert "needs_input" not in common.handoff("Update", ["containers", "update", "mealie"], "0")
    assert common.handoff("Ignore", ["images", "vulnerabilities", "ignore", "CVE-1", "--reason", "<your reason>"], "0",
                          needs_input=True)["needs_input"] is True


def test_handoff_text():
    h = common.handoff("Update", ["containers", "update", "mealie"], "0")
    assert common.handoff_text(h) == 'arcane_run {"args":["containers","update","mealie"],"env_id":"0"}'
    assert "Arcane UI" in common.handoff_text({**h, "self": True})


def test_run_ro_rejects_anything_that_is_not_read_only(runner, cli):  # noqa: F811
    fake = cli()
    common.run_ro(runner, ["containers", "list", "--all"], "0")
    assert fake.command_calls() == [["containers", "list", "--all", "--env", "0", "--json"]]
    for args in (["volumes", "prune"], ["containers", "update", "x"], ["images", "vulnerabilities", "scan", "x"]):
        with pytest.raises(AssertionError):
            common.run_ro(runner, args, "0")
    assert len(fake.command_calls()) == 1  # nothing else reached the CLI


def test_self_name_match(settings):
    assert common.is_self_project(settings, "arcane-cli-mcp") and common.is_self_project(settings, "Arcane-CLI-MCP")
    assert not common.is_self_project(settings, "mealie")
    assert common.is_self_container(settings, "arcane-cli-mcp")
    assert common.is_self_container(settings, "/arcane-cli-mcp-tunnel")
    assert common.is_self_container(settings, "something", project="arcane-cli-mcp")
    assert not common.is_self_container(settings, "mealie", project="mealie")


def test_envelope(runner, cli):  # noqa: F811
    cli(envs=[{"id": "0", "name": "homelab"}])
    payload, env = common.envelope(runner, None)
    assert env == "0" and payload["env_name"] == "homelab" and payload["ok"]
    bad, env = common.envelope(runner, "nope")
    assert env is None and bad["ok"] is False and "unknown env_id" in bad["error"]


# -- helpers shared by the screen tests -----------------------------------------------------------------

from pathlib import Path  # noqa: E402

from mcp import Client  # noqa: E402

from arcane_mcp import server as server_mod  # noqa: E402
from arcane_mcp.screens import disk, updates, vulns  # noqa: E402
from arcane_mcp.screens import project as project_screen  # noqa: E402
from arcane_mcp.ui import load_view  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
READ_ONLY_PATHS = {r.prefix for r in policy.READONLY}


def assert_only_read_only(fake):
    calls = fake.command_calls()
    assert calls
    for args in calls:
        assert policy.command_path(args) in READ_ONLY_PATHS, args
        assert "--yes" not in args


def secret_free(payload, text):
    assert API_KEY not in json.dumps(payload) and API_KEY not in text


def ctr(name, image=None, project=None, update=False, latest=None, error=None, state="running", labels=None):
    labels = {**(labels or {}), **({"com.docker.compose.project": project} if project else {})}
    info = {"hasUpdate": update, "currentVersion": "current"}
    if latest:
        info["latestVersion"] = latest
    if error:
        info["error"] = error
    return {"id": f"{name}-0123456789abcdef", "names": [f"/{name}"], "image": image or f"example/{name}:1.0",
            "state": state, "status": "Up 2 days", "labels": labels, "updateInfo": info, "ports": []}


def proj(name, update=False, errors=0, running=1, total=1):
    return {"id": f"id-{name}", "name": name, "status": "running", "runningCount": running, "serviceCount": total,
            "updateInfo": {"hasUpdate": update, "errorCount": errors, "imagesWithUpdates": 1 if update else 0}}


async def call_tool(settings, name, args=None):
    async with Client(server_mod.build_server(settings)) as c:
        return await c.call_tool(name, args or {})


@pytest.fixture
def anyio_backend():
    return "asyncio"


# -- update review ----------------------------------------------------------------------------------------

UPDATE_CONTAINERS = {"data": [
    ctr("mealie", "ghcr.io/mealie-recipes/mealie:v1.0.0", update=True, latest="v2.0.0"),
    ctr("db", "postgres:latest", project="paperless", update=True),
    ctr("paperless-web", "ghcr.io/paperless-ngx/paperless-ngx:2.1", project="paperless", update=True, latest="2.2"),
    ctr("arcane-cli-mcp", "ghcr.io/joshnewman17/arcane-cli-mcp:latest", project="arcane-cli-mcp", update=True),
    ctr("flaky", "example/flaky:1.0", update=False, error=f"registry said no token={API_KEY}"),
    ctr("tunnel", "sha256:" + "b" * 64),
    ctr("fine", "example/fine:1.0"),
    ctr("traefik", "traefik:v3.1", update=True, latest="v3.2"),
]}
UPDATE_PROJECTS = {"data": [proj("paperless", update=True, total=2), proj("arcane-cli-mcp", update=True),
                            proj("fine")]}


@pytest.fixture
def update_cli(cli):  # noqa: F811
    return cli(responses={("containers", "list"): (0, UPDATE_CONTAINERS, ""),
                          ("projects", "list"): (0, UPDATE_PROJECTS, ""),
                          ("jobs", "list"): (0, json.loads((FIXTURES / "sample-jobs-list.json").read_text()), "")},
               envs=[{"id": "0", "name": "homelab", "status": "online"}])


def test_updates_items_risk_and_order(runner, update_cli):
    p = updates.collect(runner)
    assert p["ok"] and p["env_id"] == "0" and p["env_name"] == "homelab"
    by_name = {i["name"]: i for i in p["items"]}
    # Leaf items first; databases, then core infrastructure last.
    # flaky's check failed and no update is known: it is listed as unchecked, not as an update.
    assert [i["name"] for i in p["items"]] == ["arcane-cli-mcp", "mealie", "paperless", "traefik"]
    assert [u["name"] for u in p["unchecked"]] == ["flaky"] and "handoff" not in p["unchecked"][0]
    assert by_name["mealie"]["risk"] == ["major version 1 -> 2"] and by_name["mealie"]["level"] == "high"
    assert by_name["traefik"]["risk"] == ["core infra"] and by_name["traefik"]["level"] == "high"
    # postgres:latest in the project: a database on a moving tag can jump major versions.
    assert by_name["paperless"]["risk"][:2] == ["moving tag", "database"] and by_name["paperless"]["level"] == "high"
    assert by_name["arcane-cli-mcp"]["level"] == "medium"  # a moving tag alone is a note, not high risk
    assert "pg_dumpall" in by_name["paperless"]["backup"][0]
    assert by_name["paperless"]["kind"] == "project" and by_name["paperless"]["containers"] == ["db", "paperless-web"]
    assert by_name["paperless"]["handoff"]["args"] == ["projects", "upgrade", "paperless"]
    assert {i["name"] for i in p["items"]} == set(by_name)
    # Containers that are just in a flagged project aren't listed twice.
    assert "db" not in by_name and "paperless-web" not in by_name
    # 4 things to update: arcane-cli-mcp and paperless (projects), mealie and traefik; flaky only failed.
    assert p["counts"] == {"updates": 4, "containers": 5, "risky": 3, "errors": 1, "unchecked": 1, "untagged": 1,
                           "stale": 0, "blocked": 0, "by_level": {"low": 0, "medium": 1, "high": 3}}
    assert p["untagged"] == [{"name": "tunnel", "image": "b" * 12}]


def test_updates_counts_a_stopped_project_once(runner, cli):  # noqa: F811
    # A stopped project has no containers; its update is still one thing to update, and the text
    # doesn't show "?" for its image.
    stopped = {**proj("app", update=True, running=0), "status": "stopped"}
    cli(responses={("containers", "list"): (0, {"data": [ctr("solo", "example/solo:1.0", update=True)]}, ""),
                   ("projects", "list"): (0, {"data": [stopped]}, ""), ("jobs", "list"): (0, {"data": {}}, "")},
        envs=[{"id": "0", "name": "homelab", "status": "online"}])
    p = updates.collect(runner)
    assert [i["name"] for i in p["items"]] == ["app", "solo"]
    assert p["counts"]["updates"] == 2 and p["counts"]["containers"] == 1
    assert "- app (project): its images -> newer image" in updates.render_text(p)
    app = p["items"][0]
    assert app["stopped"] is True and "stopped: upgrade will start it" in app["risk"]


def one_board(cli, containers, projects=(), failed=()):  # noqa: F811
    cli(responses={("containers", "list"): (0, {"data": list(containers)}, ""),
                   ("projects", "list"): (0, {"data": list(projects)}, ""), ("jobs", "list"): (0, {"data": {}}, ""),
                   ("activities", "list"): (0, {"data": list(failed)}, "")},
        envs=[{"id": "0", "name": "homelab", "status": "online"}])


def with_info(c, **info):
    c["updateInfo"].update(info)
    return c


def test_updates_stale_flags_are_marked_with_a_recheck(runner, cli):  # noqa: F811 - issue #28
    old, fresh = "2026-01-01T00:00:00Z", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    one_board(cli, [with_info(ctr("postgresql18-fitness", "postgres:18", update=True), checkTime=old, updateType="digest"),
                    with_info(ctr("app", "example/app:1.0", update=True), checkTime=fresh)])
    p = updates.collect(runner)
    pg, app = sorted(p["items"], key=lambda i: i["name"] != "postgresql18-fitness")
    assert pg["stale"] is True and pg["checkedAt"] == old and pg["checkedMinutesAgo"] > 60
    assert pg["recheck"]["args"] == ["images", "updates", "check", "postgres:18"] and pg["recheck"]["approval"] == "routine"
    assert "stale" not in app and app["checkedMinutesAgo"] <= 1 and "recheck" not in app
    assert p["counts"]["stale"] == 1 and p["stale_after_minutes"] == 60
    text = updates.render_text(p)
    assert "(unverified: checked" in text and 're-check first: arcane_run {"args":["images","updates","check","postgres:18"]' in text


def test_updates_stopped_project_name_conflict_and_failed_auto_update(runner, cli):  # noqa: F811 - issue #29
    mealie_app = {**proj("mealie-app", update=True, running=0), "status": "stopped",
                  "runtimeServices": [{"name": "mealie", "status": "stopped", "image": "ghcr.io/mealie-recipes/mealie:nightly",
                                       "serviceConfig": {"container_name": "mealiev1"}}]}
    failure = {"id": "act-1", "type": "auto_update", "status": "failed", "resourceName": "mealie-app",
               "latestMessage": "auto_update failed: failed to up services: Error response from daemon: Conflict. "
                                'The container name "/mealiev1" is already in use by container "b9f238"',
               "startedAt": "2026-11-26T03:00:00Z"}
    one_board(cli, [ctr("mealiev1", "ghcr.io/mealie-recipes/mealie:nightly")], [mealie_app], [failure])
    item = updates.collect(runner)["items"][0]
    assert item["name"] == "mealie-app" and item["stopped"] is True
    assert item["conflicts"] == ["mealiev1"] and item["level"] == "high" and "handoff" not in item
    assert "already used by another container" in item["blockers"][0]
    assert item["lastFailure"]["type"] == "auto_update" and item["lastFailure"]["id"] == "act-1"
    text = updates.render_text(updates.collect(runner))
    assert "| BLOCKED" in text and "last failed auto_update" in text and "projects\",\"upgrade" not in text


def test_updates_conflict_from_the_failure_message_alone(runner, cli):  # noqa: F811
    failure = {"type": "auto_update", "status": "failed", "resourceName": "app",
               "error": 'Conflict. The container name \\"/other\\" is already in use', "startedAt": "2026-11-26T03:00:00Z"}
    one_board(cli, [ctr("app", "example/app:1.0", update=True)], [], [failure])
    assert updates.collect(runner)["items"][0]["conflicts"] == ["other"]


@pytest.mark.parametrize("image,kind,current,latest,level", [
    ("postgres:18", "digest", "18", "18", "low"),            # a rebuild of a pinned database tag
    ("example/app:1.4", "digest", None, None, "low"),
    ("example/app:latest", "digest", None, None, "low"),     # a moving tag alone is a note
    ("example/app:nightly", "digest", None, None, "medium"),  # unreleased builds
    ("example/app:1.4", "tag", "1.4", "1.5", "medium"),
    ("example/app:1.4", "tag", "1.4", "2.0", "high"),        # major bump
    ("mariadb:11.4", "tag", "11.4", "11.5", "high"),         # a database tag change
    ("postgres:latest", "digest", None, None, "high"),       # can jump majors
    ("traefik:v3.1", "digest", None, None, "medium"),        # core infra, rebuild
    ("traefik:v3.1", "tag", "v3.1", "v3.2", "high"),
])
def test_assess_tiers_by_update_type(image, kind, current, latest, level):  # issue #30
    assert updates.assess(image, kind, current, latest)["level"] == level


def test_updates_postgres_major_is_blocked_as_needs_migration(runner, cli):  # noqa: F811 - issue #32
    one_board(cli, [with_info(ctr("pg", "postgres:17", update=True, latest="18"), updateType="tag")])
    item = updates.collect(runner)["items"][0]
    assert item["migration"] is True and "handoff" not in item and "pg_upgrade" in item["blockers"][0]
    assert "major version 17 -> 18" in item["risk"] and item["backup"]
    assert updates.assess("postgres:17", "tag", "17", "17.2").get("migration") is None


def test_updates_versions_and_shared_images(runner, cli):  # noqa: F811 - issue #30
    runner_img = "myoung34/github-runner:latest"
    one_board(cli, [with_info(ctr("searxng", "searxng/searxng:latest", update=True, latest="2026.11.26-b5605b8f2"),
                              currentVersion="2026.11.23-a7163d091", updateType="digest"),
                    ctr("Docker-Github-Actions-Runner", runner_img, update=True),
                    ctr("runner", runner_img, project="lantern-runner", update=True)],
              [proj("lantern-runner", update=True)])
    p = updates.collect(runner)
    by = {i["name"]: i for i in p["items"]}
    assert by["searxng"]["currentVersion"] == "2026.11.23-a7163d091" and by["searxng"]["level"] == "low"
    assert by["Docker-Github-Actions-Runner"]["sameImage"] == ["lantern-runner"]
    assert by["lantern-runner"]["sameImage"] == ["Docker-Github-Actions-Runner"]
    text = updates.render_text(p)
    assert "searxng/searxng:latest 2026.11.23-a7163d091 -> 2026.11.26-b5605b8f2 [low:" in text
    assert "(same image as lantern-runner)" in text


def test_backup_hints_only_for_databases():
    assert "mariadb-dump" in updates.backup_hint("db", "mariadb:11")
    assert "mongodump" in updates.backup_hint("m", "mongo:7") and "redis-cli SAVE" in updates.backup_hint("r", "redis:7")
    assert updates.backup_hint("app", "example/app:1") is None


def test_updates_filter_by_project_and_container(runner, update_cli):
    p = updates.collect(runner, project="PAPER")
    assert [i["name"] for i in p["items"]] == ["paperless"] and p["filter"] == {"project": "paper"}
    assert p["counts"]["updates"] == 1
    assert "Filtered: only items whose project name contains 'paper'." in updates.render_text(p)
    # A container filter keeps loose containers by name, and a project only through a matching container.
    p = updates.collect(runner, container="traef")
    assert [i["name"] for i in p["items"]] == ["traefik"] and p["counts"]["updates"] == 1
    p = updates.collect(runner, container="nothing-like-this")
    assert p["items"] == [] and p["matched"] is False
    assert "Nothing matches the filter on homelab." in updates.render_text(p)


def test_updates_filter_is_validated(runner, update_cli):
    p = updates.collect(runner, project="x" * 101)
    assert p["ok"] is False and "too long" in p["error"]
    assert updates.collect(runner, container="a\nb")["ok"] is False


def test_updates_traefik_is_core_infra(runner, update_cli):
    item = next(i for i in updates.collect(runner)["items"] if i["name"] == "traefik")
    assert updates.risk_tags("traefik:v3.1") == ["core infra"]
    assert item["risk"] == ["core infra"]


@pytest.mark.parametrize("image,tags", [
    ("postgres:latest", ["moving tag", "database"]), ("redis", ["moving tag", "database"]),
    ("redis:7.2", ["database"]), ("ghcr.io/x/app:main-abc123", ["moving tag"]), ("x/app:develop", ["moving tag"]),
    ("registry.local:5000/team/app", ["moving tag"]), ("registry.local:5000/team/app:1.2", []),
    ("x/app:nightly", ["moving tag"]), ("x/app:edge", ["moving tag"]), ("x/app:1.2.3@sha256:" + "a" * 64, []),
    ("lscr.io/linuxserver/pihole:2024.1", ["core infra"]), ("x/mariadb:11", ["database"]), (None, []),
])
def test_risk_tags(image, tags):
    assert updates.risk_tags(image) == tags


def test_updates_handoff_for_loose_container_is_routine(runner, update_cli):
    mealie = next(i for i in updates.collect(runner)["items"] if i["name"] == "mealie")
    assert mealie["kind"] == "container" and mealie["latestVersion"] == "v2.0.0" and mealie["self"] is False
    assert mealie["handoff"]["args"] == ["containers", "update", "mealie"]
    assert mealie["handoff"]["approval"] == "routine" and mealie["handoff"]["env_id"] == "0"


def test_updates_self_project_has_no_command(runner, update_cli):
    p = updates.collect(runner)
    me = next(i for i in p["items"] if i["name"] == "arcane-cli-mcp")
    assert me["self"] is True and me["handoff"]["self"] is True
    text = updates.render_text(p)
    assert "arcane-cli-mcp (project): " in text and "(MCP server: use Arcane UI)" in text and "Arcane UI" in text
    assert 'arcane_run {"args":["projects","upgrade","arcane-cli-mcp"]' not in text


def test_updates_auto_update_from_jobs(runner, update_cli):
    assert updates.collect(runner)["auto_update"] == {"enabled": False, "unmet": ["Auto update enabled"]}
    assert "Auto-update job: off (needs: Auto update enabled)" in updates.render_text(updates.collect(runner))


def test_updates_text(runner, update_cli):
    text = updates.render_text(updates.collect(runner))
    assert text.splitlines()[0] == ("Updates in homelab: 4 to update (5 containers), 3 high risk (1 medium, 0 low), "
                                    "1 check errors")
    assert "Update checks that failed (what the last check hit;" in text
    assert "- update check failed: 1 (flaky)." in text and "flaky (" not in text.split("Update checks")[0]
    assert ('- mealie: ghcr.io/mealie-recipes/mealie:v1.0.0 current -> v2.0.0 [high: major version 1 -> 2] | run: '
            'arcane_run {"args":["containers","update","mealie"],"env_id":"0"}') in text
    assert "- paperless (project): postgres:latest, ghcr.io/paperless-ngx/paperless-ngx:2.1 current -> 2.2 " \
           "[high: moving tag, database," in text
    assert "back up first (on the Docker host): docker exec db sh -c 'pg_dumpall" in text
    assert "Untagged images" in text and "heuristics" in text


def test_updates_check_error_is_counted_and_redacted(runner, update_cli):
    p = updates.collect(runner)
    flaky = next(i for i in p["unchecked"] if i["name"] == "flaky")
    assert p["counts"]["errors"] == 1 and "registry said no" in flaky["updateError"]
    assert p["check_failures"][0]["names"] == ["flaky"] and p["check_failures"][0]["cause"] == "other"
    secret_free(p, updates.render_text(p))


def test_updates_only_runs_read_only_commands(runner, update_cli):
    updates.collect(runner)
    assert_only_read_only(update_cli)
    assert {tuple(a[:2]) for a in update_cli.command_calls()} == {("containers", "list"), ("projects", "list"),
                                                                  ("jobs", "list"), ("activities", "list")}


def test_updates_cli_failure(runner, cli):  # noqa: F811
    cli(responses={("containers", "list"): (1, "", "Error\nconnection refused"),
                   ("projects", "list"): (0, UPDATE_PROJECTS, ""), ("jobs", "list"): (1, "", "nope")})
    p = updates.collect(runner)
    assert p["ok"] is False and "connection refused" in p["error"]
    assert "connection refused" in updates.render_text(p)


# -- MCP wiring (every screen) ---------------------------------------------------------------------------

SCREENS = {
    "arcane_updates_board": ("ui://arcane-cli-mcp/updates-board.html", "updates_board",
                             {"env_id", "project", "container"}, {}),
    "arcane_disk_board": ("ui://arcane-cli-mcp/disk-board.html", "disk_board", {"env_id", "volume"}, {}),
    "arcane_vuln_board": ("ui://arcane-cli-mcp/vuln-board.html", "vuln_board",
                          {"env_id", "image", "project", "container"}, {}),
    "arcane_patch_board": ("ui://arcane-cli-mcp/patch-board.html", "patch_board",
                           {"env_id", "image", "all_agents"}, {}),
    "arcane_project_view": ("ui://arcane-cli-mcp/project-view.html", "project_view",
                            {"project", "env_id", "container", "tail"}, {"project": "shop"}),
}


@pytest.mark.anyio
@pytest.mark.parametrize("tool", SCREENS)
async def test_screen_wiring(tool, settings, update_cli):
    uri, view, props, _ = SCREENS[tool]
    async with Client(server_mod.build_server(settings)) as c:
        t = {x.name: x for x in (await c.list_tools()).tools}[tool]
        assert t.meta["ui"]["resourceUri"] == uri
        assert t.annotations.read_only_hint is True
        assert set(t.input_schema["properties"]) == props  # nothing can approve or override a guard
        assert "Example" in t.description
        read = await c.read_resource(uri)
    assert read.contents[0].mime_type == "text/html;profile=mcp-app"
    assert read.contents[0].meta["ui"]["permissions"]["clipboardWrite"] == {}
    assert read.contents[0].text == load_view(view)


@pytest.mark.anyio
@pytest.mark.parametrize("tool", SCREENS)
async def test_screen_unknown_env_is_flagged(tool, settings, cli):  # noqa: F811
    cli()
    r = await call_tool(settings, tool, {**SCREENS[tool][3], "env_id": "nope"})
    assert r.is_error and "unknown env_id" in r.content[0].text


@pytest.mark.anyio
async def test_screen_tools_pass_filters_through(settings, update_cli):
    r = await call_tool(settings, "arcane_updates_board", {"project": "paperless"})
    assert not r.is_error and [i["name"] for i in r.structured_content["items"]] == ["paperless"]


@pytest.mark.anyio
async def test_updates_tool_returns_text_and_structured_content(settings, update_cli):
    r = await call_tool(settings, "arcane_updates_board")
    assert not r.is_error and r.content[0].text.startswith("Updates in homelab")
    assert r.structured_content["counts"]["updates"] == 4


# -- disk review ---------------------------------------------------------------------------------------------


def img(tag, mb, in_use, ident="a"):
    return {"id": f"sha256:{ident * 64}", "repoTags": [tag] if tag else [], "size": mb * 1_000_000, "inUse": in_use,
            "usedBy": [], "updateInfo": {"hasUpdate": False}}


DISK_IMAGES = {"data": [img("mealie:1", 300, True), img("old/thing:1", 120, False, "b"), img(None, 40, False, "c")]}
DISK_CONTAINERS = {"data": [ctr("mealie", project="mealie"), ctr("watchtower", state="exited"),
                            ctr("leftover", state="created")]}


@pytest.fixture
def disk_cli(cli):  # noqa: F811
    sizes = json.loads((FIXTURES / "sample-volumes-sizes.json").read_text())
    usage = json.loads((FIXTURES / "synthetic-volumes-usage.json").read_text())
    return cli(responses={("volumes", "sizes"): (0, sizes, ""), ("images", "list"): (0, DISK_IMAGES, ""),
                          ("containers", "list"): (0, DISK_CONTAINERS, ""),
                          ("images", "counts"): (0, {"data": {"total": 3, "inUse": 1, "unused": 2}}, ""),
                          ("volumes", "usage"): (0, usage, "")},
               envs=[{"id": "0", "name": "homelab", "status": "online"}])


def test_disk_candidates_from_real_volume_sizes(runner, disk_cli):
    p = disk.collect(runner)
    assert p["ok"] and p["volumes"]["summary"]["anonymous_unreferenced_empty"] == 41
    named = {v["name"]: v for v in p["volumes"]["named"]}
    assert named["hermes_shared_volume"]["candidate"] is True
    assert named["arcane-trivy-cache"]["candidate"] is False and named["arcane-trivy-cache"]["why"] == "a container uses it"
    # This server's own volume is never a candidate.
    assert named["arcane-cli-mcp_data"]["candidate"] is False and named["arcane-cli-mcp_data"]["self"] is True
    titles = [c["title"] for c in p["candidates"]]
    assert "arcane-cli-mcp_data" not in titles and "hermes_shared_volume" in titles
    group = next(c for c in p["candidates"] if c["kind"] == "anonymous_volumes")
    assert group["count"] == p["volumes"]["summary"]["anonymous_unreferenced_empty"]
    assert group["title"] == "41 empty anonymous volumes (0 B)"
    assert group["handoff"]["args"] == ["volumes", "prune"] and group["handoff"]["approval"] == "asks first"
    assert "removes every unused volume" in group["warning"]
    volume = next(c for c in p["candidates"] if c["title"] == "hermes_shared_volume")
    assert volume["handoff"]["args"] == ["volumes", "delete", "hermes_shared_volume"]
    assert volume["handoff"]["approval"] == "asks first" and volume["handoff"]["reason"] == "Deletes a volume and its data."


def test_disk_images_and_stopped_containers(runner, disk_cli):
    p = disk.collect(runner)
    images = next(c for c in p["candidates"] if c["kind"] == "images")
    assert images["count"] == 2 and images["mb"] == 160 and images["title"] == "2 unused images (160 MB)"
    assert images["items"][0] == {"name": "old/thing:1", "mb": 120}
    assert images["handoff"]["args"] == ["images", "prune"] and images["handoff"]["approval"] == "asks first"
    stopped = next(c for c in p["candidates"] if c["kind"] == "containers")
    assert [i["name"] for i in stopped["items"]] == ["watchtower", "leftover"]
    assert "handoff" not in stopped  # review only
    assert p["images"]["counts"] == {"total": 3, "inUse": 1, "unused": 2}
    assert [h["args"] for h in p["handoffs"]] == [["images", "prune", "--dangling"], ["images", "prune"],
                                                  ["networks", "prune"], ["volumes", "prune"]]
    assert all(h["approval"] == "asks first" for h in p["handoffs"])
    assert p["reclaimable"]["volumes_size"] == "1.3 GB" and p["reclaimable"]["images_mb"] == 160


def test_disk_headline_leaves_out_arcanes_own_volumes(runner, cli):  # noqa: F811
    # A prune would remove Arcane's unreferenced scan cache too, but the headline only counts what the
    # board offers for review.
    sizes = [{"name": "arcane-trivy-cache", "size": 3_800_000_000, "refCount": 0},
             {"name": "hermes_shared_volume", "size": 1_300_000_000, "refCount": 0}]
    cli(responses={("volumes", "sizes"): (0, sizes, ""), ("images", "list"): (0, DISK_IMAGES, ""),
                   ("containers", "list"): (0, {"data": []}, "")},
        envs=[{"id": "0", "name": "homelab", "status": "online"}])
    p = disk.collect(runner)
    r = p["reclaimable"]
    assert r["volumes_size"] == "5.1 GB"  # what a full prune removes, still reported
    assert r["kept_size"] == "3.8 GB" and r["review_volumes_size"] == "1.3 GB"
    assert r["review_size"] == "1.5 GB"  # 1.3 GB of volumes + 160 MB of unused images
    text = disk.render_text(p)
    assert "Worth reviewing: about 1.5 GB (1.3 GB of unused volumes; 3.8 GB more is Arcane's own and kept" in text
    assert "A full volume prune would remove 5.1 GB." in text


def test_disk_keep_hint_for_data_like_names(runner, cli):  # noqa: F811
    sizes = [{"name": "app_postgres_data", "size": 5_000_000, "refCount": 0},
             {"name": "scratch", "size": 10, "refCount": 0}]
    cli(responses={("volumes", "sizes"): (0, sizes, ""), ("images", "list"): (0, {"data": []}, ""),
                   ("containers", "list"): (0, {"data": []}, "")})
    p = disk.collect(runner)
    by = {c["title"]: c for c in p["candidates"]}
    assert "keep_hint" in by["app_postgres_data"] and "keep_hint" not in by["scratch"]
    assert "the name suggests real data" in disk.render_text(p)


def test_disk_never_offers_arcanes_own_volumes_for_deletion(runner, cli):  # noqa: F811
    # Real instance: no container references these between runs, yet arcane-backups holds the only backups.
    sizes = {"summary": {"unreferenced_count": 4, "unreferenced_size": "5.0 GB"},
             "named": [{"name": "arcane-backups", "size": "24.7 MB", "bytes": 24_670_955, "refCount": 0},
                       {"name": "arcane-trivy-cache", "size": "3.7 GB", "bytes": 3_698_295_090, "refCount": 0},
                       {"name": "Arcane_data", "size": "1 MB", "bytes": 1_000_000, "refCount": 0},
                       {"name": "arcanex-notes", "size": "1 MB", "bytes": 1_000_000, "refCount": 0}]}
    cli(responses={("volumes", "sizes"): (0, sizes, ""), ("images", "list"): (0, {"data": []}, ""),
                   ("containers", "list"): (0, {"data": []}, "")})
    p = disk.collect(runner)
    named = {v["name"]: v for v in p["volumes"]["named"]}
    for name in ("arcane-backups", "arcane-trivy-cache", "Arcane_data"):
        assert named[name]["candidate"] is False and named[name]["protected"] is True, name
    assert named["arcanex-notes"]["candidate"] is True and "protected" not in named["arcanex-notes"]  # a lookalike
    assert [c["title"] for c in p["candidates"]] == ["arcanex-notes"]
    # `volumes prune` would still take them, so every prune hand-off says so.
    prune = next(h for h in p["handoffs"] if h["args"] == ["volumes", "prune"])
    assert "arcane-backups" in prune["warning"] and "Arcane_data" in prune["warning"]
    text = disk.render_text(p)
    assert "Not offered for cleanup (Arcane's own): arcane-backups, arcane-trivy-cache, Arcane_data" in text
    assert "hold your backups" in text


def test_disk_prune_warning_only_names_arcane_volumes_when_present(runner, cli, disk_cli):  # noqa: F811
    # The recorded sample has an unreferenced arcane-backups; a host without any gets the plain warning.
    p = disk.collect(runner)
    prune = next(h for h in p["handoffs"] if h["args"] == ["volumes", "prune"])
    assert "Arcane's own (arcane-backups)" in prune["warning"]
    cli(responses={("volumes", "sizes"): (0, [{"name": "scratch", "size": 10, "refCount": 0}], ""),
                   ("images", "list"): (0, {"data": []}, ""), ("containers", "list"): (0, {"data": []}, "")})
    plain = next(h for h in disk.collect(runner)["handoffs"] if h["args"] == ["volumes", "prune"])
    assert "Arcane's own" not in plain["warning"] and "removes every unused volume" in plain["warning"]


def test_disk_volume_usage_drilldown(runner, disk_cli):
    p = disk.collect(runner, volume="hermes_shared_volume")
    assert p["usage"]["ok"] and p["usage"]["in_use_by"] == ["hermes-api", "hermes-worker"]
    assert ["volumes", "usage", "hermes_shared_volume", "--env", "0", "--json"] in disk_cli.command_calls()
    assert "Volume hermes_shared_volume is used by: hermes-api, hermes-worker" in disk.render_text(p)
    assert "usage" not in disk.collect(runner)


def test_disk_rejects_odd_volume_names(runner, disk_cli):
    p = disk.collect(runner, volume="x; rm -rf /")
    assert p["usage"]["ok"] is False and "volume must be" in p["usage"]["error"]
    assert not any(a[:2] == ["volumes", "usage"] for a in disk_cli.command_calls())


def test_disk_text(runner, disk_cli):
    text = disk.render_text(disk.collect(runner))
    assert text.startswith("Disk in homelab: 53 volumes (4.7 GB), 47 unreferenced (1.3 GB); 2 of 3 images unused (160 MB)")
    assert '- volume hermes_shared_volume (1.3 GB): no container references it | run: arcane_run ' \
           '{"args":["volumes","delete","hermes_shared_volume"],"env_id":"0"} [asks first]' in text
    assert "- 41 empty anonymous volumes (0 B)" in text and "Warning: `volumes prune` removes every unused" in text
    assert "- 2 stopped containers (review only): watchtower (exited), leftover (created)" in text
    assert "Other options, safest first" in text and '"images","prune","--dangling"' in text


def test_disk_only_runs_read_only_commands(runner, disk_cli):
    p = disk.collect(runner, volume="hermes_shared_volume")
    assert_only_read_only(disk_cli)
    secret_free(p, disk.render_text(p))


def test_disk_secrets_are_redacted(runner, cli):  # noqa: F811
    leaky = ctr("leaky", state="exited", labels={"note": f"token={API_KEY}"})
    leaky["status"] = f"Exited token={API_KEY}"
    cli(responses={("volumes", "sizes"): (0, [], ""), ("images", "list"): (0, {"data": []}, ""),
                   ("containers", "list"): (0, {"data": [leaky]}, "")})
    p = disk.collect(runner)
    assert p["candidates"] and API_KEY not in json.dumps(p) and API_KEY not in disk.render_text(p)


def test_disk_cli_failure(runner, cli):  # noqa: F811
    cli(responses={("volumes", "sizes"): (1, "", "Error\nconnection refused"),
                   ("images", "list"): (0, DISK_IMAGES, ""), ("containers", "list"): (0, DISK_CONTAINERS, "")})
    p = disk.collect(runner)
    assert p["ok"] is False and "connection refused" in p["error"]
    assert "connection refused" in disk.render_text(p)


@pytest.mark.anyio
async def test_disk_tool_returns_text_and_structured_content(settings, disk_cli):
    r = await call_tool(settings, "arcane_disk_board", {"volume": "hermes_shared_volume"})
    assert not r.is_error and r.content[0].text.startswith("Disk in homelab")
    assert r.structured_content["usage"]["in_use_by"] == ["hermes-api", "hermes-worker"]


# -- vulnerability review --------------------------------------------------------------------------------------


def vimg(tag, used_by, scan=None, update=False, ident="a", in_use=None):
    raw = {"id": f"sha256:{ident * 64}", "repoTags": [tag], "size": 50_000_000,
           "inUse": bool(used_by) if in_use is None else in_use,
           "usedBy": [{"name": n} for n in used_by], "updateInfo": {"hasUpdate": update}}
    if scan is not None:
        raw["vulnerabilityScan"] = {"summary": {"critical": scan[0], "high": scan[1]}}
    return raw


VULN_IMAGES = {"data": [
    vimg("redis:7", [], scan=(3, 0), ident="b"),
    vimg("app:1", ["app"], scan=(0, 9), ident="c"),
    vimg("nginx:1", ["web"], scan=(1, 5), update=True, ident="d"),
    vimg("clean:1", ["clean"], scan=(0, 0), ident="e"),
    vimg("unscanned:1", ["u"], ident="f"),
]}
VULN_CONTAINERS = {"data": [ctr("web", "nginx:1"), ctr("app", "app:1"), ctr("clean", "clean:1"), ctr("u", "unscanned:1"),
                            ctr("cache", "redis:7", state="exited")]}


@pytest.fixture
def vuln_cli(cli):  # noqa: F811
    summary = json.loads((FIXTURES / "synthetic-vuln-summary.json").read_text())
    image = json.loads((FIXTURES / "synthetic-vuln-image.json").read_text())
    return cli(responses={("images", "vulnerabilities", "summary"): (0, summary, ""),
                          ("images", "vulnerabilities", "image"): (0, image, ""),
                          ("images", "list"): (0, VULN_IMAGES, ""), ("containers", "list"): (0, VULN_CONTAINERS, "")},
               envs=[{"id": "0", "name": "homelab", "status": "online"}])


def test_vulns_ranks_running_first_then_critical(runner, vuln_cli):
    p = vulns.collect(runner)
    assert p["ok"] and [r["image"] for r in p["images"]] == ["nginx:1", "app:1", "redis:7"]
    assert [r["running"] for r in p["images"]] == [True, True, False]
    assert p["images"][0] == {"image": "nginx:1", "tags": ["nginx:1"], "critical": 1, "high": 5, "running": True,
                              "usedBy": ["web"], "hasUpdate": True}
    assert p["counts"] == {"images": 5, "affected": 3, "running_affected": 2, "not_scanned": 1, "clean": 1,
                           "scan_failed": 0}
    assert p["not_scanned"] == [{"image": "unscanned:1", "running": True, "usedBy": ["u"]}]
    assert p["summary"] == {"critical": 4, "high": 31, "medium": 120, "low": 9, "total": 164, "scanned": 5,
                            "notScanned": 2}
    assert p["totals"] == {"critical": 4, "high": 14}
    assert p["running_totals"] == {"critical": 1, "high": 14}  # redis:7 (3 critical) isn't running


def test_vulns_text_without_image(runner, vuln_cli):
    text = vulns.render_text(vulns.collect(runner))
    # Running images lead; the all-images numbers (including unused ones) come second.
    assert text.splitlines()[0] == ("Vulnerabilities in homelab: running images have 1 critical, 14 high "
                                    "(2 images); all images: 4 critical, 31 high, 3 of 5 affected, 1 not scanned")
    assert "- nginx:1 1C/5H running-by web update available" in text
    assert "- redis:7 3C/0H unused" in text


TRIVY_ERR = ("trivy scan failed: FATAL init error: DB error: failed to download vulnerability DB: "
             "OCI artifact error: GET https://ghcr.io/v2/aquasecurity/trivy-db: TOOMANYREQUESTS")


def test_vulns_failed_scans_are_listed_not_left_out(runner, cli):  # noqa: F811
    failed = vimg("mealie:nightly", ["mealie"], scan=(0, 0), ident="9")
    failed["vulnerabilityScan"].update(status="failed", error=TRIVY_ERR)
    jobs = {"jobs": [{"id": "vulnerability-scan", "name": "Vulnerability Scan", "enabled": True,
                      "lastRun": {"status": "partial", "outcome": {
                          "message": "Vulnerability scan completed: 3 scanned, 4 failed",
                          "targets": [{"id": "mealie:nightly", "status": "failed", "message": TRIVY_ERR}]}}}]}
    cli(responses={("images", "list"): (0, {"data": [*VULN_IMAGES["data"], failed]}, ""),
                   ("containers", "list"): (0, {"data": [*VULN_CONTAINERS["data"], ctr("mealie", "mealie:nightly")]}, ""),
                   ("jobs", "list"): (0, jobs, "")},
        envs=[{"id": "0", "name": "homelab", "status": "online"}])
    p = vulns.collect(runner)
    # A failed scan with a stale summary counts as not scanned, never as clean.
    assert p["counts"]["clean"] == 1 and p["counts"]["not_scanned"] == 2 and p["counts"]["scan_failed"] == 1
    first = p["not_scanned"][0]
    assert first["image"] == "mealie:nightly" and first["scanStatus"] == "failed"
    assert first["scanCause"] == "trivy_db_download"
    assert p["scan_job"]["status"] == "partial" and p["scan_job"]["cause"] == "trivy_db_download"
    assert "Trivy DB Registry" in p["scan_hint"]
    text = vulns.render_text(p)
    assert "2 not scanned (1 failed)" in text.splitlines()[0]
    assert "Scan job 'Vulnerability Scan' last run partial: Vulnerability scan completed: 3 scanned, 4 failed" in text
    assert "- mealie:nightly running (scan failed: trivy scan failed" in text and "Cause: Trivy could not" in text


def test_vulns_scan_job_ok_is_not_reported(runner, vuln_cli):
    assert vulns.scan_job({"data": {"jobs": [{"id": "vulnerability-scan", "lastRun": {"status": "success"}}]}}) is None
    assert vulns.scan_failure_cause("manifest unknown") is None
    p = vulns.collect(runner)
    assert "scan_job" not in p and "scan_hint" not in p


def test_vulns_filter_by_project(runner, cli):  # noqa: F811
    # Only images used by the matching containers count; the env-wide scan summary is left out.
    summary = json.loads((FIXTURES / "synthetic-vuln-summary.json").read_text())
    containers = {"data": [ctr("web", "nginx:1", project="shop"), ctr("app", "app:1", project="blog"),
                           ctr("cache", "redis:7", project="shop", state="exited")]}
    cli(responses={("images", "vulnerabilities", "summary"): (0, summary, ""), ("images", "list"): (0, VULN_IMAGES, ""),
                   ("containers", "list"): (0, containers, "")},
        envs=[{"id": "0", "name": "homelab", "status": "online"}])
    p = vulns.collect(runner, project="shop")
    assert [r["image"] for r in p["images"]] == ["nginx:1", "redis:7"]  # redis via the stopped container
    assert p["summary"] == {} and p["totals"] == {"critical": 4, "high": 5}
    assert p["running_totals"] == {"critical": 1, "high": 5}
    text = vulns.render_text(p)
    assert "Filtered: only items whose project name contains 'shop'." in text
    assert "all images: 4 critical, 5 high" in text
    assert [r["image"] for r in vulns.collect(runner, container="app")["images"]] == ["app:1"]


def test_vulns_top_list_is_capped(runner, cli):  # noqa: F811
    many = {"data": [vimg(f"img{i}:1", [], scan=(1, 1), ident=f"{i % 10}") for i in range(60)]}
    cli(responses={("images", "list"): (0, many, ""), ("containers", "list"): (0, {"data": []}, "")})
    p = vulns.collect(runner)
    assert len(p["images"]) == 50 and p["truncated"] is True and p["counts"]["affected"] == 60


def test_vulns_summary_is_read_defensively(runner, cli):  # noqa: F811
    cli(responses={("images", "vulnerabilities", "summary"): (0, {"weird": {"critical": 2, "nested": {"high": "x", "low": 1}}}, ""),
                   ("images", "list"): (0, {"data": []}, ""), ("containers", "list"): (0, {"data": []}, "")})
    assert vulns.collect(runner)["summary"] == {"critical": 2, "low": 1}


def test_vulns_summary_failure_is_a_warning(runner, cli):  # noqa: F811
    cli(responses={("images", "vulnerabilities", "summary"): (1, "", "Error\nno scans yet"),
                   ("images", "list"): (0, VULN_IMAGES, ""), ("containers", "list"): (0, VULN_CONTAINERS, "")})
    p = vulns.collect(runner)
    assert p["ok"] and "no scans yet" in p["warnings"][0] and p["summary"] == {}
    assert "4 critical, 14 high" in vulns.render_text(p) and "Note: vulnerability summary unavailable" in vulns.render_text(p)


def test_vulns_image_drilldown(runner, vuln_cli):
    p = vulns.collect(runner, image="nginx:1")
    assert ["images", "vulnerabilities", "image", "nginx:1", "--severity", "critical,high", "--all", "--env", "0",
            "--json"] in vuln_cli.command_calls()
    assert [v["id"] for v in p["cves"]] == ["CVE-2024-0001", "CVE-2024-0003", "CVE-2024-0002"]
    assert p["cves"][0] == {"id": "CVE-2024-0001", "severity": "CRITICAL", "package": "openssl", "installed": "3.0.1",
                            "fixed": "3.0.9", "cvss": 9.8, "title": "openssl RCE"}
    assert p["fixable"] == 2 and p["cves_total"] == 3
    scan, update, ignore = p["handoffs"]
    assert scan["args"] == ["images", "vulnerabilities", "scan", "nginx:1"] and scan["approval"] == "routine"
    assert update["args"] == ["containers", "update", "web"] and update["approval"] == "routine"
    assert ignore["args"] == ["images", "vulnerabilities", "ignore", "CVE-2024-0001", "--image", "nginx:1",
                              "--package", "openssl", "--version", "3.0.1", "--reason", "<your reason>"]
    assert ignore["approval"] == "asks first"
    assert ignore["needs_input"] is True and "needs_input" not in scan and "needs_input" not in update
    text = vulns.render_text(p)
    assert "nginx:1: 3 critical/high CVEs, 2 with a fix" in text and "- CVE-2024-0001 CRITICAL openssl 3.0.1 -> 3.0.9" in text
    assert "- CVE-2024-0002 HIGH zlib 1.2.0 (no fix)" in text


def test_vulns_cve_text_is_data_not_a_command(runner, vuln_cli):
    p = vulns.collect(runner, image="nginx:1")
    # A scan title that tries to give instructions is only ever shown as a title.
    assert any("volumes prune" in c["title"] for c in p["cves"])
    assert all(["volumes", "prune"] != h["args"] for h in p["handoffs"])
    assert all(a[:2] != ["volumes", "prune"] for a in vuln_cli.command_calls())


def test_vulns_no_update_handoff_without_update(runner, vuln_cli):
    p = vulns.collect(runner, image="app:1")
    assert [h["args"][:3] for h in p["handoffs"]] == [["images", "vulnerabilities", "scan"],
                                                      ["images", "vulnerabilities", "ignore"]]


@pytest.mark.parametrize("bad", ["x" * 257, "nginx 1", "a;b", "$(id)", "nginx:1\n--yes", "a b/c"])
def test_vulns_rejects_invalid_image(runner, vuln_cli, bad):
    p = vulns.collect(runner, image=bad)
    assert p["ok"] is False and "image must be" in p["error"]
    assert vuln_cli.command_calls() == []


def test_vulns_only_runs_read_only_commands(runner, vuln_cli):
    p = vulns.collect(runner, image="nginx:1")
    assert_only_read_only(vuln_cli)
    secret_free(p, vulns.render_text(p))


def test_vulns_secrets_are_redacted(runner, cli):  # noqa: F811
    leaky = vimg(f"leak:{API_KEY}", ["web"], scan=(1, 1))
    cli(responses={("images", "list"): (0, {"data": [leaky]}, ""), ("containers", "list"): (0, {"data": []}, "")})
    p = vulns.collect(runner)
    assert p["images"] and API_KEY not in json.dumps(p) and API_KEY not in vulns.render_text(p)


def test_vulns_cli_failure(runner, cli):  # noqa: F811
    cli(responses={("images", "list"): (1, "", "Error\nconnection refused"), ("containers", "list"): (0, VULN_CONTAINERS, "")})
    p = vulns.collect(runner)
    assert p["ok"] is False and "connection refused" in p["error"] and "connection refused" in vulns.render_text(p)


@pytest.mark.anyio
async def test_vulns_tool_rejects_bad_image_and_returns_cves(settings, vuln_cli):
    bad = await call_tool(settings, "arcane_vuln_board", {"image": "a;b"})
    assert bad.is_error and "image must be" in bad.content[0].text
    ok = await call_tool(settings, "arcane_vuln_board", {"image": "nginx:1"})
    assert not ok.is_error and ok.structured_content["fixable"] == 2


# -- project view -----------------------------------------------------------------------------------------------

from .test_logs import make as make_collector  # noqa: E402

PROJECT_CONTAINERS = {"data": [
    ctr("web", "example/web:1", project="shop", update=True, latest="2"),
    ctr("web-db", "postgres:16", project="shop"),
    ctr("other", "example/other:1"),
    ctr("mealie", "mealie:1", project="mealie"),
]}
PROJECT_CONTAINERS["data"][1]["status"] = "Up 2 days (unhealthy)"


@pytest.fixture
def project_cli(cli):  # noqa: F811
    got = json.loads((FIXTURES / "synthetic-projects-get.json").read_text())
    return cli(responses={("projects", "get"): (0, got, ""), ("containers", "list"): (0, PROJECT_CONTAINERS, "")},
               envs=[{"id": "0", "name": "homelab", "status": "online"}])


@pytest.fixture
def pcollector(tmp_path, runner, audit_stream):
    return make_collector(tmp_path, runner, audit_stream)


def test_project_view_basics(runner, pcollector, project_cli):
    p = project_screen.collect(runner, pcollector, "shop")
    assert p["ok"] and p["env_name"] == "homelab" and p["logs_available"] is True and p["self"] is False
    assert p["project"] == {"name": "shop", "status": "running", "running": "1/2", "hasUpdate": True,
                            "imagesWithUpdates": 1,
                            "services": [{"name": "web", "status": "running", "health": "healthy", "image": "example/web:1"},
                                         {"name": "web-db", "status": "running", "health": "unhealthy",
                                          "image": "postgres:16"}]}
    assert [c["name"] for c in p["containers"]] == ["web", "web-db"]  # only this project's containers
    assert p["containers"][0]["issues"] == ["update available"]
    assert p["containers"][1]["issues"] == ["unhealthy"] and p["containers"][1]["health"] == "unhealthy"
    assert p["counts"] == {"containers": 2, "running": 2, "issues": 2}
    assert [(h["args"][1], h["approval"]) for h in p["handoffs"]] == [
        ("restart", "routine"), ("redeploy", "routine"), ("upgrade", "routine"), ("down", "asks first")]
    assert p["handoffs"][3]["args"] == ["projects", "down", "shop"] and "logs" not in p
    assert_only_read_only(project_cli)


def test_project_view_by_id_finds_its_containers(runner, pcollector, project_cli):
    # Containers carry the project's name, not its ID.
    p = project_screen.collect(runner, pcollector, "id-shop", container="web")
    assert p["ok"] and [c["name"] for c in p["containers"]] == ["web", "web-db"] and p["logs"]["container"] == "web"


def test_project_view_refuses_a_partial_name_match(runner, pcollector, project_cli):
    p = project_screen.collect(runner, pcollector, "sho")
    assert p["ok"] is False and "no project is named 'sho'" in p["error"] and "'shop'" in p["error"]


def test_project_view_exact_name_wins_over_substring_matches(runner, pcollector, cli):  # noqa: F811
    listed = {"data": [{"id": "p-1", "name": "mealie"}, {"id": "p-2", "name": "mealie-mcp"},
                       {"id": "p-3", "name": "mealie-app"}]}
    fake = cli(responses={
        ("projects", "get", "mealie"): (1, "", "Error\nmultiple projects match \"mealie\"; use the project ID"),
        ("projects", "get", "p-1"): (0, {"data": {"id": "p-1", "name": "mealie", "status": "running"}}, ""),
        ("projects", "list"): (0, listed, ""), ("containers", "list"): (0, PROJECT_CONTAINERS, "")})
    p = project_screen.collect(runner, pcollector, "mealie")
    assert p["ok"] and [c["name"] for c in p["containers"]] == ["mealie"]
    assert p["handoffs"][0]["args"] == ["projects", "restart", "p-1"]  # the ID: the name is ambiguous to the CLI
    assert_only_read_only(fake)


def test_project_view_text(runner, pcollector, project_cli):
    text = project_screen.render_text(project_screen.collect(runner, pcollector, "shop"))
    assert text.splitlines()[0] == "Project shop in homelab: running 1/2, update available (2 containers, 2 need a look)"
    assert "- web-db: Up 2 days (unhealthy), postgres:16 [unhealthy]" in text
    assert "Commands (shown, not run):" in text and '"args":["projects","restart","shop"]' in text


def test_project_view_self_project_has_no_commands(runner, pcollector, cli):  # noqa: F811
    got = {"data": {"name": "arcane-cli-mcp", "status": "running", "runningCount": 2, "serviceCount": 2}}
    cli(responses={("projects", "get"): (0, got, ""),
                   ("containers", "list"): (0, {"data": [ctr("arcane-cli-mcp", project="arcane-cli-mcp")]}, "")})
    p = project_screen.collect(runner, pcollector, "arcane-cli-mcp")
    assert p["self"] is True and p["handoffs"] == []
    assert "Arcane UI" in project_screen.render_text(p) and "arcane_run" not in project_screen.render_text(p)


def test_project_view_logs_are_redacted_and_capped(runner, pcollector, project_cli):
    p = project_screen.collect(runner, pcollector, "shop", container="web", tail=3)
    assert p["ok"] and p["logs"]["container"] == "web" and p["logs"]["tail"] == 3
    assert len(p["logs"]["lines"]) == 3 and p["logs"]["lines"][-1].endswith("error again")
    assert any("[REDACTED]" in line for line in project_screen.collect(runner, pcollector, "shop",
                                                                      container="web", tail=5)["logs"]["lines"])
    secret_free(p, project_screen.render_text(p))
    full = project_screen.collect(runner, pcollector, "shop", container="web", tail=5)
    secret_free(full, project_screen.render_text(full))
    assert "Logs for web (last 5 lines, 5 returned):" in project_screen.render_text(full)
    assert project_screen.collect(runner, pcollector, "shop", container="web")["logs"]["tail"] == 100


def test_project_view_logs_disabled(tmp_path, runner, audit_stream, project_cli):
    off = make_collector(tmp_path, runner, audit_stream, logs_enabled=False)
    p = project_screen.collect(runner, off, "shop", container="web")
    assert p["ok"] is False and "LOGS_ENABLED=false" in p["error"]
    assert project_screen.collect(runner, off, "shop")["logs_available"] is False
    assert "Logs are disabled" in project_screen.render_text(project_screen.collect(runner, off, "shop"))


def test_project_view_logs_exclude_applies(tmp_path, runner, audit_stream, project_cli):
    excl = make_collector(tmp_path, runner, audit_stream, logs_exclude=("web",))
    p = project_screen.collect(runner, excl, "shop", container="web")
    assert p["ok"] is False and "LOGS_EXCLUDE" in p["error"]


@pytest.mark.parametrize("container", ["other", "mealie", "nope"])
def test_project_view_rejects_containers_of_other_projects(runner, pcollector, project_cli, container):
    p = project_screen.collect(runner, pcollector, "shop", container=container)
    assert p["ok"] is False and "is not part of project 'shop'" in p["error"] and "logs" not in p


@pytest.mark.parametrize("tail", [0, 501, -1, "5", True])
def test_project_view_tail_is_bounded(runner, pcollector, project_cli, tail):
    p = project_screen.collect(runner, pcollector, "shop", container="web", tail=tail)
    assert p["ok"] is False and "tail must be" in p["error"] and project_cli.command_calls() == []


@pytest.mark.parametrize("name", ["", "a b", "x;y", "../x", "-x"])
def test_project_view_rejects_odd_names(runner, pcollector, project_cli, name):
    assert project_screen.collect(runner, pcollector, name)["ok"] is False
    assert project_screen.collect(runner, pcollector, "shop", container=name or "x y")["ok"] is False
    assert project_cli.command_calls() == []


def test_project_view_cli_failure(runner, pcollector, cli):  # noqa: F811
    cli(responses={("projects", "get"): (1, "", "Error\nproject not found"), ("containers", "list"): (0, PROJECT_CONTAINERS, "")})
    p = project_screen.collect(runner, pcollector, "ghost")
    assert p["ok"] is False and "project not found" in p["error"]
    assert "project not found" in project_screen.render_text(p)
    cli(responses={("projects", "get"): (0, {"data": {"name": "shop"}}, ""), ("containers", "list"): (1, "", "Error\nconnection refused")})
    p = project_screen.collect(runner, pcollector, "shop")
    assert p["ok"] is False and "connection refused" in project_screen.render_text(p)


def test_project_view_secrets_are_redacted(runner, pcollector, cli):  # noqa: F811
    leaky = ctr("web", project="shop")
    leaky["status"] = f"Up token={API_KEY}"
    cli(responses={("projects", "get"): (0, {"data": {"name": "shop", "status": f"running {API_KEY}"}}, ""),
                   ("containers", "list"): (0, {"data": [leaky]}, "")})
    p = project_screen.collect(runner, pcollector, "shop")
    assert p["containers"] and API_KEY not in json.dumps(p) and API_KEY not in project_screen.render_text(p)


@pytest.mark.anyio
async def test_project_tool_returns_text_and_structured_content(settings, project_cli):
    r = await call_tool(settings, "arcane_project_view", {"project": "shop"})
    assert not r.is_error and r.content[0].text.startswith("Project shop in homelab")
    assert r.structured_content["counts"]["containers"] == 2
    off = await call_tool(type(settings)(**{**settings.__dict__, "logs_enabled": False}), "arcane_project_view",
                          {"project": "shop", "container": "web"})
    assert off.is_error and "LOGS_ENABLED=false" in off.content[0].text


def test_updates_group_failed_checks_by_cause(runner, cli):  # noqa: F811
    """15 failed checks with one cause are one line, not 15 update rows with an Upgrade button."""
    v6 = ('distribution inspect of docker.io/{} failed: Error response from daemon: Get "https://registry-1.docker.io/'
          'v2/": dial tcp [2600:1f18:2148:bc01:8c88:3466:5e61:e7b1]:443: connect: network is unreachable')
    gate = {**ctr("app-gate", "nginxinc/nginx-unprivileged:alpine-slim", project="app",
                  error=v6.format("nginxinc/nginx-unprivileged:alpine-slim"))}
    tunnel = ctr("app-tunnel", "cloudflare/cloudflared:latest", project="app", error=v6.format("cloudflare/cloudflared"))
    real = ctr("web", "ghcr.io/x/web:1.0", project="both", update=True)
    real_tunnel = ctr("both-tunnel", "cloudflare/cloudflared:latest", project="both",
                      error=v6.format("cloudflare/cloudflared"))
    stopped = {**proj("idle", running=0), "status": "stopped",
               "updateInfo": {"hasUpdate": False, "errorCount": 1, "errorMessage": v6.format("cloudflare/cloudflared")}}
    app = {**proj("app"), "updateInfo": {"hasUpdate": False, "errorCount": 2, "errorMessage": v6.format("x")}}
    both = {**proj("both", update=True), "updateInfo": {"hasUpdate": True, "errorCount": 1,
                                                        "errorMessage": v6.format("cloudflare/cloudflared")}}
    cli(responses={("containers", "list"): (0, {"data": [gate, tunnel, real, real_tunnel]}, ""),
                   ("projects", "list"): (0, {"data": [app, both, stopped]}, ""), ("jobs", "list"): (0, {"data": {}}, "")},
        envs=[{"id": "0", "name": "homelab", "status": "online"}])
    p = updates.collect(runner)
    # "both" has a real update and a failed check: it keeps its update (and its Upgrade hand-off).
    assert [i["name"] for i in p["items"]] == ["both"] and p["items"][0]["handoff"]
    assert sorted(u["name"] for u in p["unchecked"]) == ["app", "idle"]
    assert p["counts"]["updates"] == 1 and p["counts"]["unchecked"] == 2 and p["counts"]["errors"] == 3
    [g] = p["check_failures"]
    assert g["cause"] == "network_unreachable" and g["label"] == "Docker Hub (docker.io) can't be reached over IPv6"
    assert g["names"] == ["app", "both", "idle"] and g["recheck"]["args"][:3] == ["images", "updates", "check"]
    text = updates.render_text(p)
    assert "- Docker Hub (docker.io) can't be reached over IPv6: 3 (app, both, idle). The Docker host couldn't" in text
    assert "Upgrade app" not in text and "Upgrade idle" not in text
