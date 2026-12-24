"""arcane_status_board: the read-only board, its text fallback and its MCP Apps wiring (view checks: test_views)."""

import json

import pytest
from mcp import Client

from arcane_mcp.config import load_settings, write_cli_config
from arcane_mcp.server import STATUS_BOARD_URI, build_server
from arcane_mcp.status import StatusBoard, render_text
from arcane_mcp.ui import load_view

from .conftest import API_KEY, make_settings
from .test_shaping import cli  # noqa: F401 - fixture



def container(name, project=None, state="running", status="Up 2 days", health=None, has_update=False, image=None):
    labels = {"com.docker.compose.project": project, "com.docker.compose.service": name} if project else {}
    if health:
        status = f"{status} ({health})"
    return {"id": f"{name}-0123456789abcdef", "names": [f"/{name}"], "image": image or f"example/{name}:latest",
            "state": state, "status": status, "labels": labels, "updateInfo": {"hasUpdate": has_update},
            "ports": [{"privatePort": 80, "publicPort": 8080, "type": "tcp"}]}


def project(name, status="running", running=1, total=1, has_update=False):
    return {"id": f"id-{name}", "name": name, "status": status, "runningCount": running, "serviceCount": total,
            "updateInfo": {"hasUpdate": has_update}}


PROJECTS = {"data": [project("immich", running=2, total=2), project("mealie", has_update=True),
                     project("old", status="stopped", running=0)]}
CONTAINERS = {"data": [
    container("immich_server", "immich"),
    container("immich_ml", "immich", health="unhealthy"),
    container("mealie", "mealie", has_update=True),
    container("watchtower", state="exited", status="Exited (0) 3 hours ago"),
    container("tika"),
    container("stray", "compose-by-hand"),
]}


@pytest.fixture
def scripted(cli):  # noqa: F811
    return cli(responses={("projects", "list"): (0, PROJECTS, ""), ("containers", "list"): (0, CONTAINERS, "")},
               envs=[{"id": "0", "name": "homelab", "status": "online"},
                     {"id": "e5c1", "name": "AWS ARM Micro", "status": "offline"}])


def test_board_groups_and_counts(runner, scripted):
    board = StatusBoard(runner).collect()
    assert board["ok"] and board["default_env_id"] == "0"
    home, aws = board["environments"]
    assert home["ok"] and home["counts"] == {"projects": 4, "containers": 6, "running": 5, "stopped": 1,
                                             "projects_down": 1, "unhealthy": 1, "updates": 1,
                                             "attention": 5}
    names = [p["name"] for p in home["projects"]]
    # Projects that need a look come first; containers from a project Arcane doesn't manage are kept.
    assert names == ["immich", "mealie", "old", "compose-by-hand"]
    immich = home["projects"][0]
    assert [c["name"] for c in immich["containers"]] == ["immich_ml", "immich_server"]
    assert immich["containers"][0] == {"name": "immich_ml", "image": "example/immich_ml:latest",
                                       "state": "running", "status": "Up 2 days (unhealthy)",
                                       "health": "unhealthy", "hasUpdate": False, "issues": ["unhealthy"]}
    assert home["projects"][1]["issues"] == ["update available"]
    assert home["projects"][2]["issues"] == ["stopped"]
    assert home["projects"][3]["external"] is True
    assert [c["name"] for c in home["containers"]] == ["watchtower", "tika"]
    assert home["containers"][0]["issues"] == ["exited"]
    # Only the fields the board needs: no ids, ports, networks or labels.
    assert not {"id", "ports", "networks", "labels"} & set(immich["containers"][1])
    # The offline environment is reported but not queried.
    assert aws == {"id": "e5c1", "name": "AWS ARM Micro", "status": "offline", "ok": False,
                   "error": "environment is offline"}
    assert all("--env" not in a or a[a.index("--env") + 1] == "0" for a in scripted.command_calls())
    assert {tuple(a[:2]) for a in scripted.command_calls()} == {("projects", "list"), ("containers", "list")}


def test_board_only_runs_read_only_list_commands(runner, scripted):
    StatusBoard(runner).collect()
    for args in scripted.command_calls():
        assert args[:3] in (["projects", "list", "--all"], ["containers", "list", "--all"])
        assert "--yes" not in args


def test_single_environment_by_name(runner, scripted):
    board = StatusBoard(runner).collect("homelab")
    assert [e["id"] for e in board["environments"]] == ["0"]


def test_unknown_environment(runner, scripted):
    board = StatusBoard(runner).collect("nope")
    assert board["ok"] is False and "unknown env_id" in board["error"] and board["environments"] == []
    assert "unavailable" in render_text(board)


def test_cli_failure_is_reported_per_environment(runner, cli):  # noqa: F811
    cli(responses={("projects", "list"): (1, "", "Error\nconnection refused"),
                   ("containers", "list"): (0, CONTAINERS, "")})
    env = StatusBoard(runner).collect()["environments"][0]
    assert env["ok"] is False and "connection refused" in env["error"]
    assert env["counts"]["containers"] == 6  # what did load is still shown
    assert "Partial data: connection refused" in render_text({"ok": True, "environments": [env]})


def test_secrets_are_redacted(runner, cli):  # noqa: F811
    leaky = container("leaky", status=f"Up 1 hour token={API_KEY}")
    cli(responses={("projects", "list"): (0, {"data": []}, ""), ("containers", "list"): (0, {"data": [leaky]}, "")})
    board = StatusBoard(runner).collect()
    assert API_KEY not in json.dumps(board) and API_KEY not in render_text(board)


def test_stopped_project_update_is_counted(runner, cli):  # noqa: F811
    # A stopped project has no containers, so its update (and it being down) only shows at project level.
    projects = {"data": [project("app", status="stopped", running=0, has_update=True),
                         project("web", has_update=True)]}
    containers = {"data": [container("web", "web", has_update=True), container("tika", has_update=True)]}
    cli(responses={("projects", "list"): (0, projects, ""), ("containers", "list"): (0, containers, "")},
        envs=[{"id": "0", "name": "homelab", "status": "online"}])
    counts = StatusBoard(runner).collect()["environments"][0]["counts"]
    # web's update is counted once (via its container), app's once (it has no container), plus tika.
    assert counts["updates"] == 3
    assert counts["projects_down"] == 1 and counts["stopped"] == 0
    assert counts["attention"] == 4  # app, web (project), web and tika (containers)


def test_filter_by_project_or_container(runner, scripted):
    board = StatusBoard(runner).collect("homelab", project="immich")
    home = board["environments"][0]
    assert board["filter"] == {"project": "immich"}
    assert [p["name"] for p in home["projects"]] == ["immich"] and home["containers"] == []
    assert home["counts"]["containers"] == 2 and home["counts"]["unhealthy"] == 1 and home["counts"]["attention"] == 1
    # A container filter keeps loose containers by name and projects only through a matching container.
    home = StatusBoard(runner).collect("homelab", container="tik")["environments"][0]
    assert home["projects"] == [] and [c["name"] for c in home["containers"]] == ["tika"]
    text = render_text(StatusBoard(runner).collect("homelab", container="tik"))
    assert "Filtered: only items whose container name contains 'tik'." in text
    assert "Everything that matches is running, healthy and up to date." in text
    text = render_text(StatusBoard(runner).collect("homelab", project="nope"))
    assert "No match in homelab [0]." in text and "Nothing matches the filter. Try a shorter name" in text


def test_filtered_text_lists_each_match_with_its_image(runner, cli):  # noqa: F811
    """"What version of Frigate am I running?" is answered by the scoped board's text: the image tag."""
    containers = {"data": [
        container("frigate", image="ghcr.io/blakeblackshear/frigate:0.18.2", health="healthy"),
        container("frigate-mqtt", "frigate", image="eclipse-mosquitto:stable"),
        container("immich_server", "immich", image="ghcr.io/immich-app/immich-server:v2.3.1"),
    ]}
    cli(responses={("projects", "list"): (0, {"data": [project("frigate"), project("immich")]}, ""),
                   ("containers", "list"): (0, containers, "")},
        envs=[{"id": "0", "name": "homelab", "status": "online"},
              {"id": "w1", "name": "Windows PC", "status": "online"}])
    board = StatusBoard(runner).collect(container="frigate")
    # (The fake CLI answers the same for every environment; the second one has nothing that matches here.)
    board["environments"][1].update(projects=[], containers=[],
                                    counts={k: 0 for k in board["environments"][1]["counts"]})
    text = render_text(board)
    assert "  Matching containers:" in text
    assert "  - frigate: Up 2 days (healthy), image ghcr.io/blakeblackshear/frigate:0.18.2" in text
    assert ("  - frigate-mqtt (frigate): Up 2 days, image eclipse-mosquitto:stable, a moving tag, "
            "so the tag is not a version number") in text
    assert "immich" not in text
    # The other environment only gets one line at the end, so the answer stays on top.
    assert text.rstrip().endswith("No match in Windows PC [w1].")
    assert "Windows PC [w1]:" not in text
    # Without a filter the text stays a summary (no per-container lines).
    assert "Matching containers" not in render_text(StatusBoard(runner).collect())


def test_filter_is_validated(runner, scripted):
    board = StatusBoard(runner).collect(project="x" * 200)
    assert board["ok"] is False and "too long" in board["error"]


def test_render_text(runner, scripted):
    text = render_text(StatusBoard(runner).collect())
    assert text.startswith("Arcane status, 2 environments")
    assert "homelab [0]: 5/6 containers running, 1 stopped, 1 project down, 1 unhealthy, 1 with updates, 4 projects" in text
    assert "- immich_ml (immich): unhealthy" in text
    assert "- project mealie: update available" in text
    assert "- watchtower: exited" in text
    assert "AWS ARM Micro [e5c1]: not checked, environment is offline" in text
    assert "Projects: immich running 2/2, mealie running 1/1, old stopped 0/1" in text


def test_render_text_all_good(runner, cli):  # noqa: F811
    cli(responses={("projects", "list"): (0, {"data": [project("a")]}, ""),
                   ("containers", "list"): (0, {"data": [container("a", "a")]}, "")},
        envs=[{"id": "0", "name": "homelab", "status": "online"}])
    assert "Everything is running, healthy and up to date." in render_text(StatusBoard(runner).collect())


# -- MCP Apps wiring ------------------------------------------------------------------------------


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_tool_is_linked_to_the_ui_resource(settings, scripted):
    server = build_server(settings)
    async with Client(server) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
        tool = tools["arcane_status_board"]
        assert tool.meta["ui"]["resourceUri"] == STATUS_BOARD_URI
        assert tool.annotations.read_only_hint is True
        # Nothing on this tool can confirm or override a guard.
        assert set(tool.input_schema["properties"]) == {"env_id", "project", "container"}
        listed = {str(r.uri): r for r in (await c.list_resources()).resources}
        assert listed[STATUS_BOARD_URI].mime_type == "text/html;profile=mcp-app"
        read = await c.read_resource(STATUS_BOARD_URI)
        assert read.contents[0].mime_type == "text/html;profile=mcp-app"
        assert read.contents[0].text == load_view("status_board")


@pytest.mark.anyio
async def test_tool_returns_text_and_structured_content(settings, scripted):
    server = build_server(settings)
    async with Client(server) as c:
        r = await c.call_tool("arcane_status_board", {})
    assert not r.is_error
    assert r.content[0].type == "text" and "immich_ml (immich): unhealthy" in r.content[0].text
    assert r.structured_content["environments"][0]["counts"]["unhealthy"] == 1


@pytest.mark.anyio
async def test_tool_error_is_flagged(settings, cli):  # noqa: F811
    cli()
    server = build_server(settings)
    async with Client(server) as c:
        r = await c.call_tool("arcane_status_board", {"env_id": "nope"})
    assert r.is_error and "unknown env_id" in r.content[0].text


BOARDS = {"arcane_status_board", "arcane_updates_board", "arcane_disk_board", "arcane_vuln_board",
          "arcane_project_view"}


@pytest.mark.anyio
async def test_ui_can_be_turned_off(tmp_path, scripted):
    # UI_ENABLED=false keeps every board tool but without a view: no _meta.ui, no ui:// resources,
    # and the answer is the same text and structured content.
    off = make_settings(tmp_path, ui_enabled=False)
    write_cli_config(off)
    async with Client(build_server(off)) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
        assert BOARDS <= set(tools)
        for name in BOARDS:
            assert not (tools[name].meta or {}).get("ui"), name
            assert tools[name].annotations.read_only_hint is True
        assert set(tools["arcane_status_board"].input_schema["properties"]) == {"env_id", "project", "container"}
        resources = (await c.list_resources()).resources
        assert not any(str(r.uri).startswith("ui://") for r in resources)
        r = await c.call_tool("arcane_status_board", {"env_id": "homelab"})
    assert not r.is_error and r.content[0].text.startswith("Arcane status")
    assert r.structured_content["environments"][0]["counts"]["containers"] == 6


def test_ui_enabled_setting(tmp_path):
    base = {"ARCANE_URL": "http://arcane.test:3552", "ARCANE_API_KEY": API_KEY, "ALLOW_NO_AUTH": "true",
            "ARCANE_MCP_STATE_DIR": str(tmp_path)}
    assert load_settings(base).ui_enabled is True
    assert load_settings({**base, "UI_ENABLED": "false"}).ui_enabled is False


def test_descriptions_scope_questions_about_one_app():
    """A question about one app ("what version of Frigate?") must get a filtered answer, not the overview."""
    from arcane_mcp import server
    for desc in (server.CHECK_DESCRIPTION, server.STATUS_DESCRIPTION, server.UPDATES_DESCRIPTION,
                 server.VULN_DESCRIPTION):
        assert "ALWAYS pass" in desc
    assert "never answer a question about one app without a filter" in server.CHECK_DESCRIPTION
    assert '{"what": "status", "container": "frigate"}' in server.CHECK_DESCRIPTION
    assert '{"container": "frigate"}' in server.STATUS_DESCRIPTION
    flat = server.INSTRUCTIONS.replace("\n  ", " ")
    assert "ALWAYS pass that name as container=" in flat
    assert "Never answer a question about one app with an unfiltered result" in flat
    # The project view needs an exact compose project; loose containers go to the filtered status.
    assert 'use what="status" with container= first' in flat
    assert "arcane_status_board with `container` instead" in server.PROJECT_DESCRIPTION


def test_boards_are_described_as_on_request_only():
    """The tool choice is the only thing that decides whether a card shows, so every board has to say when not to."""
    from arcane_mcp import server
    for what, desc in {"status": server.STATUS_DESCRIPTION, "updates": server.UPDATES_DESCRIPTION,
                       "disk": server.DISK_DESCRIPTION, "vulns": server.VULN_DESCRIPTION,
                       "patching": server.PATCH_DESCRIPTION, "project": server.PROJECT_DESCRIPTION}.items():
        assert "call this only when the user asks" in desc
        assert f'arcane_check with what="{what}" instead' in desc
        assert "Prefer this" not in desc
    text = server.INSTRUCTIONS
    assert "arcane_check" in text[:600]  # hosts may cut long instructions, so the rule has to come first
    assert text.index("arcane_check") < text.index("arcane_status_board")


# -- moves between agents and failed update checks ----------------------------------------------------

V6 = ('distribution inspect of docker.io/{} failed: Error response from daemon: Get "https://registry-1.docker.io/v2/": '
      'dial tcp [2600:1f18:2148:bc01:8c88:3466:5e61:e7b1]:443: connect: network is unreachable')


class EnvCli:
    """subprocess.run stand-in that answers per environment (the value after --env / --agent)."""

    def __init__(self, envs, by_env):
        self.envs, self.by_env, self.calls = envs, by_env, []

    def __call__(self, argv, **kw):
        from types import SimpleNamespace
        args = argv[4:]
        self.calls.append(args)
        if args[:2] == ["environments", "list"]:
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps({"data": self.envs}))
        env = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("--env", "--agent")), None)
        for key, out in self.by_env.get(env, {}).items():
            if tuple(args[: len(key)]) == key:
                return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps(out))
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps({"data": []}))


TWO_HOSTS = [{"id": "0", "name": "homelab", "status": "online"}, {"id": "sw1", "name": "docker-sw1", "status": "online"}]


@pytest.fixture
def two_hosts(monkeypatch):
    from arcane_mcp import cli as cli_mod
    old_box = {"projects": [project("directus", status="stopped", running=0, total=2),
                            project("runner"), project("termix", status="stopped", running=0)],
               "containers": [container("runner", "runner")]}
    new_box = {"projects": [project("directus", running=2, total=2), project("runner", status="stopped", running=0),
                            project("termix", status="stopped", running=0),
                            {**project("donetick"), "updateInfo": {"hasUpdate": False, "errorCount": 2,
                                                                   "errorMessage": V6.format("donetick/donetick")}},
                            {**project("bambu", status="stopped", running=0),
                             "updateInfo": {"hasUpdate": False, "errorCount": 1,
                                            "errorMessage": V6.format("cloudflare/cloudflared")}}],
               "containers": [container("directus-1", "directus"), container("directus-db", "directus"),
                              container("donetick-1", "donetick")]}
    fake = EnvCli(TWO_HOSTS, {
        "0": {("projects", "list"): {"data": old_box["projects"]}, ("containers", "list"): {"data": old_box["containers"]}},
        "sw1": {("projects", "list"): {"data": new_box["projects"]}, ("containers", "list"): {"data": new_box["containers"]}},
    })
    monkeypatch.setattr(cli_mod.subprocess, "run", fake)
    return fake


def test_stopped_copy_of_a_project_running_elsewhere_is_not_down(runner, two_hosts):
    board = StatusBoard(runner).collect()
    home, sw1 = board["environments"]
    directus = next(p for p in home["projects"] if p["name"] == "directus")
    assert directus["runs_on"] == ["docker-sw1"] and directus["issues"] == []
    # termix is stopped on both, so it is still down on both; runner runs on homelab, so sw1's copy is "elsewhere".
    assert home["elsewhere"] == [{"name": "directus", "runs_on": ["docker-sw1"]}]
    assert sw1["elsewhere"] == [{"name": "runner", "runs_on": ["homelab"]}]
    assert home["counts"]["projects_down"] == 1 and home["counts"]["elsewhere"] == 1  # termix only
    assert home["counts"]["attention"] == 1
    text = render_text(board)
    assert "Stopped here but running on another agent" in text and "directus (runs on docker-sw1)" in text
    assert "directus stopped 0/2 (runs on docker-sw1)" in text
    # The copies sit after the projects that need a look.
    assert [p["name"] for p in home["projects"]][-1] == "directus"


def test_failed_update_checks_are_one_line_per_cause(runner, two_hosts):
    sw1 = StatusBoard(runner).collect("docker-sw1")["environments"][0]
    [g] = sw1["check_failures"]
    assert g["cause"] == "network_unreachable" and g["names"] == ["bambu", "donetick"] and g["count"] == 2
    assert g["label"] == "Docker Hub (docker.io) can't be reached over IPv6"
    # No project carries "update check failed" as its own issue; the cause counts once.
    assert all("update check failed" not in p["issues"] for p in sw1["projects"])
    # One environment only (env_id given): no other agent to compare, so bambu is plainly stopped.
    assert sw1["counts"]["attention"] == 1 + 3  # the check-failure group; bambu, runner and termix stopped
    text = render_text(StatusBoard(runner).collect("docker-sw1"))
    assert "- update checks: Docker Hub (docker.io) can't be reached over IPv6 on the last check (2 projects: bambu, " \
           "donetick)." in text


def test_one_app_question_is_answered_from_the_agent_it_runs_on(runner, two_hosts):
    """No env_id: a filter that only matches a stopped copy on the default agent moves to where the app runs."""
    from arcane_mcp.screens import updates, vulns
    p = updates.collect(runner, project="directus")
    assert p["env_id"] == "sw1" and p["located"]["env_name"] == "docker-sw1"
    assert p["located"]["also_on"] == [{"env_name": "homelab", "running": False}]
    text = updates.render_text(p)
    assert "Answered from docker-sw1: it runs there, not on homelab (the default)." in text
    assert "Also on: homelab (stopped)." in text
    # Runs on the default agent: stays there, no extra lines.
    p = updates.collect(runner, project="runner")
    assert p["env_id"] == "0" and "located" not in p
    # Nowhere at all: says where it looked instead of "everything that matches is up to date".
    p = updates.collect(runner, project="nope")
    text = updates.render_text(p)
    assert p["env_id"] == "0" and p["located"]["found"] is False
    assert "Nothing by that name on any agent (looked on homelab, docker-sw1)." in text
    assert "up to date" not in text
    # An explicit env_id is never second-guessed.
    assert "located" not in updates.collect(runner, env_id="homelab", project="directus")
    v = vulns.collect(runner, project="directus")
    assert v["env_id"] == "sw1" and "Answered from docker-sw1" in vulns.render_text(v)
    # Only read-only commands ran.
    assert all(a[:2] in (["projects", "list"], ["containers", "list"], ["environments", "list"], ["jobs", "list"],
                         ["activities", "list"], ["images", "list"], ["images", "vulnerabilities"])
               for a in two_hosts.calls)


def test_project_view_follows_a_moved_project(runner, two_hosts, tmp_path, audit_stream):
    from arcane_mcp.screens import project as project_screen

    from .test_logs import make as make_collector
    two_hosts.by_env["sw1"][("projects", "get")] = {"data": {**project("directus", running=2, total=2)}}
    two_hosts.by_env["0"][("projects", "get")] = {"data": {**project("directus", status="stopped", running=0,
                                                                     total=2)}}
    p = project_screen.collect(runner, make_collector(tmp_path, runner, audit_stream), "directus")
    assert p["env_id"] == "sw1" and p["located"]["from_env_name"] == "homelab"
    assert "Answered from docker-sw1" in project_screen.render_text(p)
    # Pinned to an environment, it shows that one.
    p = project_screen.collect(runner, make_collector(tmp_path, runner, audit_stream), "directus", env_id="0")
    assert p["env_id"] == "0" and "located" not in p
