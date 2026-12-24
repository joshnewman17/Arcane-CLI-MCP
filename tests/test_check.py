"""arcane_check: the boards' data as text, on a tool that has no view, so hosts show no card for it."""

import json

import pytest
from mcp import Client

from arcane_mcp import server as server_mod
from arcane_mcp.config import write_cli_config
from arcane_mcp.screens import _common as common
from arcane_mcp.screens import vulns

from .conftest import API_KEY, make_settings
from .test_screens import call_tool, project_cli, update_cli  # noqa: F401
from .test_shaping import cli  # noqa: F401
from .test_status import scripted, two_hosts  # noqa: F401

pytestmark = pytest.mark.anyio

# what -> (the board with the same data, extra arguments both need)
SAME = {
    "status": ("arcane_status_board", {}),
    "updates": ("arcane_updates_board", {}),
    "vulns": ("arcane_vuln_board", {}),
    "disk": ("arcane_disk_board", {}),
    "patching": ("arcane_patch_board", {}),
    "project": ("arcane_project_view", {"project": "shop"}),
}


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.parametrize("ui_enabled", [True, False])
async def test_has_no_view_and_cannot_change_anything(tmp_path, ui_enabled):
    s = make_settings(tmp_path, ui_enabled=ui_enabled)
    write_cli_config(s)
    async with Client(server_mod.build_server(s)) as c:
        tool = {t.name: t for t in (await c.list_tools()).tools}["arcane_check"]
    assert not (tool.meta or {}).get("ui")
    assert tool.annotations.read_only_hint is True
    props = tool.input_schema["properties"]
    assert set(props) == {"what", "env_id", "project", "container", "image", "volume", "all_agents", "format"}
    assert set(props["what"]["enum"]) == set(SAME) and tool.input_schema["required"] == ["what"]


def _stable(payload):
    return {k: v for k, v in payload.items() if k != "generated_at"}


@pytest.mark.parametrize("what", SAME)
async def test_same_data_as_the_board(what, settings, project_cli):  # noqa: F811
    board, args = SAME[what]
    shown = await call_tool(settings, board, args)
    text = await call_tool(settings, "arcane_check", {"what": what, **args})
    full = await call_tool(settings, "arcane_check", {"what": what, "format": "json", **args})
    # Text is the short form: no structured copy for the host to put in front of the model as well.
    assert text.structured_content is None and text.is_error == shown.is_error
    first = lambda r: r.content[0].text.split(" (as of")[0].splitlines()[0]  # noqa: E731
    assert first(text) == first(shown)
    assert _stable(full.structured_content) == _stable(shown.structured_content)
    assert json.loads(full.content[0].text) == full.structured_content


async def test_question_about_one_app_is_scoped_with_its_image(settings, scripted):  # noqa: F811
    r = await call_tool(settings, "arcane_check", {"what": "status", "container": "immich_ml"})
    out = r.content[0].text
    assert not r.is_error and "immich_ml (immich):" in out and ", image " in out
    assert "0/1 containers" in out or "1/1 containers" in out


async def test_filters_reach_the_collector(settings, update_cli):  # noqa: F811
    r = await call_tool(settings, "arcane_check", {"what": "updates", "project": "paperless", "format": "json"})
    assert [i["name"] for i in r.structured_content["items"]] == ["paperless"]


@pytest.mark.parametrize("args,hint", [
    ({"what": "disk", "container": "frigate"}, "doesn't take container (it takes volume)"),
    ({"what": "status", "image": "nginx"}, "doesn't take image"),
    ({"what": "patching", "project": "immich"}, "doesn't take project"),
    ({"what": "project"}, "needs project"),
])
async def test_an_argument_that_does_not_apply_is_refused_not_ignored(settings, cli, args, hint):  # noqa: F811
    fake = cli()
    r = await call_tool(settings, "arcane_check", args)
    assert r.is_error and hint in r.content[0].text
    assert not fake.command_calls()


async def test_unknown_env_is_flagged(settings, cli):  # noqa: F811
    cli()
    r = await call_tool(settings, "arcane_check", {"what": "status", "env_id": "nope"})
    assert r.is_error and "unknown env_id" in r.content[0].text


@pytest.mark.parametrize("fmt", ["text", "json"])
async def test_redaction_and_log_rules_apply(settings, cli, fmt):  # noqa: F811
    leaky = {"id": "c1", "names": ["/web"], "image": f"shop/web:{API_KEY}", "state": "running", "status": "Up",
             "labels": {"com.docker.compose.project": "shop"}}
    cli(responses={("projects", "get"): (0, {"data": {"name": "shop", "status": f"running {API_KEY}"}}, ""),
                   ("containers", "list"): (0, {"data": [leaky]}, "")})
    r = await call_tool(settings, "arcane_check", {"what": "project", "project": "shop", "format": fmt})
    assert API_KEY not in r.model_dump_json()
    off = await call_tool(type(settings)(**{**settings.__dict__, "logs_enabled": False}), "arcane_check",
                          {"what": "project", "project": "shop", "container": "web", "format": fmt})
    assert off.is_error and "LOGS_ENABLED=false" in off.content[0].text


def test_a_cut_list_says_how_many_are_left_out():
    assert common.more_line(10, 10) == [] and common.more_line(23, 10) == ["- ... and 13 more"]
    row = {"image": "a:1", "critical": 1, "high": 0, "running": True, "usedBy": [], "hasUpdate": False}
    payload = {"env_name": "e", "summary": {}, "totals": {"critical": 70, "high": 0}, "images": [row] * 50,
               "counts": {"running_affected": 70, "affected": 70, "images": 80, "not_scanned": 0}}
    # The real total, not just what's left of the payload's own cap of 50 rows.
    assert "- ... and 60 more" in vulns.render_text(payload)


async def test_one_app_on_another_agent_and_failed_checks_reach_the_text(settings, two_hosts):  # noqa: F811
    r = await call_tool(settings, "arcane_check", {"what": "updates", "project": "directus"})
    assert "Answered from docker-sw1: it runs there, not on homelab (the default)." in r.content[0].text
    r = await call_tool(settings, "arcane_check", {"what": "status"})
    out = r.content[0].text
    assert "update checks: Docker Hub (docker.io) can't be reached over IPv6 on the last check" in out
    assert "directus (runs on docker-sw1)" in out
