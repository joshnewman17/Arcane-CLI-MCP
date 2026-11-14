"""The interactive screens: payloads, text fallbacks and the hand-offs they display."""

import json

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
