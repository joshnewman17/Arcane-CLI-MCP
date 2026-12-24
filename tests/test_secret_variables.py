"""Global secrets can't be set or read through MCP: `variables update` on a secret's id, and the agents' variables file."""

import json
from types import SimpleNamespace

import httpx
import pytest

from arcane_mcp import cli as cli_mod
from arcane_mcp.api import ApiClient

VALUE = "Zq8xLm3pQr7vT2wY9kB4"
PLAIN = {"id": "v1", "key": "APPDATA", "value": "/mnt/a", "isSecret": False}
SECRET = {"id": "s1", "key": "PLEX", "value": "", "isSecret": True}
NAMED = {"id": "v2", "key": "DB_PASSWORD", "value": "old", "isSecret": False}


@pytest.fixture
def variables(runner, monkeypatch):
    """The runner, with `variables list` answering ``rows`` (or failing), and the write commands that ran."""
    def build(rows):
        ran = []

        def fake(argv, **kw):
            if "list" in argv:
                if rows is None:
                    return SimpleNamespace(returncode=1, stdout="", stderr="Error\nrequest failed")
                return SimpleNamespace(returncode=0, stdout=json.dumps(rows), stderr="")
            ran.append(argv)
            return SimpleNamespace(returncode=0, stdout=json.dumps({"success": True, "data": {}}), stderr="")
        monkeypatch.setattr(cli_mod.subprocess, "run", fake)
        return runner, ran
    return build


# arcane-cli before 3.4 lists secrets (marked), later ones leave them out.
@pytest.mark.parametrize("rows", [[PLAIN, SECRET], [PLAIN], {"success": True, "data": [PLAIN, SECRET]}])
@pytest.mark.parametrize("confirm", [False, True])
@pytest.mark.parametrize("args", [
    ["s1", "--value", VALUE],
    [f"--value={VALUE}", "s1"],
    ["--key", "v1", "s1", "--value", VALUE],  # the plain variable's id as a flag value doesn't help
    ["s1", "--value", VALUE, "--secret=false"],
    ["s1", "--inject"],
    ["v1", "s1", "--value", VALUE],
])
def test_updating_a_secret_is_blocked_and_its_value_hidden(variables, rows, confirm, args):
    runner, ran = variables(rows)
    r = runner.run(["variables", "update", *args], confirm=confirm)
    assert r["ok"] is False and r["blocked"] is True and not ran
    assert VALUE not in json.dumps(r) and VALUE not in runner.audit._stream.getvalue()


def test_a_plain_variable_that_is_named_like_a_credential_is_blocked(variables):
    runner, ran = variables([NAMED])
    r = runner.run(["variables", "update", "v2", "--value", VALUE], confirm=True)
    assert r["blocked"] is True and not ran and VALUE not in runner.audit._stream.getvalue()
    assert runner.run(["variables", "update", "v2", "--inject"], confirm=True)["ok"] and len(ran) == 1


def test_a_failed_lookup_blocks_the_update(variables):
    runner, ran = variables(None)
    r = runner.run(["variables", "update", "v1", "--value", "x"], confirm=True)
    assert r["blocked"] is True and "couldn't be listed" in r["error"] and not ran


def test_plain_variables_still_update_after_confirmation(variables):
    runner, ran = variables([PLAIN])
    r = runner.run(["variables", "update", "v1", "--value", "/mnt/b"])
    assert r["needs_confirmation"] is True and "/mnt/b" in r["command"] and not ran
    assert runner.run(["variables", "update", "v1", "--value", "/mnt/b"], confirm=True)["ok"] and len(ran) == 1


@pytest.mark.parametrize("path", [
    "/api/agents/0/templates/variables", "/api/environments/2/templates/variables",
    "/api/agents/0/templates/%76ariables", "/api/agents/0/templates//variables/", "/api/agents/0/Templates/Variables",
])
def test_api_get_refuses_the_agents_variables_file(runner, settings, path):
    def handler(request):
        raise AssertionError("must not be requested")
    client = ApiClient(settings, runner.redactor, runner.audit, transport=httpx.MockTransport(handler))
    r = client.get(path, public=True)
    assert r["ok"] is False and "error" in r
