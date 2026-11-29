"""Approval forms (MCP elicitation): on clients that show forms, the user approves confirm-marked writes in a
form, not the model with confirm=true. Exercised over both transports (2026-07-28 input-required retries and
the older mid-call elicitation/create)."""

import sys

import mcp_types as t
import pytest
from mcp import Client

from arcane_mcp.approvals import Approvals, Ask, clean, delete_target, describe_run, describe_tool, form_supported
from arcane_mcp.config import write_cli_config
from arcane_mcp.server import build_server

from .conftest import FAKE_CLI, make_settings
from .test_server import calls

pytestmark = pytest.mark.anyio
MODES = ["auto", "legacy"]


@pytest.fixture
def anyio_backend():
    return "asyncio"


def server_for(tmp_path, audit_stream, **overrides):
    overrides.setdefault("approval_forms", "auto")  # forms are off by default; these tests exercise them
    wrapper = tmp_path / "arcane-cli"
    wrapper.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{FAKE_CLI}' \"$@\"\n")
    wrapper.chmod(0o755)
    settings = make_settings(tmp_path, cli_path=str(wrapper), max_output_chars=4000, **overrides)
    write_cli_config(settings)
    return settings, build_server(settings, audit_stream=audit_stream)


class Answers:
    """An elicitation callback that records what it was shown and answers from a script."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.seen = []

    async def __call__(self, context, params):
        self.seen.append(params)
        action, content = self.answers.pop(0) if self.answers else ("cancel", None)
        return t.ElicitResult(action=action, content=content)


async def call(server, name, args, cb=None, mode="auto"):
    async with Client(server, elicitation_callback=cb, mode=mode) as c:
        r = await c.call_tool(name, args)
        return r.structured_content


@pytest.mark.parametrize("mode", MODES)
async def test_delete_runs_only_after_the_name_is_typed_in_the_form(tmp_path, audit_stream, mode):
    settings, server = server_for(tmp_path, audit_stream)
    destroy = {"args": ["projects", "destroy", "foo"]}

    r = await call(server, "arcane_run", destroy, Answers(), mode)
    assert r["needs_confirmation"] and r["approval"] == "form" and "form" in r["message"]
    assert calls(settings) == []

    cb = Answers(("accept", {"confirm_name": "foo"}))
    r = await call(server, "arcane_run", {**destroy, "confirm": True}, cb, mode)
    assert r["ok"] and r["approved_in_form"] is True
    assert calls(settings)[-1]["argv"][-1] == "--yes"
    (asked,) = cb.seen
    assert "projects destroy foo" in asked.message and "type foo" in asked.message
    assert asked.requested_schema["required"] == ["confirm_name"]
    assert '"outcome":"approved"' in audit_stream.getvalue()


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("answer", [("accept", {"confirm_name": "fo"}), ("accept", {"confirm_name": "FOO"}),
                                    ("decline", None), ("cancel", None), ("accept", {})])
async def test_a_no_or_a_wrong_name_changes_nothing(tmp_path, audit_stream, mode, answer):
    settings, server = server_for(tmp_path, audit_stream)
    r = await call(server, "arcane_run", {"args": ["projects", "destroy", "foo"], "confirm": True},
                   Answers(answer), mode)
    assert r["ok"] is False and r["declined"] is True and "projects destroy foo" in r["command"]
    assert calls(settings) == []
    assert '"outcome":"declined"' in audit_stream.getvalue()


@pytest.mark.parametrize("mode", MODES)
async def test_other_confirm_writes_ask_for_a_tick(tmp_path, audit_stream, mode):
    settings, server = server_for(tmp_path, audit_stream)
    cb = Answers(("accept", {"approve": False}), ("accept", {"approve": True}))
    args = {"args": ["system", "prune"], "confirm": True}
    r = await call(server, "arcane_run", args, cb, mode)
    assert r["declined"] and calls(settings) == []
    r = await call(server, "arcane_run", args, cb, mode)
    assert r["ok"] and calls(settings)[-1]["argv"][-1] == "--yes"
    assert cb.seen[0].requested_schema["required"] == ["approve"]


@pytest.mark.parametrize("mode", MODES)
async def test_routine_commands_never_show_a_form(tmp_path, audit_stream, mode):
    settings, server = server_for(tmp_path, audit_stream)
    cb = Answers()
    for confirm in (False, True):
        r = await call(server, "arcane_run", {"args": ["projects", "redeploy", "x"], "confirm": confirm}, cb, mode)
        assert r["ok"] and "approval" not in r
    assert cb.seen == [] and len(calls(settings)) == 2  # ran once per call, no extra preview run


async def test_blocked_and_self_target_are_decided_before_any_form(tmp_path, audit_stream):
    settings, server = server_for(tmp_path, audit_stream)
    cb = Answers(("accept", {"approve": True}))
    r = await call(server, "arcane_run", {"args": ["auth", "login"], "confirm": True}, cb)
    assert r["blocked"] and cb.seen == []
    r = await call(server, "arcane_run", {"args": ["projects", "restart", "arcane-cli-mcp"], "confirm": True}, cb)
    assert r.get("self_target") and cb.seen == [] and calls(settings) == []


async def test_without_forms_the_confirm_flow_is_unchanged(tmp_path, audit_stream):
    settings, server = server_for(tmp_path, audit_stream)
    r = await call(server, "arcane_run", {"args": ["projects", "destroy", "foo"], "confirm": True})
    assert r["ok"] and "approval" not in r


async def test_required_mode_refuses_clients_without_forms(tmp_path, audit_stream):
    settings, server = server_for(tmp_path, audit_stream, approval_forms="required")
    r = await call(server, "arcane_run", {"args": ["projects", "destroy", "foo"], "confirm": True})
    assert r["ok"] is False and r["approval"] == "unavailable" and calls(settings) == []
    r = await call(server, "arcane_run", {"args": ["projects", "redeploy", "x"]})
    assert r["ok"]  # routine commands still run


async def test_off_mode_never_asks(tmp_path, audit_stream):
    settings, server = server_for(tmp_path, audit_stream, approval_forms="off")
    cb = Answers()
    r = await call(server, "arcane_run", {"args": ["projects", "destroy", "foo"], "confirm": True}, cb)
    assert r["ok"] and cb.seen == []


async def test_an_answer_only_counts_for_the_question_it_answered(tmp_path, audit_stream):
    """2026-07-28: the client's answer must match the question in the sealed request_state."""
    settings, server = server_for(tmp_path, audit_stream)
    seen = []

    async def cb(context, params):
        seen.append(params.message)
        return t.ElicitResult(action="accept", content={"confirm_name": "foo"})

    async with Client(server, elicitation_callback=cb) as c:
        r = (await c.call_tool("arcane_run", {"args": ["projects", "destroy", "foo"], "confirm": True}))
    assert r.structured_content["ok"] and len(seen) == 1

    from arcane_mcp import approvals as ap
    req = ap.form_request("Run this?", Ask("Run this?").schema())
    other = ap.form_request("Run that?", Ask("Run that?").schema())

    class Ctx:
        protocol_version = "2026-07-28"
        input_responses = {"approve": t.ElicitResult(action="accept", content={"approve": True})}
        request_state = '{"v": 1, "asked": {"approve": "%s"}}' % ap._digest(other)

    again = await ap.elicit(Ctx(), "approve", req)
    assert isinstance(again, t.InputRequiredResult)  # re-asked, not accepted
    Ctx.request_state = '{"v": 1, "asked": {"approve": "%s"}}' % ap._digest(req)
    assert isinstance(await ap.elicit(Ctx(), "approve", req), t.ElicitResult)


def test_delete_target_and_form_text():
    assert delete_target(["projects", "destroy", "--remove-files=false", "old"]) == "old"
    assert delete_target(["images", "remove", "nginx:1"]) == "nginx:1"
    assert delete_target(["templates", "delete", "abc"]) == "abc"
    assert delete_target(["system", "prune"]) is None
    assert delete_target(["projects", "down", "x"]) is None
    ask = describe_run(["projects", "destroy", "x"], False)({"command": "arcane projects destroy x",
                                                              "reason": "destroys a project"})
    assert ask.type_name == "x" and ask.approved({"confirm_name": " x "}) and not ask.approved({"confirm_name": "y"})
    msg = Ask("Q‮?", ["a" * 1000, "line\nbreak"]).message()
    assert "‮" not in msg and len(msg) <= 1200 and "line break" in msg
    assert clean("x" * 500).endswith("…")
    cut = describe_tool("arcane_container_cutover", container="plex", project="plex")({"project": "plex"})
    assert cut.type_name == "plex"
    back = describe_tool("arcane_container_cutover", container="plex", project="plex", rollback=True)({})
    assert back.type_name is None
    diff = describe_tool("arcane_project_compose", project="p")({"diff": "--- a\n+++ b\n+x\n+y\n-z\n"})
    assert any("2 line(s) added, 1 removed" in line for line in diff.lines)
    mig = describe_tool("arcane_project_migrate")({
        "mode": "move", "target_env_id": "2", "volumes": True, "global_vars": [{"key": "APPDATA"}],
        "plan": [{"project": "sonarr", "warnings": ["x"]}, {"project": "radarr"}]})
    assert mig.question == "Move 2 project(s) to 2, one at a time?"
    assert {"Order: sonarr, radarr", "Global variables: APPDATA", "Warnings: 1",
            "Each source is stopped once its copy succeeds."} <= set(mig.lines)


def test_capabilities_and_mode_checks():
    class Caps:
        def __init__(self, e):
            self.elicitation = e

    class C:
        def __init__(self, e):
            self.client_capabilities = Caps(e)

    assert form_supported(C(t.ElicitationCapability()))  # bare {} means form
    assert form_supported(C(t.ElicitationCapability(form=t.FormElicitationCapability())))
    assert not form_supported(C(t.ElicitationCapability(url=t.UrlElicitationCapability())))
    assert not form_supported(C(None))
    with pytest.raises(ValueError):
        Approvals("sometimes", None)
