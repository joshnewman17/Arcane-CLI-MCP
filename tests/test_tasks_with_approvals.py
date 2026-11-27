"""Background tasks, approval forms and skills together: a task starts only once its approval form is
answered, a no or an unavailable form never creates one, and each switch works on its own."""

from __future__ import annotations

import sys

import mcp_types as t
import pytest
from mcp import Client

from arcane_mcp import tasks as tasks_mod
from arcane_mcp.config import write_cli_config
from arcane_mcp.server import build_server
from arcane_mcp.skills_ext import EXTENSION_ID as SKILLS_ID

from .conftest import FAKE_CLI, make_settings
from .test_tasks import TasksClient, poll, ran

pytestmark = pytest.mark.anyio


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


class Form:
    """An elicitation callback that answers from a script and records how many tasks existed when asked."""

    def __init__(self, ext: TasksClient, *answers):
        self.ext = ext
        self.answers = list(answers)
        self.tasks_when_asked: list[int] = []

    async def __call__(self, context, params):
        self.tasks_when_asked.append(len(self.ext.created))
        action, content = self.answers.pop(0) if self.answers else ("cancel", None)
        return t.ElicitResult(action=action, content=content)


PRUNE = {"args": ["system", "prune"], "confirm": True}


async def test_a_task_starts_only_after_the_form_is_approved(tmp_path, audit_stream):
    settings, server = server_for(tmp_path, audit_stream)
    ext = TasksClient()
    form = Form(ext, ("accept", {"approve": True}))
    async with Client(server, extensions=[ext], elicitation_callback=form) as c:
        await c.call_tool("arcane_run", PRUNE)
        assert form.tasks_when_asked == [0]  # the form came first, with no task yet
        assert len(ext.created) == 1
        done = await poll(c, ext.created[0]["taskId"], {"completed", "failed"})
    assert done["status"] == "completed"
    structured = done["result"]["structuredContent"]
    assert structured["ok"] and structured["approved_in_form"] is True
    assert ran(settings, "system prune")
    log = audit_stream.getvalue()
    assert log.index('"outcome":"approved"') < log.index('"task_started"')


@pytest.mark.parametrize("answer", [("decline", None), ("cancel", None), ("accept", {"approve": False})])
async def test_a_no_in_the_form_never_creates_a_task(tmp_path, audit_stream, answer):
    settings, server = server_for(tmp_path, audit_stream)
    ext = TasksClient()
    async with Client(server, extensions=[ext], elicitation_callback=Form(ext, answer)) as c:
        r = await c.call_tool("arcane_run", PRUNE)
    assert ext.created == [] and r.structured_content["declined"] is True
    assert not ran(settings, "system prune")


async def test_routine_long_commands_go_straight_to_a_task_with_no_form(tmp_path, audit_stream):
    settings, server = server_for(tmp_path, audit_stream)
    ext = TasksClient()
    form = Form(ext)
    async with Client(server, extensions=[ext], elicitation_callback=form) as c:
        await c.call_tool("arcane_run", {"args": ["projects", "redeploy", "stack"]})
        done = await poll(c, ext.created[0]["taskId"], {"completed", "failed"})
    assert form.tasks_when_asked == [] and done["status"] == "completed"


async def test_image_build_asks_in_the_form_then_builds_in_a_task(tmp_path, audit_stream):
    settings, server = server_for(tmp_path, audit_stream)
    ext = TasksClient()
    form = Form(ext, ("accept", {"approve": True}))
    build = {"dockerfile": "FROM alpine:3.20\nRUN true\n", "tags": ["me/app:1"],
             "context": "https://github.com/example/app.git", "confirm": True}
    async with Client(server, extensions=[ext], elicitation_callback=form) as c:
        await c.call_tool("arcane_image_build", build)
        assert form.tasks_when_asked == [0] and len(ext.created) == 1
        done = await poll(c, ext.created[0]["taskId"], {"completed", "failed"})
    assert done["status"] == "completed" and done["result"]["structuredContent"]["approved_in_form"] is True


async def test_required_forms_without_a_form_client_answer_inline_with_no_task(tmp_path, audit_stream):
    settings, server = server_for(tmp_path, audit_stream, approval_forms="required")
    ext = TasksClient()
    async with Client(server, extensions=[ext]) as c:
        r = await c.call_tool("arcane_run", PRUNE)
        await c.call_tool("arcane_run", {"args": ["projects", "redeploy", "stack"]})
        routine = await poll(c, ext.created[0]["taskId"], {"completed", "failed"})
    assert r.structured_content["approval"] == "unavailable" and not ran(settings, "system prune")
    assert len(ext.created) == 1 and routine["status"] == "completed"  # routine commands still run as tasks


async def test_forms_off_keeps_the_confirm_flow_and_still_uses_tasks(tmp_path, audit_stream):
    settings, server = server_for(tmp_path, audit_stream, approval_forms="off")
    ext = TasksClient()
    form = Form(ext)
    async with Client(server, extensions=[ext], elicitation_callback=form) as c:
        await c.call_tool("arcane_run", PRUNE)
        done = await poll(c, ext.created[0]["taskId"], {"completed", "failed"})
    assert form.tasks_when_asked == [] and done["status"] == "completed"


async def test_tasks_off_still_asks_in_the_form_and_answers_synchronously(tmp_path, audit_stream):
    settings, server = server_for(tmp_path, audit_stream, tasks_enabled=False)
    ext = TasksClient()
    form = Form(ext, ("accept", {"approve": True}))
    async with Client(server, extensions=[ext], elicitation_callback=form) as c:
        r = await c.call_tool("arcane_run", PRUNE)
    assert ext.created == [] and form.tasks_when_asked == [0]
    assert r.structured_content["ok"] and r.structured_content["approved_in_form"] is True


@pytest.mark.parametrize(("skills", "tasks"), [(True, True), (False, True), (True, False), (False, False)])
async def test_skills_and_tasks_switch_independently(tmp_path, audit_stream, skills, tasks):
    _, server = server_for(tmp_path, audit_stream, skills_enabled=skills, tasks_enabled=tasks)
    async with Client(server, extensions=[TasksClient()]) as c:
        caps = c.server_capabilities.extensions or {}
    assert (SKILLS_ID in caps) is skills and (tasks_mod.EXTENSION_ID in caps) is tasks
