"""MCP tasks: long commands become background tasks only after every check has passed."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Literal

import pytest
from mcp import Client
from mcp.client.extension import ClaimContext, ClientExtension, ResultClaim
from mcp.shared.exceptions import MCPError
from mcp_types import CallToolResult, Request, Result, TextContent
from pydantic import ConfigDict, TypeAdapter

from arcane_mcp import tasks as tasks_mod
from arcane_mcp.config import load_settings, write_cli_config
from arcane_mcp.server import build_server
from arcane_mcp.tasks import RESTARTED_MESSAGE, TaskStore

from .conftest import FAKE_CLI, make_settings

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


class CreatedTask(Result):
    model_config = ConfigDict(extra="allow")
    result_type: Literal["task"]


class TasksClient(ClientExtension):
    """A minimal tasks client: records each task it is handed and lets the test poll it."""

    identifier = tasks_mod.EXTENSION_ID

    def __init__(self) -> None:
        self.created: list[dict[str, Any]] = []

    def claims(self):
        async def resolve(task: CreatedTask, ctx: ClaimContext) -> CallToolResult:
            self.created.append(task.model_dump(by_alias=True, mode="json"))
            return CallToolResult(content=[TextContent(type="text", text="task")], structured_content={})

        return [ResultClaim(result_type="task", model=CreatedTask, resolve=resolve)]


async def send(c: Client, method: str, task_id: str) -> dict[str, Any]:
    params = tasks_mod.TaskIdParams(task_id=task_id)
    return await c.session.send_request(Request(method=method, params=params), TypeAdapter(dict[str, Any]))


async def poll(c: Client, task_id: str, until: set[str], timeout: float = 15) -> dict[str, Any]:
    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        task = await send(c, "tasks/get", task_id)
        if task["status"] in until or asyncio.get_running_loop().time() > deadline:
            return task
        await asyncio.sleep(0.05)


@pytest.fixture
def e2e(tmp_path, audit_stream):
    wrapper = tmp_path / "arcane-cli"
    wrapper.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{FAKE_CLI}' \"$@\"\n")
    wrapper.chmod(0o755)
    settings = make_settings(tmp_path, cli_path=str(wrapper), max_output_chars=4000)
    write_cli_config(settings)
    return settings, build_server(settings, audit_stream=audit_stream)


def hold(settings) -> Path:
    path = Path(settings.cli_home) / "hold"
    path.write_text("")
    return path


def cli_calls(settings) -> list[list[str]]:
    path = Path(settings.cli_home) / "calls.jsonl"
    return [json.loads(line)["argv"] for line in path.read_text().splitlines()] if path.exists() else []


def ran(settings, words: str) -> bool:
    return any(words in " ".join(argv) for argv in cli_calls(settings))


async def test_server_advertises_the_extension(e2e):
    _, server = e2e
    async with Client(server, extensions=[TasksClient()]) as c:
        caps = c.server_capabilities
    assert tasks_mod.EXTENSION_ID in (caps.extensions or {})


async def test_long_command_becomes_a_task_and_finishes_with_the_usual_result(e2e):
    settings, server = e2e
    ext = TasksClient()
    gate = hold(settings)
    async with Client(server, extensions=[ext]) as c:
        await c.call_tool("arcane_run", {"args": ["projects", "redeploy", "stack"]})
        assert len(ext.created) == 1
        created = ext.created[0]
        assert created["resultType"] == "task" and created["status"] == "working"
        assert created["taskId"].startswith("arc-") and created["pollIntervalMs"] == 5000
        assert created["ttlMs"] == settings.tasks_ttl_s * 1000
        assert "projects redeploy stack" in created["statusMessage"]

        working = await send(c, "tasks/get", created["taskId"])
        assert working["status"] == "working" and "result" not in working

        gate.unlink()
        done = await poll(c, created["taskId"], {"completed", "failed"})
    assert done["status"] == "completed"
    structured = done["result"]["structuredContent"]
    assert structured["ok"] and structured["data"][-1] == {"status": "done"}  # same shape as the sync call


async def test_confirmation_is_answered_inline_and_nothing_runs(e2e):
    settings, server = e2e
    ext = TasksClient()
    async with Client(server, extensions=[ext]) as c:
        r = await c.call_tool("arcane_run", {"args": ["projects", "destroy", "stack"]})
    assert ext.created == []
    assert r.structured_content["needs_confirmation"] is True
    assert not ran(settings, "projects destroy")


async def test_self_target_guard_still_answers_before_any_task(e2e):
    settings, server = e2e
    ext = TasksClient()
    async with Client(server, extensions=[ext]) as c:
        r = await c.call_tool("arcane_run", {"args": ["projects", "redeploy", "arcane-cli-mcp"], "confirm": True})
    assert ext.created == [] and r.structured_content["self_target"] is True
    assert not ran(settings, "projects redeploy")


async def test_blocked_and_fast_commands_stay_inline(e2e):
    _, server = e2e
    ext = TasksClient()
    async with Client(server, extensions=[ext]) as c:
        blocked = await c.call_tool("arcane_run", {"args": ["auth", "login"], "confirm": True})
        listed = await c.call_tool("arcane_run", {"args": ["containers", "list"]})
    assert ext.created == []
    assert blocked.structured_content["blocked"] is True
    assert listed.structured_content["ok"] is True


async def test_clients_without_the_extension_get_the_synchronous_answer(e2e):
    _, server = e2e
    async with Client(server) as c:
        r = await c.call_tool("arcane_run", {"args": ["projects", "redeploy", "stack"]})
    assert r.structured_content["ok"] and r.structured_content["data"][-1] == {"status": "done"}


async def test_legacy_protocol_gets_the_synchronous_answer(e2e):
    _, server = e2e
    ext = TasksClient()
    async with Client(server, extensions=[ext], mode="legacy") as c:
        r = await c.call_tool("arcane_run", {"args": ["projects", "redeploy", "stack"]})
    assert ext.created == [] and r.structured_content["ok"]


async def test_cancel_stops_the_cli_and_the_task_stays_cancelled(e2e, audit_stream):
    settings, server = e2e
    ext = TasksClient()
    gate = hold(settings)
    async with Client(server, extensions=[ext]) as c:
        await c.call_tool("arcane_run", {"args": ["images", "vulnerabilities", "scan", "nginx:latest"]})
        task_id = ext.created[0]["taskId"]
        assert (await send(c, "tasks/cancel", task_id))["resultType"] == "complete"
        cancelled = await send(c, "tasks/get", task_id)
        assert cancelled["status"] == "cancelled"
        assert "Arcane may still finish" in cancelled["statusMessage"]
        # The CLI is stopped while it is still held: its run ends with SIGTERM's exit code.
        for _ in range(100):
            if '"exit_code":-15' in audit_stream.getvalue():
                break
            await asyncio.sleep(0.05)
        assert '"exit_code":-15' in audit_stream.getvalue()
        gate.unlink()
        again = await send(c, "tasks/get", task_id)
    assert again["status"] == "cancelled" and "result" not in again
    assert '"outcome":"cancelled"' in audit_stream.getvalue()


async def test_unknown_task_is_invalid_params(e2e):
    _, server = e2e
    async with Client(server, extensions=[TasksClient()]) as c:
        with pytest.raises(MCPError) as err:
            await send(c, "tasks/get", "arc-nope")
    assert err.value.error.code == -32602


async def test_image_build_runs_as_a_task_only_after_confirm(e2e):
    settings, server = e2e
    ext = TasksClient()
    args = {"dockerfile": "FROM alpine:3.20\nRUN true\n", "tags": ["myapp:1.0"],
            "context": "https://github.com/example/app.git"}
    async with Client(server, extensions=[ext]) as c:
        preview = await c.call_tool("arcane_image_build", args)
        assert ext.created == [] and preview.structured_content["needs_confirmation"] is True
        gate = hold(settings)
        await c.call_tool("arcane_image_build", {**args, "confirm": True})
        assert len(ext.created) == 1 and "myapp:1.0" in ext.created[0]["statusMessage"]
        gate.unlink()
        done = await poll(c, ext.created[0]["taskId"], {"completed", "failed"})
    assert done["status"] == "completed" and done["result"]["structuredContent"]["ok"] is True


async def test_over_capacity_runs_synchronously(e2e, monkeypatch):
    _, server = e2e
    monkeypatch.setattr(tasks_mod, "MAX_RUNNING", 0)
    ext = TasksClient()
    async with Client(server, extensions=[ext]) as c:
        r = await c.call_tool("arcane_run", {"args": ["projects", "redeploy", "stack"]})
    assert ext.created == [] and r.structured_content["ok"]


async def test_tasks_can_be_turned_off(tmp_path, audit_stream):
    wrapper = tmp_path / "arcane-cli"
    wrapper.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{FAKE_CLI}' \"$@\"\n")
    wrapper.chmod(0o755)
    settings = make_settings(tmp_path, cli_path=str(wrapper), tasks_enabled=False)
    write_cli_config(settings)
    ext = TasksClient()
    async with Client(build_server(settings, audit_stream=audit_stream), extensions=[ext]) as c:
        r = await c.call_tool("arcane_run", {"args": ["projects", "redeploy", "stack"]})
        caps = c.server_capabilities
    assert ext.created == [] and r.structured_content["ok"]
    assert tasks_mod.EXTENSION_ID not in (caps.extensions or {})


# -- store -----------------------------------------------------------------------------------------


def test_tasks_are_bound_to_their_owner(tmp_path):
    store = TaskStore(tmp_path / "t.sqlite3", 60)
    record = store.create("josh@example.com", "arcane_run", "x")
    assert store.get(record.task_id, "josh@example.com") is not None
    assert store.get(record.task_id, "someone@example.com") is None
    assert store.get(record.task_id, "") is None


def test_owner_comes_from_the_verified_user_header(tmp_path):
    class Req:
        headers = {"x-arcane-cli-mcp-user": "josh@example.com"}

    class Ctx:
        request = Req()

    server = build_server(make_settings(tmp_path))
    ext = next(e for e in server._extensions if isinstance(e, tasks_mod.Tasks))
    assert ext._owner(Ctx()) == "josh@example.com"
    assert ext._owner(object()) == ""


def test_restart_marks_running_tasks_failed(tmp_path):
    path = tmp_path / "t.sqlite3"
    record = TaskStore(path, 60).create("", "arcane_run", "projects redeploy x")
    after = TaskStore(path, 60).get(record.task_id, "")
    assert after.status == "failed" and after.message == RESTARTED_MESSAGE
    wire = after.wire()
    assert wire["error"]["message"] == RESTARTED_MESSAGE


def test_store_file_is_private(tmp_path):
    path = tmp_path / "t.sqlite3"
    TaskStore(path, 60)
    assert path.stat().st_mode & 0o077 == 0


def test_finished_tasks_expire_after_the_ttl(tmp_path):
    now = [1000.0]
    store = TaskStore(None, 60, clock=lambda: now[0])
    record = store.create("", "arcane_run", "x")
    assert store.finish(record.task_id, "completed", result={"content": []})
    assert not store.finish(record.task_id, "failed")  # terminal states don't change
    now[0] += 30
    assert store.get(record.task_id, "").status == "completed"
    now[0] += 31
    assert store.get(record.task_id, "") is None


def test_running_tasks_never_expire(tmp_path):
    now = [1000.0]
    store = TaskStore(None, 60, clock=lambda: now[0])
    record = store.create("", "arcane_run", "x")
    now[0] += 3600
    assert store.get(record.task_id, "").status == "working"


def test_settings_from_env(tmp_path):
    base = {"ARCANE_URL": "http://a:3552", "ARCANE_API_KEY": "k", "ARCANE_MCP_STATE_DIR": str(tmp_path)}
    assert load_settings(base).tasks_enabled is True
    assert load_settings(base).tasks_ttl_s == 7200
    s = load_settings({**base, "TASKS_ENABLED": "false", "TASKS_TTL_S": "600"})
    assert s.tasks_enabled is False and s.tasks_ttl_s == 600


def test_background_job_is_a_no_op_outside_an_intercepted_call():
    with tasks_mod.background_job("x"):
        assert tasks_mod.current_job() is None
