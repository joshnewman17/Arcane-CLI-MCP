"""End-to-end: real MCP client -> server -> subprocess -> fake arcane-cli script."""

import contextlib
import io
import json
import os
import sys
from pathlib import Path

import httpx
import httpx2
import mcp_types as mt
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from arcane_mcp.access import AccessVerifier
from arcane_mcp.caller import AUTH_HEADER, READONLY_HEADER, USER_HEADER
from arcane_mcp.config import write_cli_config
from arcane_mcp.envfill import ENTRY_PATH
from arcane_mcp.server import build_server, http_app

from .conftest import API_KEY, FAKE_CLI, MCP_TOKEN, make_settings
from .test_access import AUD, JWK, OTHER_KEY, TEAM, FakeJwks, token
from .test_tasks import TasksClient, hold

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def e2e(tmp_path, audit_stream):
    wrapper = tmp_path / "arcane-cli"
    wrapper.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{FAKE_CLI}' \"$@\"\n")
    wrapper.chmod(0o755)
    settings = make_settings(tmp_path, cli_path=str(wrapper), max_output_chars=4000)
    write_cli_config(settings)
    server = build_server(settings, audit_stream=audit_stream)
    return settings, server


def calls(settings) -> list[dict]:
    path = Path(settings.cli_home) / "calls.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


async def call(server, name, args=None):
    async with Client(server) as c:
        r = await c.call_tool(name, args or {})
        return r.structured_content


async def test_logs_tool_can_be_disabled(tmp_path):
    server = build_server(make_settings(tmp_path, logs_enabled=False))
    async with Client(server) as c:
        names = {t.name for t in (await c.list_tools()).tools}
    assert "arcane_logs" not in names and "arcane_run" in names


async def test_lists_tools_with_examples(e2e):
    _, server = e2e
    async with Client(server) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
    assert set(tools) == {"arcane_run", "arcane_cli_help", "arcane_api_get", "arcane_environments",
                          "arcane_project_compose", "arcane_project_create", "arcane_logs", "arcane_playbook",
                          "arcane_docs", "arcane_status_board", "arcane_updates_board",
                          "arcane_disk_board", "arcane_vuln_board", "arcane_patch_board", "arcane_patch_image",
                          "arcane_patch_deployment", "arcane_patch_settings",
                          "arcane_project_view", "arcane_template_read", "arcane_template_deploy",
                          "arcane_template_save", "arcane_container_edit", "arcane_container_create",
                          "arcane_project_file", "arcane_image_build", "arcane_update_sequence", "arcane_env_copy",
                              "arcane_container_convert", "arcane_container_cutover", "arcane_env_fill", "arcane_global_secret",
                          "arcane_project_migrate", "arcane_check"}
    assert set(tools["arcane_project_migrate"].input_schema["properties"]) == {
        "projects", "to", "mode", "volumes", "start", "env_set", "env_unset", "compose_replace", "global_vars",
        "env_id", "confirm"}
    assert set(tools["arcane_project_compose"].input_schema["properties"]) == {"project", "compose", "env_id", "confirm"}
    assert set(tools["arcane_project_create"].input_schema["properties"]) == {
        "project", "compose", "env_id", "env_hints", "env_values", "confirm"}
    assert set(tools["arcane_template_read"].input_schema["properties"]) == {"template", "search"}
    assert set(tools["arcane_template_deploy"].input_schema["properties"]) == {
        "template", "project", "env_id", "env_hints", "env_values", "confirm"}
    assert set(tools["arcane_template_save"].input_schema["properties"]) == {
        "compose", "name", "description", "template", "env_hints", "env_values", "confirm"}
    assert set(tools["arcane_container_edit"].input_schema["properties"]) == {
        "container", "changes", "env_set", "env_unset", "env_id", "confirm"}
    assert set(tools["arcane_container_create"].input_schema["properties"]) == {"spec", "env_id", "confirm"}
    assert set(tools["arcane_project_file"].input_schema["properties"]) == {
        "project", "file", "content", "env_id", "confirm"}
    assert set(tools["arcane_image_build"].input_schema["properties"]) == {
        "dockerfile", "tags", "context", "project", "build_args", "target", "no_cache", "pull", "env_id",
        "confirm"}
    assert tools["arcane_template_read"].annotations.read_only_hint is True
    for t in tools.values():
        assert "Example" in t.description or t.name == "arcane_playbook"
    assert "openapi.json" in tools["arcane_api_get"].description
    assert "needs_confirmation" in tools["arcane_run"].description


async def test_playbook_tool_and_prompts(e2e):
    _, server = e2e
    async with Client(server) as c:
        listing = (await c.call_tool("arcane_playbook", {})).structured_content
        names = {p["name"] for p in listing["playbooks"]}
        assert "arcane-safe-updates" in names and len(names) == len(list((Path(__file__).parents[1] / "skills").glob("*/SKILL.md")))
        one = (await c.call_tool("arcane_playbook", {"name": "arcane-github-deploy"})).structured_content
        assert "needs_confirmation" in (await c.call_tool("arcane_playbook", {"name": "arcane-safe-updates"})).structured_content["playbook"]
        assert not one["playbook"].startswith("---") and "templates/compose.yaml" in one["playbook"]
        bad = (await c.call_tool("arcane_playbook", {"name": "nope"})).structured_content
        assert bad["ok"] is False and bad["playbooks"]
        prompts = {p.name for p in (await c.list_prompts()).prompts}
        assert prompts == names
        got = await c.get_prompt("arcane-gitops")
        assert "GitOps" in got.messages[0].content.text


async def test_environments(e2e):
    settings, server = e2e
    r = await call(server, "arcane_environments")
    assert r["environments"] == [{"id": "0", "name": "local", "status": "online"},
                                 {"id": "2", "name": "nas", "status": "offline"}]
    argv = calls(settings)[-1]["argv"]
    assert argv[argv.index("--config") + 1] == str(settings.cli_config_path)


async def test_list_containers_compact_and_truncated(e2e):
    _, server = e2e
    full = await call(server, "arcane_run", {"args": ["containers", "list", "--all"], "compact": False})
    assert full["ok"] and full["truncated"] and full["data"]["data"][0]["names"] == ["/svc-0"]
    r = await call(server, "arcane_run", {"args": ["containers", "list", "--all"]})
    assert r["ok"] and r["compact"] and r["data"]["data"][0] == {"id": "c0", "name": "svc-0", "state": "running"}
    assert len(r["data"]["data"]) > len(full["data"]["data"])


async def test_destroy_needs_confirmation_and_changes_nothing(e2e):
    settings, server = e2e
    r = await call(server, "arcane_run", {"args": ["projects", "destroy", "foo"]})
    assert r["needs_confirmation"] is True and r["ok"] is False
    assert calls(settings) == []  # never reached the CLI
    r = await call(server, "arcane_run", {"args": ["projects", "destroy", "foo"], "confirm": True})
    assert r["ok"] is True
    assert calls(settings)[-1]["argv"][-1] == "--yes"


async def test_blocked_with_confirm(e2e):
    settings, server = e2e
    for args in (["auth", "login"], ["self-update", "run"], ["system", "upgrade"], ["admin", "users", "list"]):
        r = await call(server, "arcane_run", {"args": args, "confirm": True})
        assert r["blocked"] is True and r["ok"] is False
    assert calls(settings) == []


async def test_redeploy_returns_frames(e2e):
    _, server = e2e
    r = await call(server, "arcane_run", {"args": ["projects", "redeploy", "stack"]})
    assert r["ok"] and r["data"][-1] == {"status": "done"}


async def test_help(e2e):
    _, server = e2e
    r = await call(server, "arcane_cli_help", {"command": ["projects", "destroy"]})
    assert r["ok"] and "USAGE" in r["help"] and "\x1b" not in r["help"]


async def test_cli_child_never_sees_secrets(e2e, monkeypatch):
    monkeypatch.setenv("ARCANE_API_KEY", API_KEY)
    monkeypatch.setenv("MCP_AUTH_TOKEN", MCP_TOKEN)
    settings, server = e2e
    await call(server, "arcane_run", {"args": ["containers", "get", "x"]})
    blob = json.dumps(calls(settings))
    assert API_KEY not in blob and MCP_TOKEN not in blob


async def test_secrets_never_in_tool_output_or_logs(e2e, audit_stream):
    settings, server = e2e
    # The fake prints "X-Api-Key: abc123secret"; the server key itself goes through --config.
    r = await call(server, "arcane_run", {"args": ["leak", "test"]})
    assert "abc123secret" not in json.dumps(r)
    logs = audit_stream.getvalue() + settings.audit_log_path.read_text()
    assert API_KEY not in logs and MCP_TOKEN not in logs and "abc123secret" not in logs


async def test_readonly_rejects_mutations(tmp_path, audit_stream):
    settings = make_settings(tmp_path, readonly=True, cli_path="/nonexistent")
    write_cli_config(settings)
    server = build_server(settings, audit_stream=audit_stream)
    for args in (["containers", "update", "x"], ["projects", "redeploy", "x"], ["images", "pull", "nginx"],
                 ["projects", "destroy", "x"], ["gitops", "sync", "s"]):
        r = await call(server, "arcane_run", {"args": args, "confirm": True})
        assert r["blocked"] is True and "read-only" in r["error"]


# --- HTTP transport -------------------------------------------------------------------


async def test_healthz_and_bearer_auth(e2e):
    settings, server = e2e
    app = http_app(settings, server)
    inner = app.app  # the Starlette app behind BearerAuthMiddleware; its lifespan starts the session manager
    transport = httpx.ASGITransport(app=app)
    async with inner.router.lifespan_context(inner), \
            httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        h = await client.get("/healthz")
        assert h.status_code == 200 and h.json()["status"] == "ok"

        body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        r = await client.post("/mcp", json=body)
        assert r.status_code == 401
        r = await client.post("/mcp", json=body, headers={"Authorization": "Bearer wrong"})
        assert r.status_code == 401
        r = await client.post("/mcp", json=body, headers={"Authorization": f"Bearer {MCP_TOKEN}",
                                                          "Accept": "application/json, text/event-stream"})
        assert r.status_code != 401


async def test_healthz_unhealthy(tmp_path, audit_stream):
    settings = make_settings(tmp_path, cli_path="/nonexistent/arcane-cli")
    write_cli_config(settings)
    app = http_app(settings, build_server(settings, audit_stream=audit_stream))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        h = await client.get("/healthz")
    assert h.status_code == 503 and h.json()["status"] == "unhealthy"


def test_stdio_entrypoint_smoke(tmp_path):
    """The stdio transport speaks MCP on stdout and keeps audit lines off it."""
    import subprocess

    wrapper = tmp_path / "arcane-cli"
    wrapper.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{FAKE_CLI}' \"$@\"\n")
    wrapper.chmod(0o755)
    env = {**os.environ, "ARCANE_URL": "http://arcane.test", "ARCANE_API_KEY": API_KEY,
           "ARCANE_CLI_PATH": str(wrapper), "ARCANE_CLI_GENERATION": "2", "ARCANE_MCP_STATE_DIR": str(tmp_path / "s"),
           "AUDIT_LOG_PATH": str(tmp_path / "audit.log")}
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "t", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "arcane_environments", "arguments": {}}},
    ]
    proc = subprocess.Popen([sys.executable, "-m", "arcane_mcp", "--transport", "stdio"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    try:
        for m in msgs:
            proc.stdin.write(json.dumps(m) + "\n")
        proc.stdin.flush()
        lines = []
        while not any(line.get("id") == 2 for line in lines):  # keep stdin open until the reply arrives
            raw = proc.stdout.readline()
            assert raw, "server closed stdout early"
            lines.append(json.loads(raw))  # every stdout line must be a JSON-RPC message
    finally:
        stdin, proc.stdin = proc.stdin, None
        stdin.close()
        stdout_rest, stderr = proc.communicate(timeout=30)
    assert all(line.get("jsonrpc") == "2.0" for line in lines)
    result = next(line for line in lines if line.get("id") == 2)["result"]
    assert "local" in json.dumps(result)
    assert '"tool":"arcane_run"' in stderr
    assert API_KEY not in json.dumps(lines) + stdout_rest + stderr


# --- Dual mode: Cloudflare Access JWT or a LAN bearer token (MCP_AUTH_TOKEN_WITH_ACCESS) --------------

PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
RAW = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
BEARER = {"Authorization": f"Bearer {MCP_TOKEN}"}
COMPOSE = "services:\n  web:\n    image: nginx:1.27\n"


def dual_app(tmp_path, *, dual=True, token_readonly=False, **overrides):
    wrapper = tmp_path / "arcane-cli"
    wrapper.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{FAKE_CLI}' \"$@\"\n")
    wrapper.chmod(0o755)
    settings = make_settings(tmp_path, cli_path=str(wrapper), max_output_chars=4000, access_team_domain=TEAM,
                             access_aud=AUD, auth_token_with_access=dual, auth_token_user="hermes",
                             auth_token_readonly=token_readonly, **overrides)
    write_cli_config(settings)
    stream = io.StringIO()
    app = http_app(settings, build_server(settings, audit_stream=stream),
                   verifier=AccessVerifier(TEAM, AUD, fetch_jwks=FakeJwks(JWK)))
    return app, stream, settings


@contextlib.asynccontextmanager
async def raw_client(app):
    inner = app.app
    async with inner.router.lifespan_context(inner), \
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        yield client


def serving(app):
    """The app's lifespan (its session manager can start only once per app, so wrap every client in one)."""
    return app.app.router.lifespan_context(app.app)


@contextlib.asynccontextmanager
async def mcp_client(app, headers, **client_kw):
    """A real MCP client over Streamable HTTP, through the auth middleware, with the given request headers."""
    http = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://test", headers=headers)
    async with http, Client(streamable_http_client("http://test/mcp", http_client=http), **client_kw) as c:
        yield c


def audited(stream, tool="arcane_run") -> list[dict]:
    return [e for e in (json.loads(line) for line in stream.getvalue().splitlines() if line.strip())
            if e.get("tool") == tool]


JWT = lambda **kw: {"Cf-Access-Jwt-Assertion": token(**kw)}  # noqa: E731


async def test_access_mode_still_rejects_bearer_without_the_flag(tmp_path):
    app, _, _ = dual_app(tmp_path, dual=False)
    async with raw_client(app) as client:
        assert (await client.post("/mcp", json=PING, headers={**RAW, **BEARER})).status_code == 401
        assert (await client.post("/mcp", json=PING, headers={**RAW, **JWT()})).status_code != 401


async def test_dual_mode_rejects_wrong_missing_and_mixed_credentials(tmp_path):
    app, _, _ = dual_app(tmp_path)
    async with raw_client(app) as client:
        assert (await client.post("/mcp", json=PING, headers=RAW)).status_code == 401
        wrong = await client.post("/mcp", json=PING, headers={**RAW, "Authorization": "Bearer " + "x" * 32})
        assert wrong.status_code == 401 and "bearer" in wrong.headers["www-authenticate"].lower()
        # A bad JWT never falls back to the bearer token, even a valid one; nor does an empty Access header.
        forged = {**RAW, **BEARER, "Cf-Access-Jwt-Assertion": token(key=OTHER_KEY)}
        assert (await client.post("/mcp", json=PING, headers=forged)).status_code == 401
        expired = {**RAW, **BEARER, **JWT(exp=1)}
        assert (await client.post("/mcp", json=PING, headers=expired)).status_code == 401
        empty = {**RAW, **BEARER, "Cf-Access-Jwt-Assertion": ""}
        assert (await client.post("/mcp", json=PING, headers=empty)).status_code == 401
        assert (await client.post("/mcp", json=PING, headers={**RAW, **BEARER})).status_code != 401
        assert (await client.post("/mcp", json=PING, headers={**RAW, **JWT()})).status_code != 401
        assert (await client.get("/healthz")).status_code == 200


async def test_dual_mode_attributes_each_path_and_strips_spoofed_headers(tmp_path):
    app, stream, _ = dual_app(tmp_path)
    spoof = {USER_HEADER: "attacker@example.com", AUTH_HEADER: "access", READONLY_HEADER: "1",
             "X-Arcane-Cli-Mcp-Other": "x"}
    async with serving(app):
        async with mcp_client(app, {**JWT(), **spoof}) as c:
            r = await c.call_tool("arcane_run", {"args": ["projects", "destroy", "x"]})
            assert r.structured_content["needs_confirmation"] is True  # the spoofed read-only flag was dropped
        async with mcp_client(app, {**BEARER, **spoof}) as c:
            r = await c.call_tool("arcane_run", {"args": ["projects", "destroy", "x"]})
            assert r.structured_content["needs_confirmation"] is True
        users = [e.get("user") for e in audited(stream)]
        assert users == ["user@example.com", "token:hermes"]
        assert "attacker@example.com" not in stream.getvalue()


async def test_bearer_readonly_refuses_writes_while_jwt_callers_keep_their_mode(tmp_path):
    app, stream, settings = dual_app(tmp_path, token_readonly=True)
    destroy = {"args": ["projects", "destroy", "x"], "confirm": True}
    # A client can't switch read-only off again: its own copy of the marker is stripped.
    async with serving(app):
        async with mcp_client(app, {**BEARER, READONLY_HEADER: "0"}) as c:
            r = (await c.call_tool("arcane_run", destroy)).structured_content
            assert r["blocked"] is True and "read-only" in r["error"] and "MCP_AUTH_TOKEN_READONLY" in r["error"]
            assert "ARCANE_MCP_READONLY" not in r["error"]
            listed = (await c.call_tool("arcane_run", {"args": ["containers", "list"]})).structured_content
            assert listed["ok"] is True  # reads still work
            w = (await c.call_tool("arcane_project_compose", {"project": "stack", "compose": COMPOSE,
                                                              "confirm": True})).structured_content
            assert w["blocked"] is True and "read-only" in w["error"]
            seq = (await c.call_tool("arcane_update_sequence", {"items": ["web"], "confirm": True})).structured_content
            assert seq["ok"] is False and "read-only" in seq["error"]
        assert not any("destroy" in call["argv"] for call in calls(settings))
        async with mcp_client(app, JWT()) as c:
            asked = (await c.call_tool("arcane_run", {"args": ["projects", "destroy", "x"]})).structured_content
            assert asked["needs_confirmation"] is True
            done = (await c.call_tool("arcane_run", destroy)).structured_content
            assert done["ok"] is True
            w = (await c.call_tool("arcane_project_compose", {"project": "stack", "compose": COMPOSE})
                 ).structured_content
            assert "read-only" not in json.dumps(w)
        assert any("destroy" in call["argv"] for call in calls(settings))
        assert [e["user"] for e in audited(stream) if e.get("outcome") == "blocked"] == ["token:hermes"]


async def test_bearer_readonly_holds_on_the_background_task_path(tmp_path):
    app, _, settings = dual_app(tmp_path, token_readonly=True)
    redeploy = {"args": ["projects", "redeploy", "stack"], "confirm": True}
    ext = TasksClient()
    async with serving(app):
        async with mcp_client(app, BEARER, extensions=[ext]) as c:
            r = (await c.call_tool("arcane_run", redeploy)).structured_content
            assert r["blocked"] is True and "read-only" in r["error"]
            b = (await c.call_tool("arcane_image_build", {"dockerfile": "FROM alpine\n", "tags": ["x:1"],
                                                          "confirm": True})).structured_content
            assert b["blocked"] is True and "read-only" in b["error"]
        assert ext.created == [] and not any("redeploy" in call["argv"] for call in calls(settings))
        # The same call from an Access caller does become a background task over this transport.
        ext = TasksClient()
        gate = hold(settings)
        async with mcp_client(app, JWT(), extensions=[ext]) as c:
            await c.call_tool("arcane_run", redeploy)
            gate.unlink()
        assert len(ext.created) == 1


async def test_bearer_readonly_never_gets_an_approval_form(tmp_path):
    app, _, settings = dual_app(tmp_path, token_readonly=True, approval_forms="auto")
    asked: list[object] = []

    async def form(context, params):
        asked.append(params)
        return mt.ElicitResult(action="accept", content={"approve": True})

    async with serving(app):
        async with mcp_client(app, BEARER, elicitation_callback=form) as c:
            r = (await c.call_tool("arcane_run", {"args": ["system", "prune"], "confirm": True})).structured_content
        assert r["blocked"] is True and asked == [] and not any("prune" in call["argv"] for call in calls(settings))
        async with mcp_client(app, JWT(), elicitation_callback=form) as c:
            r = (await c.call_tool("arcane_run", {"args": ["system", "prune"], "confirm": True})).structured_content
        assert len(asked) == 1 and r["ok"] is True


async def test_env_entry_pages_need_the_access_login_in_dual_mode(tmp_path):
    app, _, _ = dual_app(tmp_path, public_url="https://mcp.example.com")
    path = ENTRY_PATH + "x" * 43
    async with raw_client(app) as client:
        assert (await client.get(path)).status_code == 401  # bearer mode would show the page (410: no such link)
        assert (await client.get(path, headers=BEARER)).status_code == 401
        assert (await client.get(path, headers=JWT())).status_code == 410


async def test_bearer_mode_is_unchanged_by_the_dual_settings(e2e):
    settings, server = e2e
    app = http_app(settings, server)
    async with raw_client(app) as client:
        assert (await client.post("/mcp", json=PING, headers={**RAW, **BEARER})).status_code != 401
        assert (await client.post("/mcp", json=PING, headers=RAW)).status_code == 401
        assert (await client.get(ENTRY_PATH + "x" * 43)).status_code != 401  # still the link's own capability
