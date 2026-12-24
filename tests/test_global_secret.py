"""arcane_global_secret: the value is typed on the one-time page and goes to Arcane only. It never reaches a tool
result, an error, the page's own answer, the audit log, a log line or a command line."""

import io
import json
import logging
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
import mcp_types as t
import pytest
from mcp import Client

from arcane_mcp import cli as cli_mod
from arcane_mcp.api import ApiClient
from arcane_mcp.audit import AuditLog, Redactor
from arcane_mcp.cli import CliRunner
from arcane_mcp.envfill import ENTRY_PATH
from arcane_mcp.server import build_server, http_app
from arcane_mcp.writer import WriteRefused, check

from .conftest import MCP_TOKEN, make_settings
from .test_envfill import PUBLIC, Answers, page_client

pytestmark = pytest.mark.anyio
VALUE = "typed$On'The\"Page 91"  # characters a .env line couldn't hold are fine here
TOOL = "arcane_global_secret"
OPEN = ("accept", None)


@pytest.fixture
def anyio_backend():
    return "asyncio"


def var(id_, key, secret=True, agents=()):
    return {"id": id_, "key": key, "value": "" if secret else "plain-value", "isSecret": secret,
            "allEnvironments": not agents, "environmentIds": list(agents), "injectIntoContainers": False}


class FakeArcane:
    """Arcane's /api/variables, and arcane-cli's `agents list`."""

    def __init__(self, *rows):
        self.rows, self.values, self.writes, self.argv = list(rows), {}, [], []
        self.answer = None  # (status, body function) to answer writes with instead

    def cli(self, argv, **kw):
        self.argv.append(argv)
        if "agents" in argv and "list" in argv:
            data = [{"id": "0", "name": "main"}, {"id": "a2", "name": "nas <b>"}]
            return SimpleNamespace(returncode=0, stdout=json.dumps({"success": True, "data": data}), stderr="")
        raise AssertionError(f"unexpected command {argv}")

    def api(self, request):
        path = request.url.path
        if request.method == "GET" and path == "/api/variables":
            if self.rows is None:
                return httpx.Response(500, text="boom")
            return httpx.Response(200, json={"success": True, "data": self.rows})
        body = json.loads(request.content)
        self.writes.append((request.method, path, body))
        if self.answer:
            status, make = self.answer
            return httpx.Response(status, json=make(body))
        if request.method == "POST" and path == "/api/variables":
            row = {**var(f"n{len(self.rows)}", body["key"], body["isSecret"]), **{
                k: body[k] for k in ("allEnvironments", "environmentIds")}}
            self.rows.append(row)
        else:
            row = next(r for r in self.rows if r["id"] == path.rsplit("/", 1)[1])
            row["isSecret"] = body["isSecret"]
        self.values[row["id"]] = body["value"]
        return httpx.Response(200, json={"success": True, "data": {"variable": {**row, "value": ""}}})


@pytest.fixture
def setup(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)

    def build(*rows, **overrides):
        settings = make_settings(tmp_path, **{"cli_generation": "3", "public_url": PUBLIC,
                                              "arcane_ui_url": "https://arcane.example.test", **overrides})
        settings.state_dir.mkdir(parents=True, exist_ok=True)
        stream = io.StringIO()
        red = Redactor(settings.secrets())
        audit = AuditLog(settings.audit_log_path, red, stream)
        fake = FakeArcane(*rows)
        monkeypatch.setattr(cli_mod.subprocess, "run", fake.cli)
        runner = CliRunner(settings, red, audit)
        api = ApiClient(settings, red, audit, transport=httpx.MockTransport(fake.api))
        server = build_server(settings, runner=runner, api=api, audit_stream=stream)

        def everything(*results):
            on_disk = "".join(p.read_text(errors="replace") for p in tmp_path.rglob("*") if p.is_file())
            # The test's own browser (httpx) logs the page's address; the server must not.
            logged = "\n".join(x for x in caplog.text.splitlines() if f"HTTP Request: GET {PUBLIC}" not in x
                               and f"HTTP Request: POST {PUBLIC}" not in x)
            return json.dumps(results) + stream.getvalue() + on_disk + logged + repr(fake.argv)
        return SimpleNamespace(server=server, fake=fake, settings=settings, everything=everything)
    return build


async def call(server, args, cb=None, mode="auto"):
    async with Client(server, elicitation_callback=cb, mode=mode) as c:
        return (await c.call_tool(TOOL, args)).structured_content


async def submit(s, path, value=VALUE, **kw):
    lifespan, client = page_client(s.settings, s.server)
    async with lifespan, client:
        page = await client.get(path)
        answer = await client.post(path, data={"value": value}, headers={"Origin": PUBLIC}, **kw)
    return page, answer


def link_path(cb):
    return urlsplit(cb.seen[-1].url).path


def leaked(text):
    """The value in any spelling the page, JSON or a form body would give it."""
    from html import escape
    from urllib.parse import quote, quote_plus
    return [v for v in (VALUE, json.dumps(VALUE)[1:-1], escape(VALUE), quote(VALUE), quote_plus(VALUE)) if v in text]


# -- the whole way -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_create_through_the_page(setup, mode):
    s = setup()
    cb = Answers(OPEN)
    r = await call(s.server, {"name": "PLEX_TOKEN"}, cb, mode)
    assert r["ok"] and r["pending"] and r["change"] == "create" and r["scope"] == "every agent"
    (asked,) = cb.seen
    assert isinstance(asked, t.ElicitRequestURLParams) and asked.url.startswith(PUBLIC + ENTRY_PATH)
    assert "PLEX_TOKEN" in asked.message and "Creates a new global secret" in asked.message
    path = link_path(cb)
    page, saved = await submit(s, path)
    assert page.status_code == 200 and "Create global secret PLEX_TOKEN" in page.text and "every agent" in page.text
    assert "type=password" in page.text and page.headers["cache-control"] == "no-store"
    assert saved.status_code == 200 and "was created" in saved.text
    assert s.fake.writes == [("POST", "/api/variables", {"key": "PLEX_TOKEN", "value": VALUE, "isSecret": True,
                                                         "allEnvironments": True, "environmentIds": []})]
    done = await call(s.server, {"check": r["check_id"]})
    assert done["ok"] and done["saved"] and "created" in done["message"]
    assert not leaked(s.everything(r, done) + page.text + saved.text)
    assert path.removeprefix(ENTRY_PATH) not in s.everything(r, done)
    again, _ = await submit(s, path)
    assert again.status_code == 410 and len(s.fake.writes) == 1


async def test_replace_says_so_and_only_touches_that_secret(setup):
    s = setup(var("v1", "PLEX_TOKEN"), var("v2", "OTHER"))
    cb = Answers(OPEN)
    r = await call(s.server, {"name": "PLEX_TOKEN"}, cb)
    assert r["change"] == "replace" and "replaces its current value" in cb.seen[0].message
    page, saved = await submit(s, link_path(cb))
    assert "Replace global secret PLEX_TOKEN" in page.text and "already exists" in page.text
    assert "was replaced" in saved.text
    assert s.fake.writes == [("PATCH", "/api/variables/v1", {"value": VALUE, "isSecret": True})]


async def test_a_plain_variable_becomes_a_secret(setup):
    s = setup(var("v1", "DB_PASSWORD", secret=False))
    cb = Answers(OPEN)
    r = await call(s.server, {"name": "DB_PASSWORD"}, cb)
    page, _ = await submit(s, link_path(cb))
    assert "plain variable" in page.text and "turns it into a secret" in page.text
    assert "plain-value" not in page.text + s.everything(r)
    assert s.fake.rows[0]["isSecret"] is True


async def test_scope(setup):
    s = setup(var("v1", "KEY"), var("v2", "KEY", agents=("a2",)))
    r = await call(s.server, {"name": "KEY"}, Answers(OPEN))
    assert not r["ok"] and "more than once" in r["error"] and "nas <b>" in r["error"]
    cb = Answers(OPEN, OPEN, OPEN)
    assert (await call(s.server, {"name": "KEY", "scope": "nas <b>"}, cb))["ok"] is False  # not a valid agent name
    r = await call(s.server, {"name": "KEY", "scope": "a2"}, cb)
    page, _ = await submit(s, link_path(cb))
    assert r["change"] == "replace" and "agent nas &lt;b&gt;" in page.text and "<b>" not in page.text
    assert s.fake.writes[-1][1] == "/api/variables/v2"
    r = await call(s.server, {"name": "NEW", "scope": "main"}, cb)
    await submit(s, link_path(cb))
    assert r["change"] == "create" and s.fake.writes[-1][2]["environmentIds"] == ["0"]
    assert s.fake.writes[-1][2]["allEnvironments"] is False
    r = await call(s.server, {"name": "KEY", "scope": "all"}, cb)
    assert r["change"] == "replace" and r["scope"] == "every agent"
    assert "unknown" in (await call(s.server, {"name": "KEY", "scope": "nope"}, cb))["error"]


# -- what the page said must still be true ------------------------------------------------------------------------

@pytest.mark.parametrize("before, after, why", [
    ([], [var("x", "KEY")], "was created"),
    ([], [var("x", "KEY", secret=False)], "was created"),
    ([var("v1", "KEY")], [], "was deleted"),
    ([var("v1", "KEY")], [var("v1", "RENAMED")], "was changed"),
    ([var("v1", "KEY")], [var("v1", "KEY", agents=("0",))], "was changed"),
    ([var("v1", "KEY")], [var("v1", "KEY", secret=False)], "was changed"),
    ([], None, "could not list"),
])
async def test_nothing_is_saved_when_things_changed_since(setup, before, after, why):
    s = setup(*before)
    cb = Answers(OPEN)
    r = await call(s.server, {"name": "KEY"}, cb)
    s.fake.rows = after
    _, saved = await submit(s, link_path(cb))
    assert saved.status_code == 502 and why in saved.text and s.fake.writes == []
    done = await call(s.server, {"check": r["check_id"]})
    assert not done["ok"] and why in done["error"] and done["set_in_ui"]
    assert not leaked(s.everything(r, done) + saved.text)


# -- errors never repeat the value --------------------------------------------------------------------------------

@pytest.mark.parametrize("status, needle", [(403, "variables:create"), (409, "already has"), (422, "HTTP 422"),
                                            (500, "HTTP 500"), (200, "confirm")])
async def test_an_error_that_repeats_the_value_is_not_passed_on(setup, status, needle):
    s = setup()
    s.fake.answer = (status, lambda body: {"detail": f"bad value {body['value']}", "data": body})
    cb = Answers(OPEN)
    r = await call(s.server, {"name": "KEY"}, cb)
    _, saved = await submit(s, link_path(cb))
    done = await call(s.server, {"check": r["check_id"]})
    assert saved.status_code == 502 and needle in saved.text and needle in done["error"]
    assert not leaked(s.everything(r, done) + saved.text)


async def test_a_crash_while_saving_is_contained(setup, monkeypatch):
    s = setup()
    cb = Answers(OPEN)
    r = await call(s.server, {"name": "KEY"}, cb)

    def boom(self, target, value, link):
        raise RuntimeError(f"oops {value}")
    monkeypatch.setattr("arcane_mcp.globalsecret.GlobalSecrets.write", boom)
    _, saved = await submit(s, link_path(cb))
    done = await call(s.server, {"check": r["check_id"]})
    assert saved.status_code == 502 and not done["ok"] and not leaked(s.everything(r, done) + saved.text)


async def test_bad_values_keep_the_link_and_an_empty_box_changes_nothing(setup):
    s = setup()
    cb = Answers(OPEN)
    r = await call(s.server, {"name": "KEY"}, cb)
    path = link_path(cb)
    for bad in (VALUE + "\nx", VALUE + "y" * 5000):
        _, answer = await submit(s, path, bad)
        assert answer.status_code == 400 and not leaked(answer.text)
    _, empty = await submit(s, path, "")
    assert "was not changed" in empty.text and s.fake.writes == []
    assert (await call(s.server, {"check": r["check_id"]}))["unchanged"] is True


async def test_the_page_keeps_its_request_checks(setup):
    s = setup()
    cb = Answers(OPEN)
    await call(s.server, {"name": "KEY"}, cb)
    lifespan, client = page_client(s.settings, s.server)
    async with lifespan, client:
        evil = await client.post(link_path(cb), data={"value": VALUE}, headers={"Origin": "https://evil.test"})
        typed = await client.post(link_path(cb), content=b"{}", headers={"Content-Type": "application/json"})
    assert (evil.status_code, typed.status_code) == (403, 415) and s.fake.writes == []


# -- no page: the Arcane UI, never the chat ------------------------------------------------------------------------

@pytest.mark.parametrize("overrides, with_client, why", [
    ({"public_url": None}, True, "no PUBLIC_URL"),
    ({"env_fill_forms": "off"}, True, "ENV_FILL_FORMS=off"),
    ({}, False, "can't show links"),
])
async def test_without_the_page_it_points_to_the_arcane_ui(setup, overrides, with_client, why):
    s = setup(**overrides)
    cb = Answers(OPEN)
    r = await call(s.server, {"name": "KEY"}, cb if with_client else None)
    assert not r["ok"] and r["needs_user"] and why in r["message"] and not cb.seen
    assert r["set_in_ui"].startswith("https://arcane.example.test/") and s.fake.writes == []


async def test_declined_replaced_readonly_and_bad_names(setup):
    s = setup()
    cb = Answers(("decline", None), OPEN, OPEN)
    r = await call(s.server, {"name": "KEY"}, cb)
    assert r["declined"] and (await submit(s, link_path(cb)))[0].status_code == 410
    first = await call(s.server, {"name": "KEY"}, cb)
    old = link_path(cb)
    await call(s.server, {"name": "KEY"}, cb)  # a new link for the same secret replaces the old one
    assert (await submit(s, old))[0].status_code == 410
    assert (await call(s.server, {"check": first["check_id"]}))["expired"]
    for bad in ("1X", "A B", "A=B", "", "x" * 200):
        assert "variable name" in (await call(s.server, {"name": bad}, cb))["error"]
    assert not (await call(s.server, {"check": "nope"}))["ok"]
    r = await call(setup(readonly=True).server, {"name": "KEY"}, cb)
    assert r["blocked"] and "read-only" in r["error"]


async def test_the_tool_takes_no_value(setup):
    s = setup()
    async with Client(s.server) as c:
        tool = next(x for x in (await c.list_tools()).tools if x.name == TOOL)
    assert set(tool.input_schema["properties"]) == {"name", "scope", "check"}


async def test_dual_mode_ties_the_page_and_the_check_to_the_access_login(setup):
    from arcane_mcp.access import AccessVerifier

    from .test_access import AUD, JWK, TEAM, FakeJwks, token
    from .test_server import mcp_client, serving
    s = setup(access_team_domain=TEAM, access_aud=AUD, auth_token_with_access=True, auth_token_user="bot")
    app = http_app(s.settings, s.server, verifier=AccessVerifier(TEAM, AUD, fetch_jwks=FakeJwks(JWK)))
    bearer, access = {"Authorization": f"Bearer {MCP_TOKEN}"}, {"Cf-Access-Jwt-Assertion": token()}
    bearer_cb, access_cb = Answers(OPEN), Answers(OPEN)
    async with serving(app):
        async with mcp_client(app, access, elicitation_callback=access_cb) as c:
            mine = (await c.call_tool(TOOL, {"name": "KEY"})).structured_content
        async with mcp_client(app, bearer, elicitation_callback=bearer_cb) as c:
            theirs = (await c.call_tool(TOOL, {"name": "KEY"})).structured_content
            peek = (await c.call_tool(TOOL, {"check": mine["check_id"]})).structured_content
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=PUBLIC) as web:
            path = link_path(access_cb)
            outside = await web.post(path, data={"value": VALUE}, headers={"Origin": PUBLIC})
            ok = await web.post(path, data={"value": VALUE}, headers={"Origin": PUBLIC, **access})
    assert mine["pending"] and bearer_cb.seen == [] and theirs["needs_user"] and "bearer token" in theirs["message"]
    assert not peek["ok"]
    assert outside.status_code in (401, 403) and ok.status_code == 200 and len(s.fake.writes) == 1


# -- the write allowlist -------------------------------------------------------------------------------------------

NEW = {"key": "K", "value": "v", "isSecret": True, "allEnvironments": True, "environmentIds": []}


@pytest.mark.parametrize("method, path, body", [
    ("POST", "/api/variables", {**NEW, "isSecret": False}),
    ("POST", "/api/variables", {**NEW, "injectIntoContainers": True}),
    ("POST", "/api/variables", {**NEW, "environmentIds": ["0"]}),  # says every agent, lists one
    ("POST", "/api/variables", {**NEW, "allEnvironments": False}),
    ("POST", "/api/variables", {**NEW, "value": ""}),
    ("POST", "/api/variables", {**NEW, "key": "A B"}),
    ("POST", "/api/variables/sync", {}),
    ("POST", "/api/variables/providers", NEW),
    ("PATCH", "/api/variables/v1", {"value": "v"}),
    ("PATCH", "/api/variables/v1", {"value": "v", "isSecret": False}),
    ("PATCH", "/api/variables/v1", {"value": "v", "isSecret": True, "key": "OTHER"}),
    ("PATCH", "/api/variables/providers", {"value": "v", "isSecret": True}),
    ("PATCH", "/api/variables/v1/x", {"value": "v", "isSecret": True}),
    ("DELETE", "/api/variables/v1", None),
])
def test_other_variable_writes_are_refused(method, path, body):
    with pytest.raises(WriteRefused) as exc:
        check(method, path, None, body)
    assert "'v'" not in str(exc.value)


def test_the_two_secret_writes_are_allowed():
    assert check("POST", "/api/variables", None, NEW).name == "create_secret"
    assert check("PATCH", "/api/variables/v1", None, {"value": "v", "isSecret": True}).name == "replace_secret"
