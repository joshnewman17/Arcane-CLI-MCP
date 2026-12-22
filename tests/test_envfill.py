"""arcane_env_fill: settings typed in a form, secrets typed on a one-time page; values never reach a result,
an error or the audit log, and the one-time link never reaches a tool result or the log."""

import io
import json
from urllib.parse import urlsplit

import httpx
import mcp_types as t
import pytest
from mcp import Client

from arcane_mcp import cli as cli_mod
from arcane_mcp.api import ApiClient
from arcane_mcp.audit import AuditLog, Redactor
from arcane_mcp.cli import CliRunner
from arcane_mcp.envcopy import read_env
from arcane_mcp.config import filesystem_type, warn_if_state_on_disk
from arcane_mcp.envfill import ENTRY_PATH, LinkStore, check_value, same_origin
from arcane_mcp.server import build_server, http_app

from .conftest import API_KEY, MCP_TOKEN, make_settings
from .test_envcopy import Fake

pytestmark = pytest.mark.anyio
PUBLIC = "https://mcp.example.test"
SECRET = "s3cr3t-Typed-On-The-Page-91"
ENV = ("# app\nTZ=CHANGE_ME\nAPP_PORT=CHANGE_ME\nIMAGE_TAG=1.2\nDB_PASSWORD=CHANGE_ME\nAPI_TOKEN=CHANGE_ME\n")


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def setup(tmp_path, monkeypatch):
    def build(**overrides):
        settings = make_settings(tmp_path, self_containers=("arcane-cli-mcp",), **overrides)
        settings.state_dir.mkdir(parents=True, exist_ok=True)
        stream = io.StringIO()
        red = Redactor(settings.secrets())
        audit = AuditLog(settings.audit_log_path, red, stream)
        fake = Fake()
        fake.projects["app"] = {"id": "p7", "env": ENV, "compose": "services: {}\n", "status": "stopped",
                                "serviceCount": 1, "runningCount": 0}
        monkeypatch.setattr(cli_mod.subprocess, "run", fake)
        runner = CliRunner(settings, red, audit)
        api = ApiClient(settings, red, audit, transport=httpx.MockTransport(fake.api))
        return build_server(settings, runner=runner, api=api, audit_stream=stream), fake, stream, settings
    return build


class Answers:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.seen = []

    async def __call__(self, context, params):
        self.seen.append(params)
        action, content = self.answers.pop(0) if self.answers else ("cancel", None)
        return t.ElicitResult(action=action, content=content)


async def call(server, args, cb=None, mode="auto"):
    async with Client(server, elicitation_callback=cb, mode=mode) as c:
        return (await c.call_tool("arcane_env_fill", args)).structured_content


def env_of(fake, project="app"):
    return read_env(fake.projects[project]["env"])[0]


def seen_text(result, stream, settings):
    text = json.dumps(result) + stream.getvalue()
    if settings.audit_log_path.exists():
        text += settings.audit_log_path.read_text()
    return text


# -- settings ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_settings_form_writes_what_the_user_typed(setup, mode):
    server, fake, stream, settings = setup()
    cb = Answers(("accept", {"TZ": "Europe/Berlin", "APP_PORT": " 8080 "}))
    r = await call(server, {"project": "app", "values": {"TZ": "UTC"}}, cb, mode)
    assert r["ok"] and r["written"] == ["APP_PORT", "TZ"] and r["approval"] == "form"
    assert r["env_unfilled"] == ["DB_PASSWORD", "API_TOKEN"]
    (form,) = cb.seen
    assert set(form.requested_schema["properties"]) == {"TZ", "APP_PORT"}
    assert form.requested_schema["properties"]["TZ"]["default"] == "UTC"  # the model's suggestion, prefilled
    assert "DB_PASSWORD" not in json.dumps(form.model_dump())  # secrets are never asked in a form
    assert env_of(fake)["TZ"] == "Europe/Berlin" and env_of(fake)["APP_PORT"] == "8080"
    assert env_of(fake)["DB_PASSWORD"] == "CHANGE_ME"
    assert "Europe/Berlin" not in json.dumps(r)  # names only


async def test_settings_form_declined_or_empty_changes_nothing(setup):
    server, fake, stream, settings = setup()
    r = await call(server, {"project": "app"}, Answers(("decline", None)))
    assert r["declined"] and env_of(fake)["TZ"] == "CHANGE_ME"
    r = await call(server, {"project": "app"}, Answers(("accept", {"TZ": ""})))
    assert r["unchanged"] and [c for c in fake.calls if c[:2] == ["projects", "update"]] == []


async def test_settings_without_forms_use_the_confirm_flow(setup):
    server, fake, stream, settings = setup()
    r = await call(server, {"project": "app", "values": {"TZ": "UTC"}})
    assert not r["ok"] and r["missing"] == ["APP_PORT"]
    args = {"project": "app", "values": {"TZ": "UTC", "APP_PORT": "80"}}
    r = await call(server, args)
    assert r["needs_confirmation"] and r["values"] == {"TZ": "UTC", "APP_PORT": "80"}
    assert env_of(fake)["TZ"] == "CHANGE_ME"
    r = await call(server, {**args, "confirm": True})
    assert r["ok"] and env_of(fake)["APP_PORT"] == "80"


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_env_fill_forms_off_skips_the_form_and_the_secret_page(setup, mode):
    server, fake, stream, settings = setup(env_fill_forms="off", approval_forms="auto", public_url=PUBLIC)
    cb = Answers(("accept", {"TZ": "Europe/Berlin"}))
    r = await call(server, {"project": "app", "values": {"TZ": "UTC", "APP_PORT": "80"}}, cb, mode)
    assert r["needs_confirmation"] and cb.seen == []  # approval forms on doesn't bring the settings form back
    r = await call(server, {"project": "app", "kind": "secrets"}, cb, mode)
    assert r["needs_user"] and cb.seen == []  # no one-time link offered either


async def test_secrets_include_required_vars_missing_from_the_env(setup):
    """#40: a secret the compose requires (`${X:?msg}`) is unfilled even when the .env read lacks it."""
    server, fake, stream, settings = setup(env_fill_forms="off")
    fake.projects["tunnel"] = {"id": "p42", "env": "", "status": "stopped", "serviceCount": 1, "runningCount": 0,
                               "compose": "services:\n  t:\n    environment:\n"
                                          "      TUNNEL_TOKEN: ${TUNNEL_TOKEN:?set TUNNEL_TOKEN in .env}\n"}
    r = await call(server, {"project": "tunnel", "kind": "secrets"})
    assert "No unfilled" not in json.dumps(r) and "TUNNEL_TOKEN" in json.dumps(r)


async def test_env_fill_forms_required_refuses_clients_without_forms(setup):
    server, fake, stream, settings = setup(env_fill_forms="required")
    r = await call(server, {"project": "app", "values": {"TZ": "UTC", "APP_PORT": "80"}})
    assert r["approval"] == "unavailable" and "ENV_FILL_FORMS=required" in r["message"]
    assert env_of(fake)["TZ"] == "CHANGE_ME"


async def test_settings_refuse_credentials_and_bad_values(setup):
    server, fake, stream, settings = setup()
    r = await call(server, {"project": "app", "values": {"DB_PASSWORD": "x"}})
    assert not r["ok"] and 'kind="secrets"' in r["error"]
    r = await call(server, {"project": "app", "keys": ["API_TOKEN"]})
    assert not r["ok"]
    r = await call(server, {"project": "app", "values": {"TZ": "a\nb"}})
    assert not r["ok"] and "line breaks" in r["error"]
    r = await call(server, {"project": "app", "kind": "secrets", "values": {"DB_PASSWORD": "x"}})
    assert not r["ok"] and "never passed" in r["error"]


async def test_refuses_own_project_and_readonly(setup):
    server, fake, stream, settings = setup()
    r = await call(server, {"project": "arcane-cli-mcp", "kind": "secrets"})
    assert r["blocked"]
    server, fake, stream, settings = setup(readonly=True)
    r = await call(server, {"project": "app"})
    assert r["blocked"] and "read-only" in r["error"]


# -- secrets -----------------------------------------------------------------------------------------------

async def test_secrets_without_a_public_url_point_to_the_arcane_ui(setup):
    server, fake, stream, settings = setup(arcane_ui_url="https://arcane.example.test")
    cb = Answers()
    r = await call(server, {"project": "app", "kind": "secrets"}, cb)
    assert r["needs_user"] and r["keys"] == ["DB_PASSWORD", "API_TOKEN"]
    assert r["fill_in_ui"] == "https://arcane.example.test/projects/p7" and cb.seen == []


def page_client(settings, server):
    app = http_app(settings, server)
    inner = app.app if hasattr(app, "app") else app
    return inner.router.lifespan_context(inner), httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=PUBLIC)


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_secret_link_works_once_and_never_shows_up(setup, mode):
    server, fake, stream, settings = setup(public_url=PUBLIC)
    cb = Answers(("accept", None))
    r = await call(server, {"project": "app", "kind": "secrets"}, cb, mode)
    assert r["ok"] and r["pending"] and r["keys"] == ["DB_PASSWORD", "API_TOKEN"]
    (asked,) = cb.seen
    assert isinstance(asked, t.ElicitRequestURLParams) and asked.url.startswith(PUBLIC + ENTRY_PATH)
    secret_path = urlsplit(asked.url).path
    assert secret_path not in seen_text(r, stream, settings)

    lifespan, client = page_client(settings, server)
    async with lifespan, client:
        g = await client.get(secret_path)  # bearer mode: the path token is the credential
        assert g.status_code == 200 and 'type=password' in g.text and "DB_PASSWORD" in g.text
        for header in ("content-security-policy", "cache-control", "referrer-policy", "x-frame-options"):
            assert header in g.headers
        assert g.headers["cache-control"] == "no-store"
        form = {"DB_PASSWORD": SECRET, "API_TOKEN": "", "TZ": "smuggled"}
        bad = await client.post(secret_path, data=form, headers={"Origin": "https://evil.test"})
        assert bad.status_code == 403
        p = await client.post(secret_path, data=form, headers={"Origin": PUBLIC})
        assert p.status_code == 200 and "DB_PASSWORD" in p.text and SECRET not in p.text
        again = await client.post(secret_path, data=form, headers={"Origin": PUBLIC})
        assert again.status_code == 410
        assert (await client.get(secret_path)).status_code == 410

    assert env_of(fake)["DB_PASSWORD"] == SECRET and env_of(fake)["TZ"] == "CHANGE_ME"
    assert env_of(fake)["API_TOKEN"] == "CHANGE_ME"  # left empty: unchanged
    r = await call(server, {"project": "app", "kind": "secrets"}, Answers(("decline", None)), mode)
    assert r["declined"] and r["fill_in_ui"]
    text = seen_text(r, stream, settings)
    assert SECRET not in text and secret_path not in text and API_KEY not in text


async def test_bad_secret_value_keeps_the_link_usable(setup):
    server, fake, stream, settings = setup(public_url=PUBLIC)
    cb = Answers(("accept", None))
    await call(server, {"project": "app", "kind": "secrets"}, cb)
    path = urlsplit(cb.seen[0].url).path
    lifespan, client = page_client(settings, server)
    async with lifespan, client:
        r = await client.post(path, data={"DB_PASSWORD": "line\nbreak"}, headers={"Origin": PUBLIC})
        assert r.status_code == 400 and "line\nbreak" not in r.text
        r = await client.post(path, data={"DB_PASSWORD": SECRET})  # no Origin header (curl, some browsers)
        assert r.status_code == 200
        r = await client.post(path, content=b"{}", headers={"Content-Type": "application/json"})
        assert r.status_code == 410


async def test_new_link_replaces_the_old_and_the_mcp_route_still_needs_the_token(setup):
    server, fake, stream, settings = setup(public_url=PUBLIC)
    first, second = Answers(("accept", None)), Answers(("accept", None))
    await call(server, {"project": "app", "kind": "secrets"}, first)
    await call(server, {"project": "app", "kind": "secrets"}, second)
    lifespan, client = page_client(settings, server)
    async with lifespan, client:
        assert (await client.get(urlsplit(first.seen[0].url).path)).status_code == 410
        assert (await client.get(urlsplit(second.seen[0].url).path)).status_code == 200
        assert (await client.get(ENTRY_PATH + "x" * 43)).status_code == 410
        assert (await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})).status_code == 401
        ok = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                               headers={"Authorization": f"Bearer {MCP_TOKEN}",
                                        "Accept": "application/json, text/event-stream"})
        assert ok.status_code != 401


def test_link_store_expiry_single_use_and_cap():
    now = [1000.0]
    store = LinkStore(ttl_s=600, max_active=2, clock=lambda: now[0])
    link, token = store.create("a", "0", ["X"], None)
    assert token not in repr(link) and store.peek(token) is link
    now[0] += 601
    assert store.peek(token) is None and store.consume(token) is None
    _, t1 = store.create("b", "0", ["X"], None)
    store.create("c", "0", ["X"], None)
    with pytest.raises(ValueError):
        store.create("d", "0", ["X"], None)
    assert store.consume(t1) is not None and store.consume(t1) is None


def test_helpers():
    assert check_value("K", "x" * 201, 200) and check_value("K", "ok", 200) is None
    assert check_value("K", "a'b$c", 200)
    assert same_origin(None, PUBLIC) and same_origin(PUBLIC, PUBLIC)
    assert not same_origin("null", PUBLIC) and not same_origin("https://evil.test", PUBLIC)
    assert not same_origin(PUBLIC, None)


async def test_secret_page_marks_names_that_already_hold_a_value(setup):
    # IMAGE_TAG is set (1.2); asking for it next to an unfilled secret must say a typed value replaces it.
    server, fake, stream, settings = setup(public_url=PUBLIC)
    cb = Answers(("accept", None))
    r = await call(server, {"project": "app", "kind": "secrets", "keys": ["DB_PASSWORD", "IMAGE_TAG"]}, cb)
    assert r["ok"] and r["present"] == ["IMAGE_TAG"] and "replaces the current one: IMAGE_TAG" in r["message"]
    assert "Already set" in cb.seen[0].message and "IMAGE_TAG" in cb.seen[0].message
    lifespan, client = page_client(settings, server)
    async with lifespan, client:
        g = await client.get(urlsplit(cb.seen[0].url).path)
    marked = g.text.split("IMAGE_TAG</label>", 1)[1].split("<input", 1)[0]
    assert "Already set" in marked and "aria-describedby" in g.text
    assert "Already set" not in g.text.split("DB_PASSWORD</label>", 1)[1].split("<input", 1)[0]
    assert "value=" not in g.text  # the current value itself is never put on the page


async def test_unfilled_secrets_are_not_marked(setup):
    server, fake, stream, settings = setup(public_url=PUBLIC)
    r = await call(server, {"project": "app", "kind": "secrets"}, Answers(("accept", None)))
    assert "present" not in r and "replaces" not in r["message"]


def write_mounts(tmp_path):
    """A fake /proc/self/mounts rooted at a real, symlink-free directory, so the tests don't depend on
    the host's own layout (on macOS /tmp is a symlink to /private/tmp, which resolve() follows)."""
    root = tmp_path.resolve() / "root"
    mounts = tmp_path / "mounts"
    mounts.write_text("overlay / overlay rw 0 0\n"
                      f"tmpfs {root}/tmp tmpfs rw,nosuid 0 0\n"
                      f"/dev/sdb1 {root}/data xfs rw 0 0\n"
                      f"/dev/sdb1 {root}/tmp/on\\040disk xfs rw 0 0\n")
    return root, str(mounts)


def test_filesystem_type_picks_the_longest_mount(tmp_path):
    root, mounts = write_mounts(tmp_path)
    assert filesystem_type(root / "tmp/arcane-cli-mcp", mounts) == "tmpfs"
    assert filesystem_type(root / "data/state", mounts) == "xfs"
    assert filesystem_type(root / "tmp/on disk/x", mounts) == "xfs"
    assert filesystem_type(root / "tmpfoo", mounts) == "overlay"
    assert filesystem_type(root / "x", str(tmp_path / "missing")) is None


def test_filesystem_type_follows_symlinks(tmp_path):
    root, mounts = write_mounts(tmp_path)
    (root / "tmp").mkdir(parents=True)
    link = tmp_path / "state-link"
    link.symlink_to(root / "tmp")
    assert filesystem_type(link / "arcane-cli-mcp", mounts) == "tmpfs"


def test_warns_only_when_the_state_dir_is_on_disk(tmp_path, caplog):
    root, mounts = write_mounts(tmp_path)
    on_tmpfs = make_settings(tmp_path, state_dir=root / "tmp/arcane-cli-mcp")
    on_disk = make_settings(tmp_path, state_dir=root / "data/state")
    assert warn_if_state_on_disk(on_tmpfs, mounts) is False
    assert warn_if_state_on_disk(on_disk, mounts) is True
    assert "not tmpfs" in caplog.text and API_KEY not in caplog.text
    assert warn_if_state_on_disk(on_disk, str(tmp_path / "missing")) is False


async def test_project_create_points_to_env_fill(setup):
    server, fake, stream, settings = setup()
    compose = "services:\n  a:\n    image: x\n    environment:\n      TZ: ${TZ}\n      PW: ${DB_PASSWORD}\n"
    async with Client(server) as c:
        r = (await c.call_tool("arcane_project_create", {"project": "newapp", "compose": compose,
                                                         "confirm": True})).structured_content
    assert r["ok"] and "arcane_env_fill" in r["message"]
    assert 'kind="settings" for TZ' in r["message"] and 'kind="secrets" for DB_PASSWORD' in r["message"]


def test_page_referrer_policy_keeps_origin_header():
    # Browsers send `Origin: null` on a form POST from a no-referrer page, which same_origin() rightly
    # refuses; the page must use a policy that still sends its real Origin.
    from arcane_mcp.envfill import PAGE_HEADERS, page
    assert PAGE_HEADERS["Referrer-Policy"] == "same-origin"
    assert "no-referrer" not in page("t", "<p>x</p>")


async def test_dual_mode_bearer_callers_get_no_secret_link(setup):
    """In dual mode /env-entry/ pages need the Access login, so a link bound to token:<label> could never be
    opened: a bearer caller is pointed to the Arcane UI instead, and an Access caller still gets the page."""
    from arcane_mcp.access import AccessVerifier

    from .test_access import AUD, JWK, TEAM, FakeJwks, token
    from .test_server import mcp_client, serving

    server, _, stream, settings = setup(public_url=PUBLIC, access_team_domain=TEAM, access_aud=AUD,
                                        auth_token_with_access=True, auth_token_user="hermes")
    app = http_app(settings, server, verifier=AccessVerifier(TEAM, AUD, fetch_jwks=FakeJwks(JWK)))
    bearer_cb, access_cb = Answers(("accept", None)), Answers(("accept", None))
    async with serving(app):
        async with mcp_client(app, {"Authorization": f"Bearer {MCP_TOKEN}"}, elicitation_callback=bearer_cb) as c:
            r = (await c.call_tool("arcane_env_fill", {"project": "app", "kind": "secrets"})).structured_content
        async with mcp_client(app, {"Cf-Access-Jwt-Assertion": token()}, elicitation_callback=access_cb) as c:
            a = (await c.call_tool("arcane_env_fill", {"project": "app", "kind": "secrets"})).structured_content
    assert bearer_cb.seen == [] and r["ok"] is False and r["needs_user"] is True and r["fill_in_ui"]
    (asked,) = access_cb.seen
    assert isinstance(asked, t.ElicitRequestURLParams) and a.get("pending")
