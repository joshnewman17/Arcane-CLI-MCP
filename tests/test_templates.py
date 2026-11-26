"""arcane_template_read / _save / _deploy: templates without local files, secrets or host-level settings."""

import io
import json
from types import SimpleNamespace

import httpx
import pytest

from arcane_mcp import cli as cli_mod
from arcane_mcp import compact, policy
from arcane_mcp.api import ApiClient
from arcane_mcp.audit import REDACTED, AuditLog, Redactor
from arcane_mcp.cli import CliRunner
from arcane_mcp.compose_edit import PLACEHOLDER, ComposeEditor
from arcane_mcp.templates import TemplateManager, default_values, images

from .conftest import make_settings

REGISTRY = {"id": "reg1", "name": "Arcane Community Templates", "url": "https://registry.example/registry.json",
            "enabled": True}
REMOTE_ID = "remote:reg1:actual"
REMOTE = {"id": REMOTE_ID, "name": "Actual", "description": "Budgeting server.", "content": "", "isCustom": False,
          "isRemote": True, "registryId": "reg1", "registry": REGISTRY,
          "metadata": {"version": "1.0.0", "author": "someone", "tags": ["finance"],
                       "documentationUrl": "https://example.org/actual"}}
CUSTOM_ID = "6f1c0d6e-1111-2222-3333-444455556666"
CUSTOM = {"id": CUSTOM_ID, "name": "My Kuma", "description": "Kuma with my defaults", "content": "x",
          "isCustom": True, "isRemote": False}
KIOSK = {"id": "k1", "name": "Actual Kiosk", "description": "", "content": "", "isCustom": True, "isRemote": False}

REMOTE_COMPOSE = (
    "services:\n  actual:\n    image: docker.io/actualbudget/actual-server:latest\n    ports:\n"
    "      - \"${APP_PORT:-5006}:5006\"\n    environment:\n      DB_PASSWORD: ${DB_PASSWORD}\n"
    "      TZ: ${TZ}\n    volumes:\n      - ${BASE_PATH}/data:/data\n"
)
REMOTE_ENV_VARS = [
    {"key": "APP_PORT", "value": "5006"},
    {"key": "BASE_PATH", "value": "/data/compose/actual"},
    {"key": "DB_PASSWORD", "value": "hunter2-template-secret"},
    {"key": "TZ", "value": "UTC"},
    {"key": "EXTRA", "value": "ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
]
CUSTOM_COMPOSE = "services:\n  kuma:\n    image: louislam/uptime-kuma:2\n    ports:\n      - \"${PORT:-3001}:3001\"\n"
NEW_COMPOSE = "services:\n  kuma:\n    image: louislam/uptime-kuma:2.1\n    ports:\n      - \"${PORT:-3001}:3001\"\n"
PRIVILEGED = "services:\n  bad:\n    image: alpine\n    privileged: true\n"


class FakeCli:
    """subprocess.run stand-in for the templates commands and `projects get/create`."""

    def __init__(self, templates=(REMOTE, CUSTOM, KIOSK), contents=None, fail_write=False, existing=()):
        self.templates = list(templates)
        self.contents = contents or {
            REMOTE_ID: {"template": REMOTE, "content": REMOTE_COMPOSE, "envContent": "DB_PASSWORD=hunter2",
                        "services": ["actual"], "envVariables": REMOTE_ENV_VARS, "isFolderTemplate": False},
            CUSTOM_ID: {"template": CUSTOM, "content": CUSTOM_COMPOSE, "envContent": "PORT=3002\n",
                        "services": ["kuma"], "envVariables": [{"key": "PORT", "value": "3002"}]},
        }
        self.fail_write = fail_write
        self.existing = existing
        self.calls = []
        self.files = {}

    @staticmethod
    def ok(data):
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps(data))

    def _read_files(self, args):
        for flag in ("--file", "-f", "--env-file"):
            if flag in args:
                path = args[args.index(flag) + 1]
                with open(path) as fh:
                    self.files["--file" if flag == "-f" else flag] = (path, fh.read())

    def __call__(self, argv, **kw):
        args = argv[4:]
        self.calls.append(args)
        if args[:2] == ["templates", "list"]:
            return self.ok({"success": True, "data": self.templates})
        if args[:2] == ["templates", "get"]:
            ref = args[2]
            for t in self.templates:  # like the CLI: id, exact name, then partial name
                if ref in (t["id"], t["name"]):
                    return self.ok(t)
            for t in self.templates:
                if ref.lower() in t["name"].lower():
                    return self.ok(t)
            return SimpleNamespace(returncode=1, stdout="", stderr="Error\ntemplate not found")
        if args[:2] == ["templates", "content"]:
            return self.ok(self.contents[args[2]])
        if args[:2] in (["templates", "create"], ["templates", "update"]):
            self._read_files(args)
            if self.fail_write:
                return SimpleNamespace(returncode=1, stdout="", stderr="Error\nfailed to create template: boom")
            return self.ok({"success": True, "data": {"id": "new-tpl" if args[1] == "create" else args[2],
                                                      "name": "x"}})
        if args[:2] == ["environments", "list"]:
            return self.ok({"data": [{"id": "0", "name": "local"}]})
        if args[:2] == ["projects", "get"]:
            if args[2] in self.existing:
                return self.ok({"data": {"id": "p1", "name": args[2]}})
            return SimpleNamespace(returncode=1, stdout="", stderr="Error\nproject not found")
        if args[:2] == ["projects", "create"]:
            self._read_files(args)
            name = args[args.index("--name") + 1]
            return self.ok({"data": {"id": "new-id", "name": name, "serviceCount": 1, "status": "stopped"}})
        raise AssertionError(f"unexpected command {args}")


@pytest.fixture
def setup(tmp_path, monkeypatch):
    def build(readonly=False, **fake_kw):
        settings = make_settings(tmp_path, readonly=readonly)
        settings.state_dir.mkdir(parents=True, exist_ok=True)
        stream = io.StringIO()
        red = Redactor(settings.secrets())
        audit = AuditLog(settings.audit_log_path, red, stream)
        runner = CliRunner(settings, red, audit)
        api = ApiClient(settings, red, audit, transport=httpx.MockTransport(lambda r: httpx.Response(404)))
        fake = FakeCli(**fake_kw)
        monkeypatch.setattr(cli_mod.subprocess, "run", fake)
        return TemplateManager(runner, ComposeEditor(runner, api, red, audit), red, audit), fake, stream, settings
    return build


def writes(fake):
    return [c for c in fake.calls if c[:2] in (["templates", "create"], ["templates", "update"], ["projects", "create"])]


# -- read ------------------------------------------------------------------------------------------

def test_list_is_compact_and_searchable(setup):
    tm, fake, _, _ = setup()
    r = tm.read()
    assert r["ok"] and r["count"] == 3
    assert r["templates"][0] == {"id": REMOTE_ID, "name": "Actual", "description": "Budgeting server.",
                                 "source": "Arcane Community Templates", "tags": ["finance"]}
    assert r["templates"][1]["source"] == "custom"
    assert ["templates", "list", "--all", "--env", "0", "--json"] == fake.calls[0]
    assert [t["name"] for t in tm.read(search="FINANCE")["templates"]] == ["Actual"]
    assert tm.read(search="kuma")["count"] == 1


def test_read_hides_secret_values_and_flags_remote(setup):
    tm, _, stream, _ = setup()
    r = tm.read(REMOTE_ID)
    assert r["ok"] and r["template"]["source"] == "Arcane Community Templates" and r["template"]["editable"] is False
    assert r["images"] == {"actual": "docker.io/actualbudget/actual-server:latest"}
    env = {e["name"]: e["value"] for e in r["env"]}
    assert env["APP_PORT"] == "5006" and env["DB_PASSWORD"] == REDACTED
    assert "ghp_" not in env["EXTRA"]
    assert "third-party" in r["note"] and "risks" not in r
    blob = json.dumps(r) + stream.getvalue()
    assert "hunter2" not in blob and "ghp_abcdef" not in blob


def test_read_by_exact_name_case_insensitive(setup):
    tm, _, _, _ = setup()
    assert tm.read("my kuma")["template"]["id"] == CUSTOM_ID


def test_partial_name_match_is_not_used(setup):
    tm, fake, _, _ = setup()
    r = tm.read("Kiosk")
    assert r["ok"] is False and "Actual Kiosk" in r["error"] and "exactly" in r["error"]
    assert not any(c[:2] == ["templates", "content"] for c in fake.calls)


def test_read_reports_host_risks(setup):
    contents = {REMOTE_ID: {"template": REMOTE, "content": PRIVILEGED, "envContent": "", "envVariables": []}}
    tm, _, _, _ = setup(contents=contents)
    r = tm.read(REMOTE_ID)
    assert r["risks"] and "refuse" in r["note"]


@pytest.mark.parametrize("ref", ["", "-f", "a\nb", "x" * 400])
def test_bad_template_refs_rejected_without_calls(setup, ref):
    tm, fake, _, _ = setup()
    assert tm.read(ref)["ok"] is False and fake.calls == []


# -- deploy ----------------------------------------------------------------------------------------

def test_deploy_preview_copies_only_non_secret_defaults(setup):
    tm, fake, stream, _ = setup()
    r = tm.deploy("Actual", "actual", "0")
    assert r["needs_confirmation"] is True and r["ok"] is False and not writes(fake)
    assert r["images"] == {"actual": "docker.io/actualbudget/actual-server:latest"}
    assert r["template"]["name"] == "Actual" and "third-party" in r["message"]
    env = r["env_file"]
    assert "APP_PORT=5006" in env and "BASE_PATH=/data/compose/actual" in env and "TZ=UTC" in env
    assert f"DB_PASSWORD={PLACEHOLDER}" in env and f"EXTRA={PLACEHOLDER}" in env
    assert set(r["placeholders"]) == {"DB_PASSWORD", "EXTRA"}
    blob = json.dumps(r) + stream.getvalue()
    assert "hunter2" not in blob and "ghp_abcdef" not in blob


def test_confirmed_deploy_creates_project_with_overrides(setup):
    tm, fake, stream, settings = setup()
    r = tm.deploy(REMOTE_ID, "actual", "0", env_values={"TZ": "America/Chicago"}, confirm=True)
    assert r["ok"] is True and "NOT deployed" in r["message"]
    create = writes(fake)[0]
    assert create[:2] == ["projects", "create"] and create[create.index("--name") + 1] == "actual"
    assert fake.files["--file"][1] == REMOTE_COMPOSE
    env = fake.files["--env-file"][1]
    assert "TZ=America/Chicago" in env and f"DB_PASSWORD={PLACEHOLDER}" in env and "hunter2" not in env
    assert fake.files["--file"][0].startswith(str(settings.state_dir))
    assert not list(settings.state_dir.glob("compose-*"))
    entry = [json.loads(line) for line in stream.getvalue().splitlines()][-1]
    assert entry["tool"] == "arcane_template_deploy" and entry["template"] == REMOTE_ID and entry["outcome"] == "ok"


def test_deploy_refuses_secret_env_values(setup):
    tm, fake, _, _ = setup()
    r = tm.deploy(REMOTE_ID, "actual", "0", env_values={"DB_PASSWORD": "x"}, confirm=True)
    assert r["ok"] is False and "secret" in r["error"] and not writes(fake)


def test_deploy_refuses_existing_project_and_host_settings(setup):
    tm, fake, _, _ = setup(existing=("actual",))
    assert "already exists" in tm.deploy(REMOTE_ID, "actual", "0", confirm=True)["error"]
    contents = {REMOTE_ID: {"template": REMOTE, "content": PRIVILEGED, "envContent": "", "envVariables": []}}
    tm, fake, _, _ = setup(contents=contents)
    r = tm.deploy(REMOTE_ID, "bad", "0", confirm=True)
    assert r["blocked"] is True and r["risks"] and not writes(fake)


def test_deploy_blocked_in_readonly(setup):
    tm, fake, _, _ = setup(readonly=True)
    assert tm.deploy(REMOTE_ID, "actual", "0", confirm=True)["blocked"] is True and fake.calls == []


def test_deploy_empty_template(setup):
    contents = {REMOTE_ID: {"template": REMOTE, "content": "", "envContent": "", "envVariables": []}}
    tm, fake, _, _ = setup(contents=contents)
    r = tm.deploy(REMOTE_ID, "actual", "0")
    assert r["ok"] is False and "no compose content" in r["error"]


# -- save ------------------------------------------------------------------------------------------

def test_create_template_preview_then_confirm(setup):
    tm, fake, stream, settings = setup()
    r = tm.save(CUSTOM_COMPOSE, name="Kuma 2", description="Mine", env_values={"TZ": "America/Chicago"})
    assert r["needs_confirmation"] is True and not writes(fake)
    assert r["images"] == {"kuma": "louislam/uptime-kuma:2"} and "PORT=3001" in r["env_file"]
    r = tm.save(CUSTOM_COMPOSE, name="Kuma 2", description="Mine", env_values={"TZ": "America/Chicago"},
                confirm=True)
    assert r["ok"] is True and r["template_id"] == "new-tpl" and "arcane_template_deploy" in r["message"]
    create = writes(fake)[0]
    assert "--name=Kuma 2" in create and "--description=Mine" in create and create[-1] == "--yes"
    assert fake.files["--file"][1] == CUSTOM_COMPOSE and "TZ=America/Chicago" in fake.files["--env-file"][1]
    assert fake.files["--file"][0].startswith(str(settings.state_dir))
    assert not list(settings.state_dir.glob("template-*"))
    entry = [json.loads(line) for line in stream.getvalue().splitlines()][-1]
    assert entry["tool"] == "arcane_template_save" and entry["action"] == "create" and entry["outcome"] == "ok"


def test_create_refuses_duplicate_name(setup):
    tm, fake, _, _ = setup()
    r = tm.save(CUSTOM_COMPOSE, name="my kuma", confirm=True)
    assert r["ok"] is False and "already exists" in r["error"] and CUSTOM_ID in r["error"] and not writes(fake)


def test_create_needs_a_name(setup):
    tm, fake, _, _ = setup()
    assert "name" in tm.save(CUSTOM_COMPOSE, confirm=True)["error"] and fake.calls == []


def test_update_custom_template_shows_diff_and_keeps_defaults(setup):
    tm, fake, _, _ = setup()
    r = tm.save(NEW_COMPOSE, template="My Kuma")
    assert r["needs_confirmation"] and "+    image: louislam/uptime-kuma:2.1" in r["diff"]
    assert "PORT=3002" in r["env_file"]  # the template's current default, not the compose one
    r = tm.save(NEW_COMPOSE, template="My Kuma", confirm=True)
    assert r["ok"] is True
    update = writes(fake)[0]
    assert update[:3] == ["templates", "update", CUSTOM_ID] and not any(a.startswith("--name") for a in update)
    assert fake.files["--file"][1] == NEW_COMPOSE


def test_update_can_rename(setup):
    tm, fake, _, _ = setup()
    tm.save(NEW_COMPOSE, template=CUSTOM_ID, name="Kuma v2", confirm=True)
    assert "--name=Kuma v2" in writes(fake)[0]


def test_remote_templates_cannot_be_edited(setup):
    tm, fake, _, _ = setup()
    r = tm.save(CUSTOM_COMPOSE, template=REMOTE_ID, confirm=True)
    assert r["ok"] is False and "copy" in r["error"] and not writes(fake)


def test_save_refuses_secrets_host_settings_and_redacted(setup):
    tm, fake, _, _ = setup()
    assert "secret" in tm.save(CUSTOM_COMPOSE, name="n", env_values={"API_TOKEN": "x"}, confirm=True)["error"]
    assert tm.save(PRIVILEGED, name="n", confirm=True)["blocked"] is True
    assert "REDACTED" in tm.save(CUSTOM_COMPOSE.replace("louislam/uptime-kuma:2", REDACTED), name="n",
                                 confirm=True)["error"]
    assert not writes(fake)


@pytest.mark.parametrize("kw", [{"name": "-f"}, {"name": "a\nb"}, {"name": "x" * 101},
                                {"name": "ok", "description": "line\nbreak"}])
def test_save_validates_name_and_description(setup, kw):
    tm, fake, _, _ = setup()
    assert tm.save(CUSTOM_COMPOSE, confirm=True, **kw)["ok"] is False and fake.calls == []


def test_save_blocked_in_readonly(setup):
    tm, fake, _, _ = setup(readonly=True)
    assert tm.save(CUSTOM_COMPOSE, name="n", confirm=True)["blocked"] is True and fake.calls == []


def test_failed_save_reported_and_temp_files_removed(setup):
    tm, fake, _, settings = setup(fail_write=True)
    r = tm.save(CUSTOM_COMPOSE, name="n", confirm=True)
    assert r["ok"] is False and "boom" in r["error"] and "message" not in r
    assert not list(settings.state_dir.glob("template-*"))


# -- helpers, policy, redaction --------------------------------------------------------------------

def test_default_values_filters():
    red = Redactor([])
    values, withheld = default_values(REMOTE_ENV_VARS + [{"key": "EMPTY_TOKEN", "value": ""},
                                                         {"key": "LONG", "value": "x" * 500},
                                                         {"key": "bad key", "value": "v"}], red)
    assert values == {"APP_PORT": "5006", "BASE_PATH": "/data/compose/actual", "TZ": "UTC"}
    assert withheld == ["DB_PASSWORD", "EXTRA"]


def test_images_helper():
    assert images("services:\n  a:\n    build: .\n  b:\n    image: x:1\n") == {"a": "(build)", "b": "x:1"}
    assert images("not: [yaml") == {}


def test_arcane_run_points_template_writes_to_the_tool(setup):
    tm, fake, _, _ = setup()
    for args in (["templates", "create", "--name", "x", "--file", "/etc/passwd"],
                 ["templates", "update", CUSTOM_ID, "--file", "/tmp/arcane-cli-mcp/arcanecli.yml"]):
        r = tm.runner.run(args)
        assert r["ok"] is False and "arcane_template_save" in r["error"]
    r = tm.runner.run(["templates", "default", "save", "--file", "x.yaml"])
    assert r["ok"] is False and "Arcane UI" in r["error"]
    assert fake.calls == []


@pytest.mark.parametrize("args,reason", [
    (["templates", "delete", "x"], "keep their own compose file"),
    (["templates", "update", "x", "--name", "y"], "every environment"),
    (["templates", "fetch", "--url", "https://example.org/r.json"], "download"),
    (["templates", "registries", "update", "r", "--enabled=false"], "third-party"),
    (["templates", "registries", "delete", "r"], "Removes a template registry"),
])
def test_template_writes_ask_first(args, reason):
    d = policy.evaluate(args, confirm=False, readonly=False)
    assert d.decision is policy.Decision.NEEDS_CONFIRM and reason in d.reason


@pytest.mark.parametrize("args", [["templates", "list"], ["templates", "content", "x"], ["templates", "get", "x"],
                                  ["templates", "registries"], ["templates", "default"]])
def test_template_reads_allowed_in_readonly(args):
    assert policy.evaluate(args, confirm=False, readonly=True).decision is policy.Decision.ALLOW


def test_templates_list_is_compacted():
    out, changed = compact.compact(("templates", "list"), {"data": [REMOTE], "pagination": {"totalItems": 1}})
    assert changed and out["data"] == [compact.template(REMOTE)] and "registry" not in out["data"][0]


def test_redactor_hides_secret_key_value_pairs():
    red = Redactor([])
    data = red.obj({"envVariables": [{"key": "DB_PASSWORD", "value": "hunter2"}, {"key": "TZ", "value": "UTC"}],
                    "variables": [{"id": "1", "key": "SOMETHING", "value": "plain", "isSecret": True},
                                  {"name": "api_key", "value": "abc"}]})
    assert data["envVariables"] == [{"key": "DB_PASSWORD", "value": REDACTED}, {"key": "TZ", "value": "UTC"}]
    assert data["variables"][0]["value"] == REDACTED and data["variables"][1]["value"] == REDACTED
