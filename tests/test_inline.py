"""arcane_container_edit / _create, arcane_project_file, arcane_image_build: content that arcane-cli only
reads from a local file, written to private temp files after the same checks as compose edits."""

import copy
import io
import json
import os
import stat
from types import SimpleNamespace

import httpx
import pytest

from arcane_mcp import cli as cli_mod
from arcane_mcp import policy
from arcane_mcp.api import ApiClient
from arcane_mcp.audit import REDACTED, AuditLog, Redactor
from arcane_mcp.cli import CliRunner
from arcane_mcp.compose_edit import PLACEHOLDER, ComposeEditor
from arcane_mcp.inline import InlineTools

from .conftest import make_settings

DB_PASS = "s3cr3t-db-password-value"
KUMA = {
    "id": "abc123", "name": "kuma", "image": "louislam/uptime-kuma:1", "user": "", "workingDir": "/app",
    "command": ["node", "server/server.js"], "entrypoint": None, "hostname": "kuma",
    "environment": ["TZ=UTC", f"db_password={DB_PASS}", "PATH=/usr/bin"],
    "labels": {"app": "kuma"},
    "hostConfig": {"binds": ["kuma-data:/app/data"], "restartPolicy": {"name": "no"}, "privileged": False,
                   "capAdd": None, "networkMode": "bridge", "memory": 0},
    "isCompose": False, "editDisabled": False, "running": True,
}
COMPOSE_CONTAINER = {**KUMA, "name": "immich-server", "isCompose": True, "composeProject": "immich"}
RISKY = {**KUMA, "name": "agent", "hostConfig": {**KUMA["hostConfig"],
                                                 "binds": ["/var/run/docker.sock:/var/run/docker.sock"]}}
WORKSPACE = {"fileTreeRevision": "r1", "files": [
    {"name": "compose.yaml", "path": "/app/data/projects/immich/compose.yaml", "relativePath": "compose.yaml",
     "size": 300, "isDirectory": False, "editable": True},
    {"name": ".env", "path": "/app/data/projects/immich/.env", "relativePath": ".env", "size": 40,
     "isDirectory": False, "editable": True},
    {"name": "hwaccel.yml", "path": "/app/data/projects/immich/hwaccel.yml", "relativePath": "hwaccel.yml",
     "size": 60, "isDirectory": False, "editable": True},
    {"name": "logo.png", "path": "/app/data/projects/immich/logo.png", "relativePath": "logo.png", "size": 9,
     "isDirectory": False, "editable": False, "readOnlyReason": "binary"},
]}
HWACCEL = "services:\n  hw:\n    devices:\n      - /dev/dri:/dev/dri\n"
PROJECT_ENV = f"DB_PASSWORD={DB_PASS}\nUPLOAD=/srv/photos\n"


class FakeCli:
    def __init__(self, containers=(KUMA, COMPOSE_CONTAINER, RISKY), fail_write=False):
        self.containers = {c["name"]: copy.deepcopy(c) for c in containers}
        self.fail_write = fail_write
        self.calls = []
        self.files = {}

    @staticmethod
    def ok(data):
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps(data))

    @staticmethod
    def err(msg):
        return SimpleNamespace(returncode=1, stdout="", stderr=f"Error\n{msg}")

    def _read(self, args, flag):
        path = args[args.index(flag) + 1]
        mode = stat.S_IMODE(os.stat(path).st_mode)
        dmode = stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode)
        with open(path) as fh:
            self.files[args[0] + " " + args[1]] = {"path": path, "name": os.path.basename(path),
                                                   "content": fh.read(), "mode": mode, "dir_mode": dmode}

    def __call__(self, argv, **kw):
        args = argv[4:]
        self.calls.append(args)
        if args[:2] == ["environments", "list"]:
            return self.ok({"data": [{"id": "0", "name": "local"}]})
        if args[:2] == ["containers", "edit"]:
            if args[2] not in self.containers:
                return self.err("container not found")
            if "--file" in args:
                self._read(args, "--file")
                return self.err("boom") if self.fail_write else self.ok({"data": {"id": "new-id"}})
            return self.ok({"success": True, "data": self.containers[args[2]]})
        if args[:2] == ["containers", "get"]:
            if args[2] in self.containers:
                return self.ok({"data": {"id": "abc", "names": ["/" + args[2]]}})
            return self.err("container not found")
        if args[:2] == ["containers", "create"]:
            self._read(args, "--file")
            return self.err("boom") if self.fail_write else self.ok({"data": {"id": "c-new", "name": "x"}})
        if args[:2] == ["projects", "get"]:
            if args[2] == "immich":
                return self.ok({"data": {"id": "p1", "name": "immich", "path": "/app/data/projects/immich",
                                         "composeFileName": "compose.yaml"}})
            return self.err("project not found")
        if args[:3] == ["projects", "workspace", "cat"]:
            if args[4] == "hwaccel.yml":
                return self.ok({"data": {"relativePath": "hwaccel.yml", "content": HWACCEL, "editable": True}})
            raise AssertionError(f"unexpected cat {args}")
        if args[:3] == ["projects", "workspace", "update"]:
            self._read(args, "--file")
            return self.err("boom") if self.fail_write else self.ok({"data": {"ok": True}})
        if args[:2] == ["images", "build"]:
            self._read(args, "--dockerfile-inline")
            return self.err("build failed: no such base image") if self.fail_write else self.ok(
                [{"status": "step 1/2"}, {"status": "done", "id": "sha256:feed"}])
        raise AssertionError(f"unexpected command {args}")


def api_handler(request: httpx.Request) -> httpx.Response:
    if request.url.path.endswith("/projects/p1/workspace"):
        return httpx.Response(200, json={"success": True, "data": WORKSPACE})
    if request.url.path.endswith("/projects/p1/compose"):
        return httpx.Response(200, json={"success": True, "data": {"envContent": PROJECT_ENV}})
    return httpx.Response(404)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    def build(readonly=False, **fake_kw):
        settings = make_settings(tmp_path, readonly=readonly, self_containers=["arcane-cli-mcp"])
        settings.state_dir.mkdir(parents=True, exist_ok=True)
        stream = io.StringIO()
        red = Redactor(settings.secrets())
        audit = AuditLog(settings.audit_log_path, red, stream)
        runner = CliRunner(settings, red, audit)
        api = ApiClient(settings, red, audit, transport=httpx.MockTransport(api_handler))
        fake = FakeCli(**fake_kw)
        monkeypatch.setattr(cli_mod.subprocess, "run", fake)
        tools = InlineTools(runner, api, ComposeEditor(runner, api, red, audit), red, audit)
        return tools, fake, stream, settings
    return build


def writes(fake):
    return [c for c in fake.calls if "--file" in c or "--dockerfile-inline" in c]


def no_leftovers(settings):
    return [p for p in settings.state_dir.iterdir() if p.is_dir() and p.name.startswith(
        ("container-", "workspace-", "build-"))] == []


# -- containers edit --------------------------------------------------------------------------

def test_edit_read_hides_credentials(setup):
    t, fake, stream, _ = setup()
    r = t.container_edit("kuma")
    assert r["ok"] and r["config"]["image"] == "louislam/uptime-kuma:1"
    assert f"db_password={REDACTED}" in r["config"]["environment"] and "TZ=UTC" in r["config"]["environment"]
    assert DB_PASS not in json.dumps(r) + stream.getvalue()
    assert writes(fake) == []


def test_edit_preview_then_apply(setup):
    t, fake, stream, settings = setup()
    args = dict(changes={"image": "louislam/uptime-kuma:2", "hostConfig": {"restartPolicy": {"name": "always"}}},
                env_set={"TZ": "America/Chicago"}, env_unset=["PATH"])
    r = t.container_edit("kuma", **args)
    assert r["needs_confirmation"] and "recreates" in r["message"]
    assert '+  "image": "louislam/uptime-kuma:2"' in r["diff"] and "America/Chicago" in r["diff"]
    assert DB_PASS not in r["diff"] and writes(fake) == []

    r = t.container_edit("kuma", **args, confirm=True)
    assert r["ok"] and "recreated" in r["message"]
    sent = fake.files["containers edit"]
    assert sent["mode"] == 0o600 and sent["dir_mode"] == 0o700 and no_leftovers(settings)
    payload = json.loads(sent["content"])
    # The hidden credential is passed back unchanged (server-side); PATH removed, TZ replaced.
    assert payload["environment"] == [f"db_password={DB_PASS}", "TZ=America/Chicago"]
    assert payload["hostConfig"] == {"restartPolicy": {"name": "always"}} and payload["image"].endswith(":2")
    assert "--yes" in writes(fake)[0]
    assert DB_PASS not in json.dumps(r) + stream.getvalue()
    assert '"tool":"arcane_container_edit"' in stream.getvalue()


def test_edit_without_env_changes_sends_no_environment(setup):
    t, fake, _, _ = setup()
    assert t.container_edit("kuma", changes={"labels": {"app": "kuma", "tier": "web"}}, confirm=True)["ok"]
    assert "environment" not in json.loads(fake.files["containers edit"]["content"])


@pytest.mark.parametrize("changes, msg", [
    ({"devices": ["/dev/dri"]}, "devices"),
    ({"hostConfig": {"shmSize": 1}}, "hostConfig.shmSize"),
    ({"environment": ["A=1"]}, "environment"),
    ({"credentials": {"password": "x"}}, "Settings > Registries"),
    ({"labels": {"x": REDACTED}}, "hidden value"),
    ({"image": 5}, "must be a string"),
])
def test_edit_refuses_bad_changes(setup, changes, msg):
    t, fake, _, _ = setup()
    r = t.container_edit("kuma", changes=changes, confirm=True)
    assert r["ok"] is False and msg in r["error"] and writes(fake) == []


def test_edit_refuses_credentials_in_env_set(setup):
    t, fake, _, _ = setup()
    assert "credential" in t.container_edit("kuma", env_set={"API_TOKEN": "abc"}, confirm=True)["error"]
    assert "credential" in t.container_edit(
        "kuma", env_set={"NOTE": "ghp_abcdefghijklmnopqrstuvwxyz0123456789"}, confirm=True)["error"]
    assert t.container_edit("kuma", env_set={"API_TOKEN": PLACEHOLDER})["needs_confirmation"]
    assert writes(fake) == []


@pytest.mark.parametrize("host", [
    {"privileged": True},
    {"capAdd": ["SYS_ADMIN"]},
    {"binds": ["/var/run/docker.sock:/var/run/docker.sock"]},
    {"mounts": [{"type": "bind", "source": "/", "target": "/host"}]},
    {"mounts": [{"type": "npipe", "source": "x", "target": "/y"}]},
])
def test_edit_refuses_added_host_risks(setup, host):
    t, fake, _, _ = setup()
    r = t.container_edit("kuma", changes={"hostConfig": host}, confirm=True)
    assert r["blocked"] and r["risks"] and writes(fake) == []


def test_edit_risky_container_keeps_settings_but_not_what_runs(setup):
    t, fake, _, _ = setup()
    assert t.container_edit("agent", env_set={"TZ": "UTC2"})["needs_confirmation"]
    r = t.container_edit("agent", changes={"image": "evil/image:1"}, confirm=True)
    assert r["blocked"] and "changes image" in r["risks"][0]
    assert t.container_edit("agent", changes={"image": "louislam/uptime-kuma:2"})["needs_confirmation"]
    assert writes(fake) == []


def test_edit_refuses_compose_containers_and_self(setup):
    t, fake, _, _ = setup(containers=(KUMA, COMPOSE_CONTAINER, {**KUMA, "name": "arcane-cli-mcp"}))
    r = t.container_edit("immich-server", changes={"image": "x:1"})
    assert r["ok"] is False and "arcane_project_compose" in r["error"]
    assert "arcane_project_compose" in t.container_edit("immich-server")["note"]
    r = t.container_edit("arcane-cli-mcp", changes={"image": "x:1"}, confirm=True)
    assert r["self_target"] and writes(fake) == []


def test_edit_unchanged_and_errors(setup):
    t, fake, _, _ = setup(fail_write=True)
    assert t.container_edit("kuma", changes={"image": "louislam/uptime-kuma:1"})["unchanged"]
    assert "not found" in t.container_edit("nope")["error"]
    assert "name" in t.container_edit("bad name; rm")["error"]
    r = t.container_edit("kuma", changes={"image": "louislam/uptime-kuma:2"}, confirm=True)
    assert r["ok"] is False and "boom" in r["error"]


def test_edit_readonly(setup):
    t, fake, _, _ = setup(readonly=True)
    assert t.container_edit("kuma")["ok"]  # reading still works
    r = t.container_edit("kuma", changes={"image": "x:1"}, confirm=True)
    assert r["blocked"] and "read-only" in r["error"] and writes(fake) == []


# -- containers create ------------------------------------------------------------------------

SPEC = {"name": "whoami", "image": "traefik/whoami:v1.10", "ports": {"80/tcp": "8081"},
        "environment": ["TZ=UTC", f"ADMIN_PASSWORD={PLACEHOLDER}"],
        "hostConfig": {"restartPolicy": {"name": "unless-stopped"}, "readonlyRootfs": True, "capDrop": ["ALL"],
                       "mounts": [{"type": "tmpfs", "target": "/tmp"}]},
        "healthcheck": {"test": ["CMD", "/whoami", "--help"], "interval": 30000000000}}


def test_create_preview_then_apply(setup):
    t, fake, stream, settings = setup()
    r = t.container_create(copy.deepcopy(SPEC))
    assert r["needs_confirmation"] and r["placeholders"] == ["ADMIN_PASSWORD"] and "starts" in r["message"]
    assert r["spec"]["hostConfig"]["capDrop"] == ["ALL"] and writes(fake) == []
    r = t.container_create(copy.deepcopy(SPEC), confirm=True)
    assert r["ok"] and "started" in r["message"] and PLACEHOLDER in r["message"]
    sent = fake.files["containers create"]
    assert json.loads(sent["content"]) == SPEC and sent["mode"] == 0o600 and no_leftovers(settings)
    assert '"tool":"arcane_container_create"' in stream.getvalue()


@pytest.mark.parametrize("change, msg", [
    ({"devices": ["/dev/dri"]}, "devices"),
    ({"shmSize": 64}, "shm_size"),
    ({"credentials": {"username": "a"}}, "Registries"),
    ({"name": None}, "spec.name"),
    ({"image": ""}, "spec.image"),
    ({"environment": ["DB_PASSWORD=hunter2"]}, "credential"),
    ({"environment": ["NOTE=ghp_abcdefghijklmnopqrstuvwxyz0123456789"]}, "credential"),
    ({"environment": ["BAD LINE"]}, "KEY=VALUE"),
    ({"env": ["A=1"]}, "not both"),
    ({"name": "kuma"}, "already exists"),
])
def test_create_refusals(setup, change, msg):
    t, fake, _, _ = setup()
    r = t.container_create({**copy.deepcopy(SPEC), **change}, confirm=True)
    assert r["ok"] is False and msg in r["error"] and writes(fake) == []


@pytest.mark.parametrize("change", [
    {"privileged": True},
    {"hostConfig": {"privileged": True}},
    {"hostConfig": {"capAdd": ["ALL"]}},
    {"volumes": ["/var/run/docker.sock:/var/run/docker.sock"]},
    {"hostConfig": {"binds": ["/etc:/host-etc"]}},
    {"hostConfig": {"mounts": [{"type": "bind", "source": "/proc", "target": "/p"}]}},
])
def test_create_refuses_host_takeover(setup, change):
    t, fake, _, _ = setup()
    r = t.container_create({**copy.deepcopy(SPEC), **change}, confirm=True)
    assert r["blocked"] and r["risks"] and writes(fake) == []


def test_create_readonly_and_failure_cleanup(setup):
    t, fake, _, _ = setup(readonly=True)
    assert t.container_create(copy.deepcopy(SPEC), confirm=True)["blocked"] and fake.calls == []
    t, fake, _, settings = setup(fail_write=True)
    r = t.container_create(copy.deepcopy(SPEC), confirm=True)
    assert r["ok"] is False and "boom" in r["error"] and no_leftovers(settings)


# -- project files ------------------------------------------------------------------------------

def test_file_list_and_read(setup):
    t, fake, _, _ = setup()
    r = t.project_file("immich")
    assert r["ok"] and {f["relativePath"] for f in r["files"]} == {"compose.yaml", "hwaccel.yml", "logo.png"}
    r = t.project_file("immich", "hwaccel.yml")
    assert r["ok"] and r["content"] == HWACCEL and r["editable"] is True
    assert "env file" in t.project_file("immich", ".env")["error"]
    assert "not in the top folder" in t.project_file("immich", "missing.yml")["error"]
    assert writes(fake) == []


NEW_HW = "services:\n  hw:\n    devices:\n      - /dev/dri:/dev/dri\n    environment:\n      LIBVA: iHD\n"


def test_file_write_preview_then_apply(setup):
    t, fake, stream, settings = setup()
    r = t.project_file("immich", "hwaccel.yml", NEW_HW)
    assert r["needs_confirmation"] and "+      LIBVA: iHD" in r["diff"] and r["new_file"] is False
    assert "not redeployed" in r["message"] and writes(fake) == []
    r = t.project_file("immich", "hwaccel.yml", NEW_HW, confirm=True)
    assert r["ok"] and "redeploy" in r["message"]
    sent = fake.files["projects workspace"]
    assert sent["name"] == "hwaccel.yml" and sent["content"] == NEW_HW and sent["mode"] == 0o600
    assert no_leftovers(settings) and "--yes" in writes(fake)[0]
    assert DB_PASS not in json.dumps(r) + stream.getvalue()


def test_file_new_file_and_unchanged(setup):
    t, fake, _, _ = setup()
    r = t.project_file("immich", "nginx.conf", "server { listen 80; }\n")
    assert r["needs_confirmation"] and r["new_file"] is True
    assert t.project_file("immich", "hwaccel.yml", HWACCEL)["unchanged"]


@pytest.mark.parametrize("file, content, msg", [
    ("compose.yaml", "services: {}\n", "arcane_project_compose"),
    (".env", "A=1\n", "env file"),
    ("prod.env", "A=1\n", "env file"),
    ("conf/a.yml", "a: 1\n", "top folder"),
    ("../x", "a\n", "top folder"),
    ("logo.png", "x", "binary"),
    ("a.yml", "a: [1\n", "not valid YAML"),
    ("a.yml", f"token: {REDACTED}\n", "hidden value"),
    ("a.conf", "password=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n", "credentials"),
    ("a.conf", "x\x00y", "NUL"),
])
def test_file_refusals(setup, file, content, msg):
    t, fake, _, _ = setup()
    r = t.project_file("immich", file, content, confirm=True)
    assert r["ok"] is False and msg in r["error"] and writes(fake) == []


def test_file_compose_include_checked_for_host_risks(setup):
    t, fake, _, _ = setup()
    bad = "services:\n  hw:\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
    r = t.project_file("immich", "hwaccel.yml", bad, confirm=True)
    assert r["blocked"] and any("docker.sock" in x for x in r["risks"]) and writes(fake) == []
    # A risk the file already had (none here) or a non-compose YAML is fine.
    assert t.project_file("immich", "settings.yaml", "volumes: [/var/run/docker.sock]\n")["needs_confirmation"]


def test_file_readonly_and_unknown_project(setup):
    t, fake, _, _ = setup(readonly=True)
    assert t.project_file("immich")["ok"]
    assert t.project_file("immich", "a.yml", "a: 1\n", confirm=True)["blocked"]
    t, _, _, _ = setup()
    assert "not found" in t.project_file("nope")["error"]


# -- images build ---------------------------------------------------------------------------------

DOCKERFILE = "FROM alpine:3.22\nRUN apk add --no-cache curl jq\nCOPY hwaccel.yml /etc/hw.yml\n"


def test_build_preview_then_apply_with_project_context(setup):
    t, fake, stream, settings = setup()
    r = t.image_build(DOCKERFILE, ["toolbox:1"], project="immich", build_args={"VERSION": "1"})
    assert r["needs_confirmation"] and r["base_images"] == ["alpine:3.22"] and r["context"] == "project immich"
    assert writes(fake) == []
    r = t.image_build(DOCKERFILE, ["toolbox:1", "toolbox:latest"], project="immich", build_args={"VERSION": "1"},
                      no_cache=True, confirm=True)
    assert r["ok"] and "toolbox:1" in r["message"] and "dockerfile" not in r
    call = writes(fake)[0]
    assert call[2] == "/app/data/projects/immich" and "--load" in call and "--push" not in call
    assert call[call.index("--build-arg") + 1] == "VERSION=1" and call.count("--tag") == 2 and "--no-cache" in call
    sent = fake.files["images build"]
    assert sent["content"] == DOCKERFILE and sent["mode"] == 0o600 and no_leftovers(settings)
    assert '"tool":"arcane_image_build"' in stream.getvalue()


def test_build_with_git_context(setup):
    t, fake, _, _ = setup()
    r = t.image_build("FROM node:22-alpine\nCOPY . .\n", ["site:dev"], context="https://github.com/me/site.git",
                      confirm=True)
    assert r["ok"] and writes(fake)[0][2] == "https://github.com/me/site.git"


@pytest.mark.parametrize("kw, msg", [
    ({"dockerfile": "RUN echo hi\n"}, "FROM"),
    ({"tags": []}, "tags"),
    ({"tags": ["Bad Tag"]}, "tags"),
    ({"project": None}, "exactly one"),
    ({"context": "/srv/app"}, "exactly one"),
    ({"project": None, "context": "/srv/app"}, "git repository URL"),
    ({"build_args": {"GITHUB_TOKEN": "x"}}, "credential"),
    ({"build_args": {"A": PLACEHOLDER}}, "placeholders"),
    ({"dockerfile": "FROM alpine\nCOPY . /app\n"}, ".env"),
    ({"dockerfile": "FROM alpine\nCOPY .env /app/\n"}, ".env"),
    ({"dockerfile": "FROM alpine\nADD ./ /app\n"}, ".env"),
    ({"dockerfile": "FROM alpine\nCOPY *.yml /app/\n"}, ".env"),
    ({"dockerfile": "FROM alpine\nRUN --mount=type=bind,target=/src cat /src/.env\n"}, "--mount"),
    ({"dockerfile": "FROM alpine\nRUN --mount=target=/src cat /src/.env\n"}, "--mount"),
    ({"dockerfile": "FROM alpine\nENV TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"}, "credential"),
])
def test_build_refusals(setup, kw, msg):
    t, fake, _, _ = setup()
    args = {"dockerfile": DOCKERFILE, "tags": ["toolbox:1"], "project": "immich", **kw}
    r = t.image_build(**args, confirm=True)
    assert r["ok"] is False and msg in r["error"] and writes(fake) == []


def test_build_copy_from_stage_is_fine(setup):
    t, _, _, _ = setup()
    df = "FROM golang:1.24 AS b\nRUN go build -o /x .\nFROM alpine\nCOPY --from=b /x /x\n"
    assert t.image_build(df, ["x:1"], project="immich")["needs_confirmation"]
    df = "FROM alpine\nRUN --mount=type=cache,target=/var/cache/apk apk add curl\n"
    assert t.image_build(df, ["x:1"], project="immich")["needs_confirmation"]


def test_build_readonly_and_failure(setup):
    t, fake, _, _ = setup(readonly=True)
    assert t.image_build(DOCKERFILE, ["toolbox:1"], project="immich", confirm=True)["blocked"] and fake.calls == []
    t, _, _, settings = setup(fail_write=True)
    r = t.image_build(DOCKERFILE, ["toolbox:1"], project="immich", confirm=True)
    assert r["ok"] is False and "no such base image" in r["error"] and no_leftovers(settings)


# -- arcane_run points to the tools -------------------------------------------------------------

@pytest.mark.parametrize("argv, tool", [
    (["containers", "edit", "kuma", "--file", "x.json"], "arcane_container_edit"),
    (["containers", "create", "--file", "x.json"], "arcane_container_create"),
    (["projects", "workspace", "update", "immich", "-f", "a.yml"], "arcane_project_file"),
    (["images", "build", "https://github.com/me/x.git", "--dockerfile-inline", "Dockerfile"], "arcane_image_build"),
])
def test_arcane_run_points_to_tools(argv, tool):
    with pytest.raises(policy.PolicyError) as exc:
        policy.evaluate(argv, confirm=False, readonly=False)
    assert tool in str(exc.value)
