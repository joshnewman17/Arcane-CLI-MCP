"""arcane_env_copy / arcane_container_convert / arcane_container_cutover: env values move server-side and never
show up in a result, an error, a preview or the audit log."""

import copy
import io
import json
import os
import stat
from types import SimpleNamespace

import httpx
import pytest
import yaml

from arcane_mcp import cli as cli_mod
from arcane_mcp.api import ApiClient
from arcane_mcp.audit import AuditLog, Redactor
from arcane_mcp.cli import CliRunner
from arcane_mcp.compose_edit import ComposeEditor
from arcane_mcp.envcopy import (WITHHELD, EnvTools, build_compose, env_line, merge_env, public_tokens,
                                read_env, sensitive)
from arcane_mcp.inline import InlineTools

from .conftest import API_KEY, make_settings

DB = "Zq8-database-PASSWORD-771"
TOKEN = "tok_9f8e7d6c5b4a3210ffee"
SPACED = "Zx9 secret #with-hash"
QUOTED = "it's-quoted-secret-55"
MIXED = "has'both$dollar-and-quote"
MULTI = "first-secret-line\nsecond"
VALUES = [DB, TOKEN, SPACED, QUOTED, MIXED, MULTI]

POSTGRES = {
    "id": "c-pg", "name": "postgres", "image": "postgres:16", "user": "", "workingDir": "",
    "command": ["postgres"], "entrypoint": ["docker-entrypoint.sh"], "hostname": "",
    "environment": [f"POSTGRES_PASSWORD={DB}", "POSTGRES_USER=postgres", "PATH=/usr/local/bin:/usr/bin",
                    "PGDATA=/var/lib/postgresql/data", f"API_TOKEN={TOKEN}", f"ODD={SPACED}",
                    f"QUOTED={QUOTED}", f"MIXED={MIXED}", "TZ=UTC"],
    "labels": {"net.unraid.docker.managed": "dockerman", "net.unraid.docker.webui": "http://[IP]:[PORT:5432]",
               "org.opencontainers.image.version": "16", "custom": "a$b"},
    "hostConfig": {"binds": ["/mnt/user/appdata/postgres:/var/lib/postgresql/data"],
                   "portBindings": {"5432/tcp": [{"hostIp": "", "hostPort": "5433"}]},
                   "restartPolicy": {"name": "no"}, "networkMode": "br0.50", "memory": 0, "privileged": False},
    "networks": {"br0.50": {"ipv4Address": "192.168.50.40", "aliases": None}},
    "isCompose": False, "editDisabled": False, "running": True,
}
APP = {**POSTGRES, "id": "c-app", "name": "app", "image": "ghcr.io/x/app:1", "command": [], "entrypoint": None,
       "environment": ["TZ=UTC", "DB_PASSWORD=old-app-password-xyz"], "labels": {},
       "hostConfig": {"binds": [], "restartPolicy": {"name": "unless-stopped"}, "networkMode": "bridge"},
       "networks": {"bridge": {}}}
IMMICH_SERVER = {**APP, "name": "immich-server", "isCompose": True, "composeProject": "immich"}
SELF = {**APP, "name": "arcane-cli-mcp", "environment": [f"ARCANE_API_KEY={API_KEY}"]}
OWN_KEY = {**APP, "name": "leaky", "environment": [f"COPIED_KEY={API_KEY}", "OTHER=fine-value-123"]}
DOZZLE = {**APP, "name": "dozzle", "hostConfig": {**APP["hostConfig"],
                                                    "binds": ["/var/run/docker.sock:/var/run/docker.sock"]},
          "environment": ["DOZZLE_PASS=dozzle-pass-secret-1"]}
IMAGES = {"postgres:16": {"config": {"env": ["PATH=/usr/local/bin:/usr/bin", "PGDATA=/var/lib/postgresql/data"],
                                     "cmd": ["postgres"], "workingDir": ""}}}
IMMICH_ENV = "# immich\nUPLOAD=/srv/photos\nDB_PASSWORD=CHANGE_ME\n"
IMMICH_COMPOSE = "services:\n  server:\n    image: immich\n    environment:\n      DB: ${DB_PASSWORD}\n"


class Fake:
    """arcane-cli and the Arcane API over one shared state."""

    def __init__(self, fail=(), stderr_leak=None, up_status="running", states=None):
        self.containers = {c["name"]: copy.deepcopy(c)
                           for c in (POSTGRES, APP, IMMICH_SERVER, SELF, OWN_KEY, DOZZLE)}
        self.projects = {
            "immich": {"id": "p1", "env": IMMICH_ENV, "compose": IMMICH_COMPOSE, "status": "running",
                       "serviceCount": 1, "runningCount": 1},
            "oldapp": {"id": "p2", "env": f"DB_PASSWORD={DB}\nREF=${{DB_PASSWORD}}\nTZ=UTC\n",
                       "compose": "services:\n  a:\n    env_file: .env\n", "status": "running",
                       "serviceCount": 1, "runningCount": 1},
            "arcane-cli-mcp": {"id": "p9", "env": f"ARCANE_API_KEY={API_KEY}\n", "compose": "", "status": "running",
                               "serviceCount": 1, "runningCount": 1},
        }
        self.fail = set(fail)
        self.stderr_leak = stderr_leak
        self.up_status = up_status
        # What `containers get` reports for a project's container after `projects up`, one entry per call
        # (the last one repeats). Default: running, no healthcheck.
        self.states = list(states or [{"status": "running", "running": True, "startedAt": "t0"}])
        self.calls = []
        self.files = {}

    @staticmethod
    def ok(data):
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps({"success": True, "data": data}))

    def err(self, msg):
        return SimpleNamespace(returncode=1, stdout=json.dumps({"echo": self.stderr_leak or ""}),
                               stderr=f"Error\n{msg} {self.stderr_leak or ''}")

    def _read(self, args, flag):
        path = args[args.index(flag) + 1]
        self.files.setdefault(args[0] + " " + args[1], {})[os.path.basename(path)] = {
            "content": open(path).read(), "mode": stat.S_IMODE(os.stat(path).st_mode),
            "dir_mode": stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode)}
        return self.files[args[0] + " " + args[1]][os.path.basename(path)]["content"]

    def __call__(self, argv, **kw):
        args = argv[4:]
        args = args[:args.index("--json")] if "--json" in args else args
        args = [a for a in args if a not in ("--yes",)]
        if "--env" in args:
            args = args[:args.index("--env")] + args[args.index("--env") + 2:]
        self.calls.append(args)
        verb = " ".join(args[:2])
        if verb in self.fail or ("write" in self.fail and "--file" in args):
            return self.err("command failed")
        if verb == "environments list":
            return self.ok([{"id": "0", "name": "local"}])
        if verb == "containers edit":
            c = self.containers.get(args[2])
            if c is None:
                return self.err("container not found")
            if "--file" in args:
                payload = json.loads(self._read(args, "--file"))
                c["environment"] = payload["environment"]
                return self.ok({**c, "id": "new-id"})  # Arcane echoes the whole config, env included
            return self.ok(c)
        if verb == "containers get":
            if args[2].endswith("-1"):  # a project's container
                state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
                return self.ok({"id": "c-" + args[2], "name": args[2], "state": state})
            c = self.containers.get(args[2])
            if c is None:
                return self.err("container not found")
            return self.ok({"id": c["id"], "names": ["/" + c["name"]], "mounts": [
                {"type": "volume", "name": "a" * 64, "destination": "/cache", "rw": True}],
                "networkSettings": {"networks": {
                    net: {"macAddress": "02:42:C0:A8:32:28", "ipAddress": ep.get("ipv4Address", "")}
                    for net, ep in (c.get("networks") or {}).items()}}})
        if verb in ("containers stop", "containers start"):
            self.containers[args[2]]["running"] = args[1] == "start"
            return self.ok({"ok": True})
        if verb == "images get":
            return self.ok(IMAGES[args[2]]) if args[2] in IMAGES else self.err("no such image")
        if verb == "projects list":
            return self.ok([{"id": p["id"], "name": n, "status": p["status"]} for n, p in self.projects.items()])
        if verb in ("projects get", "projects update", "projects up", "projects down"):
            # arcane-cli's lookup: an ID, else any project whose name contains the text, if only one does.
            hits = ([n for n, p in self.projects.items() if p["id"] == args[2]]
                    or [n for n in self.projects if args[2].lower() in n.lower()])
            if len(hits) > 1:
                return self.err(f'multiple projects match "{args[2]}"; use the project ID')
            if not hits:
                return self.err("project not found")
            args = [*args[:2], hits[0], *args[3:]]
        if verb == "projects get":
            p = self.projects[args[2]]
            running = p["status"] == "running"
            return self.ok({"id": p["id"], "name": args[2], **{k: p[k] for k in
                                                               ("status", "serviceCount", "runningCount")},
                            "runtimeServices": [{"name": "s", "containerName": f"{args[2]}-s-1"}] if running else []})
        if verb == "projects update":
            self.projects[args[2]]["env"] = self._read(args, "--env-file")
            return self.ok({"id": self.projects[args[2]]["id"], "envContent": self.projects[args[2]]["env"]})
        if verb == "projects create":
            name = args[args.index("--name") + 1]
            env = self._read(args, "--env-file")
            compose = self._read(args, "-f")
            self.projects[name] = {"id": f"p-{name}", "env": env, "compose": compose, "status": "stopped",
                                   "serviceCount": 1, "runningCount": 0}
            return self.ok({"id": f"p-{name}", "name": name, "envContent": env})
        if verb == "projects up":
            p = self.projects[args[2]]
            p["status"] = self.up_status
            p["runningCount"] = 1 if self.up_status == "running" else 0
            return self.ok({"ok": True})
        if verb == "projects down":
            self.projects[args[2]].update(status="stopped", runningCount=0)
            return self.ok({"ok": True})
        raise AssertionError(f"unexpected command {args}")

    def api(self, request: httpx.Request) -> httpx.Response:
        for p in self.projects.values():
            if request.url.path.endswith(f"/projects/{p['id']}/compose"):
                return httpx.Response(200, json={"success": True, "data": {
                    "envContent": p["env"], "composeContent": p["compose"], "composeFileName": "compose.yaml"}})
        return httpx.Response(404)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    def build(readonly=False, **fake_kw):
        settings = make_settings(tmp_path, readonly=readonly, self_containers=("arcane-cli-mcp",))
        settings.state_dir.mkdir(parents=True, exist_ok=True)
        stream = io.StringIO()
        red = Redactor(settings.secrets())
        audit = AuditLog(settings.audit_log_path, red, stream)
        runner = CliRunner(settings, red, audit)
        fake = Fake(**fake_kw)
        api = ApiClient(settings, red, audit, transport=httpx.MockTransport(fake.api))
        monkeypatch.setattr(cli_mod.subprocess, "run", fake)
        editor = ComposeEditor(runner, api, red, audit)
        tools = EnvTools(runner, editor, InlineTools(runner, api, editor, red, audit), red, audit)
        now = [0.0]  # a fake clock: the health wait sleeps on it, not for real
        tools._clock = lambda: now[0]
        tools._sleep = lambda s: now.__setitem__(0, now[0] + s)
        return tools, fake, stream, settings
    return build


def leaks(result, stream, settings, values=VALUES):
    """Every value that shows up anywhere the agent or the audit log could see it."""
    seen = json.dumps(result) + stream.getvalue()
    if settings.audit_log_path.exists():
        seen += settings.audit_log_path.read_text()
    return [v for v in values + [API_KEY] if v in seen or json.dumps(v)[1:-1] in seen]


def writes(fake):
    return [c for c in fake.calls if c[:2] in (["projects", "update"], ["projects", "create"])
            or (c[:2] == ["containers", "edit"] and "--file" in c)]


def no_leftovers(settings):
    return [p for p in settings.state_dir.iterdir() if p.is_dir() and p.name.startswith(
        ("envcopy-", "convert-"))] == []


# -- .env text ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("value", ["plain-value", "", SPACED, QUOTED, "a#b c", "$NOT_A_VAR", "x=y", "ümlaut ok",
                                   "  padded  ", "back\\slash"])
def test_env_line_round_trips(value):
    line = env_line("KEY", value)
    assert line is not None
    assert read_env(line)[0]["KEY"] == value
    assert "KEY" not in read_env(line)[1]  # never read as interpolated


@pytest.mark.parametrize("key,value", [("KEY", MIXED), ("KEY", MULTI), ("KEY", "nul\x00"), ("BAD.NAME", "x"),
                                       ("1ABC", "x")])
def test_env_line_refuses_what_a_dotenv_cant_hold(key, value):
    assert env_line(key, value) is None


def test_read_env_quotes_comments_and_interpolation():
    values, interp = read_env("# c\nexport A=1\nB='lit $X'\nC=\"esc \\\"q\\\" \\n\"\nD=v # comment\n"
                              "E=${A}\nF=\"$A\"\nA=2\nnot a line\n")
    assert values == {"A": "2", "B": "lit $X", "C": 'esc "q" \n', "D": "v", "E": "${A}", "F": "$A"}
    assert interp == {"E", "F"}


def test_merge_env_replaces_last_definition_and_appends():
    text = "# top\nA=1\nB=2\nA=3\n\n# keep\n"
    out = merge_env(text, {"A": "new", "C": SPACED}, "Copied from x")
    assert out == f"# top\nB=2\nA=new\n\n# keep\n\n# Copied from x\nC='{SPACED}'\n"
    assert read_env(out)[0] == {"A": "new", "B": "2", "C": SPACED}


def test_sensitive_ignores_common_and_visible_values():
    public = public_tokens("postgres", {"image": "postgres:16", "environment": [f"X={DB}"], "labels": {"a": TOKEN}})
    assert sensitive(["postgres", "16", "true", "debug", DB, TOKEN, "abc"], public) == sorted([DB, TOKEN])


# -- arcane_env_copy ----------------------------------------------------------------------------------

def test_copy_container_to_project_preview_then_apply(setup):
    t, fake, stream, settings = setup()
    args = dict(source={"container": "postgres"}, target={"project": "immich"},
                keys=["POSTGRES_PASSWORD", "API_TOKEN", "ODD", "QUOTED", "DB_PASSWORD", "NOPE"])
    r = t.copy(**args)
    assert r["needs_confirmation"] and not writes(fake)
    assert r["added"] == ["POSTGRES_PASSWORD", "API_TOKEN", "ODD", "QUOTED"]
    assert r["missing"] == ["DB_PASSWORD", "NOPE"]
    assert {row["key"]: row["value"] for row in r["values"]}["POSTGRES_PASSWORD"] == "set"
    assert r["unreferenced"] == ["POSTGRES_PASSWORD", "API_TOKEN", "ODD", "QUOTED"]
    assert leaks(r, stream, settings) == []

    r = t.copy(**args, confirm=True)
    assert r["ok"] and r["verified"] is True and "redeploy" in r["message"]
    env = fake.projects["immich"]["env"]
    assert read_env(env)[0] == {"UPLOAD": "/srv/photos", "DB_PASSWORD": "CHANGE_ME", "POSTGRES_PASSWORD": DB,
                                "API_TOKEN": TOKEN, "ODD": SPACED, "QUOTED": QUOTED}
    assert env.startswith(IMMICH_ENV) and "# Copied from container postgres by arcane-cli-mcp" in env
    written = fake.files["projects update"][".env"]
    assert written["mode"] == 0o600 and written["dir_mode"] == 0o700 and no_leftovers(settings)
    assert leaks(r, stream, settings) == []  # Arcane echoed envContent: never returned


def test_copy_keeps_existing_keys_unless_overwrite(setup):
    t, fake, stream, settings = setup()
    args = dict(source={"project": "oldapp"}, target={"container": "app"}, keys=["DB_PASSWORD", "TZ"])
    r = t.copy(**args)
    assert r["unchanged"] == ["TZ"]
    assert r["skipped"] == [{"key": "DB_PASSWORD", "reason": "the target already has it (pass overwrite to "
                                                              "replace it)"}]
    assert r["unchanged"] and not writes(fake) and "needs_confirmation" not in r
    r = t.copy(**args, overwrite=["DB_PASSWORD"], confirm=True)
    assert r["ok"] and r["overwritten"] == ["DB_PASSWORD"] and r["verified"] is True
    assert "recreated" in r["message"]
    payload = json.loads(fake.files["containers edit"]["edit.json"]["content"])
    assert payload == {"environment": ["TZ=UTC", f"DB_PASSWORD={DB}"]}
    assert leaks(r, stream, settings, VALUES + ["old-app-password-xyz"]) == [] and no_leftovers(settings)


def test_copy_all_keys_leaves_out_defaults_and_unwritable_values(setup):
    t, fake, stream, settings = setup()
    r = t.copy(source={"container": "postgres"}, target={"project": "immich"}, all_keys=True,
               exclude=["TZ"], overwrite=True)
    assert r["image_defaults_left_out"] == ["PGDATA"]
    assert r["added"] == ["POSTGRES_PASSWORD", "POSTGRES_USER", "API_TOKEN", "ODD", "QUOTED"]
    assert [s["key"] for s in r["skipped"]] == ["MIXED"] and "quotes" in r["skipped"][0]["reason"]
    assert "PATH" not in json.dumps(r) and leaks(r, stream, settings) == []


def test_copy_from_project_skips_interpolated_values(setup):
    t, _, stream, settings = setup()
    r = t.copy(source={"project": "oldapp"}, target={"project": "immich"}, keys=["REF", "TZ"])
    assert r["skipped"][0]["key"] == "REF" and "${" in r["skipped"][0]["reason"]
    assert r["added"] == ["TZ"] and r["unreferenced"] == ["TZ"]


def test_copy_into_env_file_project_reports_nothing_unreferenced(setup):
    t, _, _, _ = setup()
    r = t.copy(source={"container": "postgres"}, target={"project": "oldapp"}, keys=["API_TOKEN"])
    assert r["added"] == ["API_TOKEN"] and "unreferenced" not in r


@pytest.mark.parametrize("source,target,msg", [
    ({"container": "arcane-cli-mcp"}, {"project": "immich"}, "own container"),
    ({"project": "arcane-cli-mcp"}, {"project": "immich"}, "own project"),
    ({"container": "postgres"}, {"project": "arcane-cli-mcp"}, "own project"),
    ({"container": "postgres"}, {"container": "arcane-cli-mcp-tunnel"}, "own container"),
    ({"container": "postgres"}, {"container": "immich-server"}, '{"project": "immich"}'),
    ({"container": "postgres"}, {"container": "postgres"}, "the same"),
    ({"container": "ghost"}, {"project": "immich"}, "not found"),
    ({"container": "postgres"}, {"project": "ghost"}, "not found"),
    ({"volume": "x"}, {"project": "immich"}, "must be"),
    ({"container": "a b"}, {"project": "immich"}, "name or id"),
])
def test_copy_refusals(setup, source, target, msg):
    t, fake, stream, settings = setup()
    r = t.copy(source=source, target=target, all_keys=True, confirm=True)
    assert not r["ok"] and msg in r["error"] and not writes(fake)
    assert leaks(r, stream, settings) == []


@pytest.mark.parametrize("kw,msg", [({}, "not both"), ({"keys": ["A"], "all_keys": True}, "not both"),
                                    ({"keys": ["bad key"]}, "variable names"), ({"keys": "A"}, "variable names"),
                                    ({"keys": ["A"], "overwrite": "yes"}, "overwrite")])
def test_copy_argument_checks(setup, kw, msg):
    t, _, _, _ = setup()
    r = t.copy(source={"container": "postgres"}, target={"project": "immich"}, **kw)
    assert not r["ok"] and msg in r["error"]


def test_copy_never_copies_the_servers_own_credentials(setup):
    t, fake, stream, settings = setup()
    r = t.copy(source={"container": "leaky"}, target={"project": "immich"}, all_keys=True, confirm=True)
    assert r["skipped"][0]["key"] == "COPIED_KEY" and "own credentials" in r["skipped"][0]["reason"]
    assert API_KEY not in fake.projects["immich"]["env"] and leaks(r, stream, settings) == []


def test_copy_readonly(setup):
    t, fake, _, _ = setup(readonly=True)
    r = t.copy(source={"container": "postgres"}, target={"project": "immich"}, all_keys=True, confirm=True)
    assert r["blocked"] and not fake.calls


@pytest.mark.parametrize("verb,target", [("projects update", {"project": "immich"}),
                                         ("containers edit", {"container": "app"})])
def test_copy_failure_scrubs_values_from_errors(setup, verb, target):
    t, fake, stream, settings = setup(fail={"projects update" if verb == "projects update" else "write"},
                                      stderr_leak=f"payload {DB} {TOKEN}")
    r = t.copy(source={"container": "postgres"}, target=target, keys=["POSTGRES_PASSWORD", "API_TOKEN"],
               confirm=True)
    assert not r["ok"] and r["error"] and "[REDACTED]" in r["error"]
    assert leaks(r, stream, settings) == [] and no_leftovers(settings)


def test_seal_withholds_results_and_audit_records(setup):
    t, _, stream, settings = setup()
    r = t._result({"ok": True, "error": f"oops {DB}"}, [DB])
    assert r == {"ok": False, "withheld": True, "error": WITHHELD}
    assert t._result({"ok": True, "message": "Copied DB"}, ["Copied"])["ok"]  # built text isn't sealed
    t._record([DB], tool="arcane_env_copy", action="copy", reason=f"x {DB}")
    assert "withheld" in stream.getvalue() and DB not in stream.getvalue()


# -- arcane_container_convert -----------------------------------------------------------------------

def test_convert_preview_then_create(setup):
    t, fake, stream, settings = setup()
    r = t.convert("postgres", "postgres")
    assert r["needs_confirmation"] and not writes(fake) and r["unraid_managed"] is True
    doc = yaml.safe_load(r["compose"])
    svc = doc["services"]["postgres"]
    assert svc["image"] == "postgres:16"  # not blacked out by POSTGRES_USER=postgres
    assert svc["environment"]["POSTGRES_PASSWORD"] == "${POSTGRES_PASSWORD}"
    assert set(svc["environment"]) == {"POSTGRES_PASSWORD", "POSTGRES_USER", "API_TOKEN", "ODD", "QUOTED", "TZ"}
    assert svc["ports"] == ["5433:5432"] and svc["restart"] == "unless-stopped" and "command" not in svc
    assert svc["networks"] == {"br0.50": {"ipv4_address": "192.168.50.40", "mac_address": "02:42:c0:a8:32:28",
                                          "aliases": ["postgres"]}}
    assert doc["networks"] == {"br0.50": {"external": True}}
    assert svc["volumes"] == ["/mnt/user/appdata/postgres:/var/lib/postgresql/data", f"{'a' * 64}:/cache"]
    assert doc["volumes"] == {"a" * 64: {"external": True}}
    assert svc["labels"] == {"net.unraid.docker.webui": "http://[IP]:[PORT:5432]", "custom": "a$$b"}
    assert r["env_skipped"][0]["key"] == "MIXED"
    notes = " ".join(r["notes"])
    assert "PGDATA" in notes and "static IP and MAC address" in notes and "NOT kept" not in notes
    assert "Extra Parameters" in notes and "Entrypoint" in notes
    assert leaks(r, stream, settings) == []

    r = t.convert("postgres", "postgres", confirm=True)
    assert r["ok"] and r["verified"] is True and "NOT deployed" in r["message"]
    assert fake.containers["postgres"]["running"] and fake.projects["postgres"]["status"] == "stopped"
    env = read_env(fake.projects["postgres"]["env"])[0]
    assert env == {"POSTGRES_PASSWORD": DB, "POSTGRES_USER": "postgres", "API_TOKEN": TOKEN, "ODD": SPACED,
                   "QUOTED": QUOTED, "TZ": "UTC"}
    created = fake.files["projects create"]
    assert yaml.safe_load(created["compose.yaml"]["content"]) == doc
    assert created[".env"]["mode"] == 0o600 and no_leftovers(settings)
    assert leaks(r, stream, settings) == []


def test_convert_bridge_container_and_restart_policy(setup):
    t, _, _, _ = setup()
    r = t.convert("app", "my-app")
    svc = yaml.safe_load(r["compose"])["services"]["my-app"]  # the service is named after the project
    assert svc["network_mode"] == "bridge" and svc["restart"] == "unless-stopped" and "networks" not in svc


@pytest.mark.parametrize("container,project,msg", [
    ("postgres", "immich", "already exists"), ("immich-server", "x", "compose project"),
    ("arcane-cli-mcp", "x", "own deployment"), ("postgres", "arcane-cli-mcp", "own deployment"),
    ("postgres", "Bad Name", "lowercase"), ("ghost", "x", "not found"),
])
def test_convert_refusals(setup, container, project, msg):
    t, fake, _, _ = setup()
    r = t.convert(container, project, confirm=True)
    assert not r["ok"] and msg in r["error"] and not writes(fake)


def test_convert_refuses_host_takeover(setup):
    t, fake, stream, settings = setup()
    r = t.convert("dozzle", "dozzle", confirm=True)
    assert r["blocked"] and r["risks"] and not writes(fake)
    assert leaks(r, stream, settings, ["dozzle-pass-secret-1"]) == []


def test_convert_readonly_and_failure(setup):
    t, fake, _, _ = setup(readonly=True)
    assert t.convert("postgres", "pg", confirm=True)["blocked"] and not fake.calls
    t, fake, stream, settings = setup(fail={"projects create"}, stderr_leak=f"env {DB}")
    r = t.convert("postgres", "pg", confirm=True)
    assert not r["ok"] and leaks(r, stream, settings) == [] and no_leftovers(settings)


def test_convert_returns_the_project_id_and_names_the_service_after_the_project(setup):
    t, _, _, _ = setup()
    r = t.convert("postgres", "pg", confirm=True)
    assert r["ok"] and r["project_id"] == "p-pg" and r["service"] == "pg" and "project='p-pg'" in r["message"]


def test_convert_isnt_fooled_by_a_project_whose_name_contains_the_new_one(setup):
    # arcane-cli resolves "imm" to "immich"; that must not count as "already exists".
    t, fake, _, _ = setup()
    r = t.convert("postgres", "imm")
    assert r["needs_confirmation"] and "already exists" not in json.dumps(r)


def test_build_compose_drops_unraids_own_variables():
    env = ["TZ=UTC", "HOST_OS=Unraid", "HOST_HOSTNAME=tower", "HOST_CONTAINERNAME=mealiev1", "TCP_PORT_9000=9000",
           "UDP_PORT_53=53", "HOST_PORT=keep-me"]
    unraid = {**APP, "environment": env, "labels": {"net.unraid.docker.managed": "dockerman"}}
    doc, values, _, _, notes = build_compose(unraid, {}, {}, {}, "app", set())
    assert set(values) == {"TZ", "HOST_PORT"}
    assert any("Unraid adds" in n and "HOST_CONTAINERNAME" in n and "TCP_PORT_9000" in n for n in notes)
    # Not Unraid's container: they may be the app's own settings.
    doc, values, _, _, _ = build_compose({**APP, "environment": env}, {}, {}, {}, "app", set())
    assert set(values) == {"TZ", "HOST_OS", "HOST_HOSTNAME", "HOST_CONTAINERNAME", "TCP_PORT_9000", "UDP_PORT_53",
                           "HOST_PORT"}


def test_build_compose_keeps_the_mac_only_with_a_static_ip():
    details = {"networkSettings": {"networks": {"proxy": {"macAddress": "02:42:ac:11:00:02"}}}}
    config = {**APP, "hostConfig": {**APP["hostConfig"], "networkMode": "proxy"}, "networks": {"proxy": {}}}
    doc, _, _, _, notes = build_compose(config, details, {}, {}, "app", set())
    assert doc["services"]["app"]["networks"] == {"proxy": {"aliases": ["app"]}}
    static = {**config, "networks": {"proxy": {"ipv4Address": "172.20.0.9"}}}
    doc, _, _, _, notes = build_compose(static, details, {}, {}, "app", set())
    assert doc["services"]["app"]["networks"]["proxy"]["mac_address"] == "02:42:ac:11:00:02"
    doc, _, _, _, notes = build_compose(static, {}, {}, {}, "app", set())  # Arcane didn't report one
    assert "mac_address" not in doc["services"]["app"]["networks"]["proxy"]
    assert any("MAC address is NOT kept" in n for n in notes)


def test_build_compose_keeps_command_and_host_ip():
    config = {**APP, "command": ["--port", "8080"], "user": "99:100", "hostname": "box",
              "hostConfig": {"portBindings": {"53/udp": [{"hostIp": "10.0.0.2", "hostPort": "53"}],
                                              "80/tcp": [{"hostIp": "", "hostPort": ""}]},
                             "restartPolicy": {"name": "on-failure", "maximumRetryCount": 3},
                             "networkMode": "host", "capAdd": ["NET_ADMIN"], "nanoCpus": 1500000000}}
    doc, env_values, rows, skipped, _ = build_compose(config, {}, {}, {"cmd": ["serve"]}, "app", set())
    svc = doc["services"]["app"]
    assert svc["command"] == ["--port", "8080"] and svc["user"] == "99:100" and svc["hostname"] == "box"
    assert svc["ports"] == ["10.0.0.2:53:53/udp", "80"] and svc["restart"] == "on-failure:3"
    assert svc["network_mode"] == "host" and svc["cap_add"] == ["NET_ADMIN"] and svc["cpus"] == 1.5
    assert env_values == {"TZ": "UTC", "DB_PASSWORD": "old-app-password-xyz"} and not skipped
    assert rows == [{"key": "TZ", "value": "set"}, {"key": "DB_PASSWORD", "value": "set"}]


# -- arcane_container_cutover -----------------------------------------------------------------------

def converted(setup, **kw):
    t, fake, stream, settings = setup(**kw)
    assert t.convert("postgres", "pg", confirm=True)["ok"]
    fake.calls.clear()
    return t, fake, stream, settings


def test_cutover_preview_then_switch(setup):
    t, fake, stream, settings = converted(setup)
    r = t.cutover("postgres", "pg")
    assert r["needs_confirmation"] and fake.containers["postgres"]["running"]
    assert any("AUTOSTART" in w for w in r["warnings"]) and r["steps"][0] == "containers stop postgres"
    r = t.cutover("postgres", "pg", confirm=True)
    assert r["ok"] and r["project_status"] == "running" and not fake.containers["postgres"]["running"]
    assert r["done"] == ["containers stop postgres", "projects up pg"]
    assert "postgres" in fake.containers  # stopped, never removed
    assert leaks(r, stream, settings) == []

    r = t.cutover("postgres", "pg", rollback=True, confirm=True)
    assert r["ok"] and fake.containers["postgres"]["running"] and fake.projects["pg"]["status"] == "stopped"


def test_cutover_rolls_back_when_project_doesnt_come_up(setup):
    t, fake, stream, settings = converted(setup, up_status="exited")
    r = t.cutover("postgres", "pg", confirm=True)
    assert not r["ok"] and r["rolled_back"] is True and fake.containers["postgres"]["running"]
    assert ["projects", "down", "p-pg"] in fake.calls and "started again" in r["error"]
    assert leaks(r, stream, settings) == []


def test_cutover_failure_scrubs_errors(setup):
    t, fake, stream, settings = converted(setup, stderr_leak=f"boom {DB} {TOKEN}")
    fake.fail = {"projects up"}
    r = t.cutover("postgres", "pg", confirm=True)
    assert not r["ok"] and r["rolled_back"] and "[REDACTED]" in r["error"]
    assert leaks(r, stream, settings) == []


@pytest.mark.parametrize("container,project,msg", [
    ("immich-server", "immich", "compose project"), ("arcane-cli-mcp", "pg", "own deployment"),
    ("postgres", "arcane-cli-mcp", "own deployment"), ("postgres", "ghost", "not found"),
])
def test_cutover_refusals(setup, container, project, msg):
    t, fake, _, _ = setup()
    r = t.cutover(container, project, confirm=True)
    assert not r["ok"] and msg in r["error"]
    assert not [c for c in fake.calls if c[:2] in (["containers", "stop"], ["projects", "up"])]


def test_cutover_uses_the_exact_project_when_other_names_contain_it(setup):
    t, fake, _, _ = converted(setup)
    fake.projects["pg-tools"] = {**fake.projects["immich"], "id": "p-tools", "status": "running"}
    fake.projects["pgadmin"] = {**fake.projects["immich"], "id": "p-admin", "status": "running"}
    r = t.cutover("postgres", "pg", confirm=True)
    assert r["ok"] and r["project_id"] == "p-pg" and ["projects", "up", "p-pg"] in fake.calls
    assert fake.projects["pg-tools"]["status"] == "running" and r["done"][-1] == "projects up pg"
    r = t.cutover("postgres", "tools", confirm=True)  # only part of a name: never taken as pg-tools
    assert not r["ok"] and "no project is named 'tools'" in r["error"] and "pg-tools" in r["error"]
    assert ["projects", "up", "p-tools"] not in fake.calls


STARTING = {"status": "running", "running": True, "startedAt": "t0", "health": {"status": "starting"}}
HEALTHY = {**STARTING, "health": {"status": "healthy"}}
UNHEALTHY = {**STARTING, "health": {"status": "unhealthy"}}


def test_cutover_waits_for_the_healthcheck(setup):
    t, fake, stream, settings = converted(setup, states=[STARTING, STARTING, HEALTHY])
    r = t.cutover("postgres", "pg")
    assert any("healthchecks" in s for s in r["steps"])
    r = t.cutover("postgres", "pg", confirm=True)
    assert r["ok"] and r["health"] == "healthy" and r["health_wait_seconds"] == 6
    assert r["health_containers"] == [{"container": "pg-s-1", "status": "running", "health": "healthy"}]
    assert not fake.containers["postgres"]["running"] and leaks(r, stream, settings) == []


def test_cutover_without_a_healthcheck_waits_for_it_to_settle(setup):
    t, _, _, _ = converted(setup)
    r = t.cutover("postgres", "pg", confirm=True)
    assert r["ok"] and r["health"] == "running" and r["health_wait_seconds"] >= 15


@pytest.mark.parametrize("states,health,why", [
    ([STARTING, UNHEALTHY], "unhealthy", "is unhealthy"),
    ([{"status": "running", "running": True, "startedAt": "t0"},
      {"status": "running", "running": True, "startedAt": "t1"}], "restarted", "restarted"),
    ([{"status": "exited", "running": False, "exitCode": 1}], "exited", "exit code 1"),
    ([STARTING], "timeout", "still starting after 30s"),
])
def test_cutover_rolls_back_when_the_project_isnt_healthy(setup, states, health, why):
    t, fake, stream, settings = converted(setup, states=states)
    r = t.cutover("postgres", "pg", confirm=True, health_timeout=30)
    assert not r["ok"] and r["health"] == health and why in r["error"] and r["rolled_back"] is True
    assert fake.containers["postgres"]["running"] and fake.projects["pg"]["status"] == "stopped"
    assert leaks(r, stream, settings) == []


def test_cutover_health_wait_can_be_skipped_or_bounded(setup):
    t, fake, _, _ = converted(setup, states=[STARTING])
    r = t.cutover("postgres", "pg", confirm=True, health_timeout=0)
    assert r["ok"] and "health" not in r
    for bad in (-1, 601, "60", True):
        r = t.cutover("postgres", "pg", confirm=True, health_timeout=bad)
        assert not r["ok"] and "health_timeout" in r["error"]


def test_cutover_readonly(setup):
    t, fake, _, _ = setup(readonly=True)
    assert t.cutover("postgres", "pg", confirm=True)["blocked"] and not fake.calls


# -- the server ------------------------------------------------------------------------------------

def test_tools_can_be_switched_off(tmp_path):
    from arcane_mcp.server import build_server

    def names(**kw):
        server = build_server(make_settings(tmp_path, **kw))
        import anyio
        return {t.name for t in anyio.run(server.list_tools)}

    assert {"arcane_env_copy", "arcane_container_convert", "arcane_container_cutover",
            "arcane_project_migrate"} <= names()
    assert not {"arcane_env_copy", "arcane_container_convert", "arcane_project_migrate"} & names(
        env_copy_enabled=False)


CF_TOKEN = "eyJhIjoiNGQ3ZTFiMmMzYTRmNTZiNyIsInQiOiI5YjFhLTRjMmQiLCJzIjoiTWpBMk5qRXhNVGd0In0="
CLOUDFLARED = {**APP, "id": "c-cf", "name": "CloudflaredTunnel", "image": "cloudflare/cloudflared:latest",
               "command": ["tunnel", "--no-autoupdate", "run", "--token", CF_TOKEN], "environment": ["TZ=UTC"]}


def test_convert_moves_command_line_secrets_into_the_env(setup):
    """#39: `--token <secret>` on the command line must not reach the preview or the written compose file."""
    t, fake, stream, settings = setup()
    fake.containers["CloudflaredTunnel"] = copy.deepcopy(CLOUDFLARED)
    r = t.convert("CloudflaredTunnel", "unraid-tunnel")
    assert r["needs_confirmation"] and CF_TOKEN not in json.dumps(r)
    svc = yaml.safe_load(r["compose"])["services"]["unraid-tunnel"]
    assert svc["command"] == ["tunnel", "--no-autoupdate", "run", "--token", "${TOKEN}"]
    assert {"key": "TOKEN", "value": "set"} in r["env"] and any("command-line" in n for n in r["notes"])
    assert leaks(r, stream, settings, [CF_TOKEN]) == []

    r = t.convert("CloudflaredTunnel", "unraid-tunnel", confirm=True)
    assert r["ok"] and r["verified"] is True
    created = fake.files["projects create"]
    assert CF_TOKEN not in created["compose.yaml"]["content"]
    assert read_env(created[".env"]["content"])[0]["TOKEN"] == CF_TOKEN
    assert leaks(r, stream, settings, [CF_TOKEN]) == []


@pytest.mark.parametrize("command,expected,moved", [
    (["--password=hunter2-long", "--port", "80"], ["--password=${PASSWORD}", "--port", "80"], {"PASSWORD"}),
    (["--api-key", "abc123", "serve"], ["--api-key", "${API_KEY}", "serve"], {"API_KEY"}),
    (["APP_SECRET=s3cr3t-value"], ["APP_SECRET=${APP_SECRET}"], {"APP_SECRET"}),
    (["run", "ghp_" + "A" * 30], ["run", "${CMD_SECRET}"], {"CMD_SECRET"}),
    (["--config", "/config/app.yml", "--no-color"], ["--config", "/config/app.yml", "--no-color"], set()),
    (["--token", "a$b"], ["--token", "${TOKEN}"], {"TOKEN"}),
])
def test_build_compose_command_secrets(command, expected, moved):
    config = {**APP, "command": command, "environment": []}
    doc, env_values, rows, skipped, notes = build_compose(config, {}, {}, {"cmd": []}, "app", set())
    assert doc["services"]["app"]["command"] == expected
    assert set(env_values) == moved and not skipped
    assert all(v in command or any(v in c for c in command) for v in env_values.values())
