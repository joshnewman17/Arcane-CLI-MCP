"""arcane_project_migrate: plan, global variables, one-at-a-time transfers, edits on the stopped target, health waits,
stop-on-failure, and .env values that never show up in a result, preview or audit record."""

import io
import json
import os
from types import SimpleNamespace

import httpx
import pytest

from arcane_mcp import cli as cli_mod
from arcane_mcp.api import ApiClient
from arcane_mcp.audit import AuditLog, Redactor
from arcane_mcp.cli import CliRunner
from arcane_mcp.compose_edit import ComposeEditor
from arcane_mcp.envcopy import EnvTools, read_env
from arcane_mcp.inline import InlineTools
from arcane_mcp.migrate import ProjectMigrate, edit_env, resolved, value_line
from arcane_mcp.sequence import UpdateSequence

from .conftest import API_KEY, make_settings
from .test_screens import ctr

DB = "Zq8-database-PASSWORD-771"
ODD = "sk-unusual-name-value-4242"  # a secret under a name the redactor doesn't recognise
VALUES = [DB, ODD]

SONARR_ENV = f"TZ=UTC\nAPPDATA=/mnt/user/appdata\nDB_PASSWORD={DB}\nOPENAI={ODD}\n"
SONARR_COMPOSE = ("services:\n  sonarr:\n    image: lscr.io/linuxserver/sonarr\n    volumes:\n"
                  "      - /mnt/user/appdata/sonarr:/config\n    environment:\n      DB: ${DB_PASSWORD}\n")
RADARR_ENV = "TZ=UTC\n"
RADARR_COMPOSE = ("services:\n  radarr:\n    image: lscr.io/linuxserver/radarr\n    volumes:\n"
                  "      - /mnt/user/appdata/radarr:/config\n")


class Fake:
    """arcane-cli (v3) and the Arcane API for two agents, "0" (unraid) and "2" (nas2)."""

    def __init__(self, transfer="success", corrupt=None, variables=(), providers=(), sync="synced", up_state="running"):
        self.projects = {
            "0": {"sonarr": {"id": "p1", "env": SONARR_ENV, "compose": SONARR_COMPOSE, "status": "running"},
                  "radarr": {"id": "p2", "env": RADARR_ENV, "compose": RADARR_COMPOSE, "status": "running"},
                  "arcane-cli-mcp": {"id": "p9", "env": f"ARCANE_API_KEY={API_KEY}\n", "compose": RADARR_COMPOSE,
                                     "status": "running"}},
            "2": {"taken": {"id": "p7", "env": "", "compose": RADARR_COMPOSE, "status": "running"}},
        }
        self.transfer = transfer if isinstance(transfer, dict) else {}
        self.default_transfer = transfer if isinstance(transfer, str) else "success"
        self.corrupt = corrupt
        self.variables = [dict(v) for v in variables]
        self.providers = providers  # a list, or the HTTP status the endpoint answers with
        self.sync = sync
        self.up_state = up_state
        self.calls = []
        self.files = []
        self.activities = {}

    @staticmethod
    def ok(data):
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps({"success": True, "data": data}))

    @staticmethod
    def err(msg, data=None):
        return SimpleNamespace(returncode=1, stderr=f"Error\n{msg}", stdout=json.dumps(data) if data else "")

    def _find(self, env, ref):
        for name, p in self.projects[env].items():
            if p["id"] == ref or name == ref:
                return name, p
        return None, None

    def __call__(self, argv, **kw):
        args = argv[4:]
        args = [a for a in args if a not in ("--json", "--yes")]
        env = None
        if args[0] != "variables" and "--agent" in args:
            i = len(args) - 1 - args[::-1].index("--agent")
            env, args = args[i + 1], args[:i] + args[i + 2:]
        self.calls.append((env, args))
        verb = " ".join(args[:2])
        if verb in ("agents list", "environments list"):
            return self.ok([{"id": "0", "name": "unraid"}, {"id": "2", "name": "nas2"}])
        if verb == "projects get":
            name, p = self._find(env, args[2])
            return self.ok({"id": p["id"], "name": name, "status": p["status"]}) if p else self.err("not found")
        if verb == "projects list":
            return self.ok([{"id": p["id"], "name": n, "status": p["status"]} for n, p in self.projects[env].items()])
        if verb in ("projects copy", "projects move"):
            name, p = self._find(env, args[2])
            dst, new = args[args.index("--to") + 1], args[args.index("--name") + 1]
            assert "--start=false" in args
            if new in self.projects[dst]:
                return self.err(f"project {args[1]} blocked by preflight checks", {"allowed": False, "checks": [
                    {"code": "name_conflict", "severity": "error", "message": "name taken"}]})
            target_env = p["env"] if self.corrupt != name else p["env"].replace(DB, "different-value-999")
            self.projects[dst][new] = {"id": f"t-{new}", "env": target_env, "compose": p["compose"],
                                       "status": "stopped"}
            if args[1] == "move":
                p["status"] = "stopped"
            act = f"act-{name}"
            self.activities[act] = ["running", self.transfer.get(name, self.default_transfer)]
            return self.ok({"activityId": act})
        if verb == "activities get":
            queue = self.activities[args[2]]
            status = queue.pop(0) if len(queue) > 1 else queue[0]
            return self.ok({"activity": {"id": args[2], "status": status,
                                         **({"error": "upload failed"} if status == "failed" else {})},
                            "messages": []})
        if verb == "activities list":
            return self.ok([])
        if verb == "projects update":
            name, p = self._find(env, args[2])
            for flag, key in (("--env-file", "env"), ("-f", "compose")):
                if flag in args:
                    path = args[args.index(flag) + 1]
                    p[key] = open(path).read()
                    self.files.append((name, key, p[key], oct(os.stat(path).st_mode & 0o777)))
            return self.ok({"id": p["id"], "envContent": p["env"]})
        if verb == "projects up":
            name, p = self._find(env, args[2])
            p["status"] = "running"
            return self.ok({"ok": True})
        if verb == "containers list":
            rows = [{**ctr(f"{n}-app-1", project=n, state=self.up_state),
                     **({} if self.up_state == "running" else {"status": "Exited (1) 5 seconds ago"})}
                    for n, p in self.projects[env].items() if p["status"] == "running"]
            return self.ok(rows)
        if verb == "variables list":
            return self.ok([v for v in self.variables if not v.get("isSecret")])  # as arcane-cli 3.4 does
        if verb == "variables create":
            self.variables.append({"id": f"v{len(self.variables)}", "key": args[args.index("--key") + 1],
                                   "value": args[args.index("--value") + 1],
                                   "environmentIds": [args[args.index("--agent") + 1]], "allEnvironments": False})
            return self.ok({"variable": self.variables[-1]})
        if verb == "variables sync":
            return self.ok([{"environmentId": "2", "status": self.sync}])
        raise AssertionError(f"unexpected command {args}")

    def api(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/variables":
            return httpx.Response(200, json={"success": True, "data": self.variables})
        if request.url.path == "/api/variables/providers":
            if isinstance(self.providers, int):
                return httpx.Response(self.providers, json={"success": False})
            return httpx.Response(200, json={"success": True, "data": list(self.providers)})
        parts = request.url.path.split("/")  # /api/agents/<env>/projects/<id>/compose
        env, pid = parts[3], parts[5]
        for p in self.projects.get(env, {}).values():
            if p["id"] == pid:
                return httpx.Response(200, json={"success": True, "data": {
                    "envContent": p["env"], "composeContent": p["compose"], "composeFileName": "compose.yaml"}})
        return httpx.Response(404)

    def ran(self, *verbs):
        return [(e, a) for e, a in self.calls if " ".join(a[:2]) in verbs]


@pytest.fixture
def setup(tmp_path, monkeypatch):
    def build(generation="3", **fake_kw):
        settings = make_settings(tmp_path, cli_generation=generation, self_project="arcane-cli-mcp")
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
        clock = {"t": 0.0}
        tick = lambda n: clock.__setitem__("t", clock["t"] + n)  # noqa: E731
        seq = UpdateSequence(runner, None, audit, sleep=tick, clock=lambda: clock["t"])
        mig = ProjectMigrate(runner, editor, tools, seq, audit, sleep=tick, clock=lambda: clock["t"])
        return mig, fake, stream, settings
    return build


def leaks(result, stream, settings):
    seen = json.dumps(result) + stream.getvalue()
    if settings.audit_log_path.exists():
        seen += settings.audit_log_path.read_text()
    return [v for v in VALUES + [API_KEY] if v in seen]


# -- .env text -------------------------------------------------------------------------------------------------

def test_value_line_keeps_references_live_and_everything_else_literal():
    assert value_line("CONFIG", "${APPDATA}/sonarr") == 'CONFIG="${APPDATA}/sonarr"'
    assert read_env(value_line("CONFIG", "${APPDATA}/sonarr"))[1] == {"CONFIG"}  # interpolated by compose
    assert value_line("P", "/mnt/tank/appdata") == "P=/mnt/tank/appdata"
    assert value_line("P", "$HOME/x") == "P='$HOME/x'"  # not a ${NAME} reference: literal
    assert value_line("P", '${A}"x') == "P='${A}\"x'"
    assert value_line("P", "a\nb") is None


def test_edit_env_sets_unsets_and_appends():
    out = edit_env("# top\nA=1\nB=2\nA=3\nC=4\n", {"A": "A=new", "D": "D=d"}, {"C"})
    assert out == "# top\nB=2\nA=new\n\n# Set by arcane_project_migrate\nD=d\n"


# -- planning --------------------------------------------------------------------------------------------------

def test_preview_runs_nothing_and_shows_names_values_and_diff(setup):
    mig, fake, stream, settings = setup()
    res = mig.run(["sonarr", {"project": "radarr", "env_set": {"TZ": "Europe/Berlin"}}], "nas2",
                  env_set={"APPDATA": "/mnt/tank/appdata"}, compose_replace={"/mnt/user/appdata": "${APPDATA}"},
                  global_vars={"MEDIA": "/mnt/tank/media"})
    assert res["needs_confirmation"] and not res["ok"]
    assert not fake.ran("projects move", "projects copy", "projects update", "variables create")
    sonarr, radarr = res["plan"]
    assert sonarr["env"]["set"] == [{"key": "APPDATA", "value": "/mnt/tank/appdata", "action": "changed"}]
    assert {r["key"]: r["action"] for r in radarr["env"]["set"]} == {"APPDATA": "added", "TZ": "changed"}
    assert "+      - ${APPDATA}/sonarr:/config" in sonarr["compose"]["diff"]
    assert sonarr["compose"]["replacements"] == [{"from": "/mnt/user/appdata", "to": "${APPDATA}", "count": 1}]
    assert res["global_vars"] == [{"key": "MEDIA", "value": "/mnt/tank/media", "action": "create"}]
    assert res["volumes"] is True and res["target_env_id"] == "2"
    assert leaks(res, stream, settings) == []


def test_diff_lines_never_show_a_stored_value(setup):
    mig, fake, stream, settings = setup()
    # An inline secret under a name the redactor doesn't know, on a line the replacement changes.
    fake.projects["0"]["sonarr"]["compose"] = SONARR_COMPOSE + f"    command: --data /mnt/user/appdata --key {ODD}\n"
    res = mig.run(["sonarr"], "nas2", compose_replace={"/mnt/user/appdata": "/mnt/tank/appdata"})
    assert res["needs_confirmation"]
    diff = res["plan"][0]["compose"]["diff"]
    assert "--data /mnt/tank/appdata --key [REDACTED]" in diff
    assert leaks(res, stream, settings) == []


@pytest.mark.parametrize("kw,needle", [
    ({"env_set": {"DB_PASSWORD": "x"}}, "look like credentials"),
    ({"global_vars": {"API_TOKEN": "x"}}, "look like credentials"),
    ({"env_set": {"bad-name": "x"}}, "not a valid variable name"),
    ({"env_set": {"A": "x"}, "env_unset": ["A"]}, "both set and unset"),
    ({"mode": "teleport"}, 'mode must be "copy" or "move"'),
    ({"to": "unraid"}, "same agent"),
])
def test_bad_arguments_are_refused(setup, kw, needle):
    mig, fake, _, _ = setup()
    res = mig.run(["sonarr"], kw.pop("to", "nas2"), **kw)
    assert not res["ok"] and needle in res["error"]
    assert not fake.ran("projects move", "projects copy")


def test_needs_arcane_v3(setup):
    mig, _, _, _ = setup(generation="2")
    assert "v3.1" in mig.run(["sonarr"], "nas2")["error"]


def test_refuses_self_name_conflicts_and_host_level_edits(setup):
    mig, fake, _, _ = setup()
    res = mig.run(["arcane-cli-mcp", {"project": "radarr", "name": "taken"}, "sonarr", "missing"], "nas2",
                  compose_replace={"/mnt/user/appdata/sonarr": "/var/run/docker.sock"}, confirm=True)
    reasons = {r["project"]: r["reason"] for r in res["refused"]}
    assert "own project" in reasons["arcane-cli-mcp"]
    assert "already has a project named 'taken'" in reasons["radarr"]
    assert "control of the Docker host" in reasons["sonarr"]
    assert "missing" in reasons
    assert not res["ok"] and not fake.ran("projects move", "projects copy", "variables create")


def test_global_var_already_scoped_to_the_target_is_refused(setup):
    mig, fake, _, _ = setup(variables=[{"id": "v1", "key": "APPDATA", "value": "/old", "environmentIds": ["2"],
                                        "allEnvironments": False}])
    res = mig.run(["sonarr"], "nas2", global_vars={"APPDATA": "/mnt/tank/appdata"}, confirm=True)
    assert res["refused"][0]["global_var"] == "APPDATA" and not fake.ran("projects move")


def test_secret_global_scoped_to_the_target_is_refused(setup):
    mig, fake, _, _ = setup(variables=[{"id": "v1", "key": "APPDATA", "value": "", "isSecret": True,
                                        "environmentIds": ["2"], "allEnvironments": False}])
    res = mig.run(["sonarr"], "nas2", global_vars={"APPDATA": "/mnt/tank/appdata"}, confirm=True)
    assert res["refused"][0]["global_var"] == "APPDATA"
    assert not fake.ran("projects move", "variables create")


TAG = {"linuxserver/radarr": "linuxserver/radarr:${RADARR_TAG}"}


def test_secret_globals_and_provider_keys_count_as_set_on_the_target(setup):
    secret = {"id": "v1", "key": "RADARR_TAG", "value": "", "isSecret": True, "allEnvironments": True}
    mig, _, _, _ = setup(variables=[secret])
    assert "warnings" not in mig.run(["radarr"], "nas2", compose_replace=TAG)["plan"][0]
    provider = {"id": "p1", "enabled": True, "environmentIds": ["2"], "lastKeys": ["RADARR_TAG"]}
    mig, _, _, _ = setup(providers=[provider])
    assert "warnings" not in mig.run(["radarr"], "nas2", compose_replace=TAG)["plan"][0]
    for other in ({**provider, "enabled": False}, {**provider, "environmentIds": ["0"]}):
        mig, _, _, _ = setup(providers=[other])
        assert "RADARR_TAG" in mig.run(["radarr"], "nas2", compose_replace=TAG)["plan"][0]["warnings"][0]


@pytest.mark.parametrize("status", [403, 404])
def test_servers_or_keys_without_secret_providers_still_plan(setup, status):
    mig, _, _, _ = setup(providers=status)
    res = mig.run(["radarr"], "nas2", compose_replace=TAG)
    assert res["needs_confirmation"] and "RADARR_TAG" in res["plan"][0]["warnings"][0]


def test_unreadable_global_variables_stop_the_plan(setup, monkeypatch):
    mig, fake, _, _ = setup()
    monkeypatch.setattr(mig.editor.api._client, "get", lambda *a, **k: httpx.Response(
        403, request=httpx.Request("GET", "http://arcane.test/api/variables")))
    res = mig.run(["sonarr"], "nas2", confirm=True)
    assert not res["ok"] and "HTTP 403" in res["error"] and not fake.ran("projects move")


def test_warns_about_references_nothing_sets(setup):
    mig, _, _, _ = setup()
    tag = {"linuxserver/radarr": "linuxserver/radarr:${RADARR_TAG}"}
    res = mig.run(["radarr"], "nas2", compose_replace=tag)
    assert any("RADARR_TAG" in w for w in res["plan"][0]["warnings"])
    res = mig.run(["radarr"], "nas2", compose_replace=tag, global_vars={"RADARR_TAG": "5.2"})
    assert "warnings" not in res["plan"][0]
    res = mig.run(["radarr"], "nas2", compose_replace=tag, env_set={"RADARR_TAG": "5.2"})
    assert "warnings" not in res["plan"][0]


# -- running ---------------------------------------------------------------------------------------------------

def test_moves_edits_and_starts_one_at_a_time(setup):
    mig, fake, stream, settings = setup()
    res = mig.run(["sonarr", "radarr"], "nas2", compose_replace={"/mnt/user/appdata": "${APPDATA}"},
                  env_unset=["APPDATA"], global_vars={"APPDATA": "/mnt/tank/appdata"}, confirm=True)
    assert res["ok"], res
    assert [r["status"] for r in res["results"]] == ["done", "done"]
    order = [(e, a[:2]) for e, a in fake.calls if a[:2] in (["variables", "create"], ["projects", "move"],
                                                            ["projects", "update"], ["projects", "up"])]
    assert order == [(None, ["variables", "create"]),
                     ("0", ["projects", "move"]), ("2", ["projects", "update"]), ("2", ["projects", "up"]),
                     ("0", ["projects", "move"]), ("2", ["projects", "update"]), ("2", ["projects", "up"])]
    create = fake.ran("variables create")[0][1]
    assert create[create.index("--agent") + 1] == "2" and "--inject" not in create
    target = fake.projects["2"]["sonarr"]
    assert "${APPDATA}/sonarr:/config" in target["compose"]
    assert "APPDATA" not in read_env(target["env"])[0] and DB in target["env"]  # secrets kept, server-side
    assert fake.projects["0"]["sonarr"]["status"] == "stopped" and target["status"] == "running"
    assert all(mode == "0o600" for *_, mode in fake.files)
    assert res["results"][0]["env_check"] == {"checked": True, "same": 4, "differ": [], "missing": []}
    assert "roll back" in res["results"][0]["source"]
    assert leaks(res, stream, settings) == []


def test_copy_keeps_the_source_and_can_leave_targets_stopped(setup):
    mig, fake, _, _ = setup()
    res = mig.run(["radarr"], "nas2", mode="copy", start=False, env_set={"CONFIG": "${APPDATA}/radarr"},
                  confirm=True)
    assert res["ok"] and res["results"][0]["note"].startswith("left stopped")
    move = fake.ran("projects copy")[0][1]
    assert "--volumes=false" in move and "--start=false" in move
    assert fake.projects["0"]["radarr"]["status"] == "running"
    assert 'CONFIG="${APPDATA}/radarr"' in fake.projects["2"]["radarr"]["env"]
    assert not fake.ran("projects up")


def test_stops_at_the_first_failed_transfer(setup):
    mig, fake, _, _ = setup(transfer={"sonarr": "failed"})
    res = mig.run(["sonarr", "radarr"], "nas2", confirm=True)
    assert not res["ok"] and res["stopped"]["project"] == "sonarr" and res["not_run"] == ["radarr"]
    assert res["results"][0]["status"] == "transfer failed"
    assert len(fake.ran("projects move")) == 1 and not fake.ran("projects update", "projects up")


def test_preflight_refusal_reports_checks(setup):
    mig, fake, _, _ = setup()
    fake.projects["2"]["radarr"] = {"id": "late", "env": "", "compose": RADARR_COMPOSE, "status": "running"}
    mig._project_names = lambda env: set()  # the name was free when the plan was made
    res = mig.run(["radarr"], "nas2", confirm=True)
    assert res["results"][0]["status"] == "transfer refused"
    assert res["results"][0]["checks"][0]["code"] == "name_conflict"


def test_env_mismatch_stops_before_editing_or_starting(setup):
    mig, fake, stream, settings = setup(corrupt="sonarr")
    res = mig.run(["sonarr"], "nas2", env_set={"TZ": "Europe/Berlin"}, confirm=True)
    result = res["results"][0]
    assert result["status"] == "env mismatch" and result["env_check"]["differ"] == ["DB_PASSWORD"]
    assert not fake.ran("projects update", "projects up")
    assert leaks(res, stream, settings) == []


def test_unhealthy_target_stops_the_run(setup):
    mig, fake, _, _ = setup(up_state="exited")
    res = mig.run(["radarr", "sonarr"], "nas2", confirm=True)
    assert res["results"][0]["status"] == "unhealthy after start" and res["not_run"] == ["sonarr"]


def test_global_var_sync_failure_stops_before_any_transfer(setup):
    mig, fake, _, _ = setup(sync="error")
    res = mig.run(["radarr"], "nas2", global_vars={"APPDATA": "/x"}, confirm=True)
    assert res["stopped"]["step"] == "global_vars" and not fake.ran("projects move")


def test_read_only_mode_refuses(setup, tmp_path):
    mig, fake, _, _ = setup()
    mig.settings = mig.settings.__class__(**{**mig.settings.__dict__, "readonly": True})
    assert mig.run(["radarr"], "nas2", confirm=True)["blocked"]


def test_globals_are_resolved_for_the_host_safety_check(setup):
    mig, fake, _, _ = setup()
    res = mig.run(["radarr"], "nas2", compose_replace={"/mnt/user/appdata/radarr": "${SOCK}"},
                  global_vars={"SOCK": "/var/run/docker.sock"})
    assert "control of the Docker host" in res["refused"][0]["reason"]
    res = mig.run(["radarr"], "nas2", compose_replace={"/mnt/user/appdata": "${NOWHERE}"})
    assert "Pass the variable in global_vars or env_set" in res["refused"][0]["reason"]
    # An env_set value alone can point an unchanged ${VAR} mount somewhere dangerous, too.
    fake.projects["0"]["radarr"]["compose"] = RADARR_COMPOSE.replace("/mnt/user/appdata/radarr", "${CFG}")
    fake.projects["0"]["radarr"]["env"] = "CFG=/mnt/user/appdata/radarr\n"
    res = mig.run(["radarr"], "nas2", env_set={"CFG": "/etc"})
    assert "control of the Docker host" in res["refused"][0]["reason"]


def test_references_between_known_values_are_resolved_for_the_check(setup):
    assert resolved({"APPDATA": "/mnt/tank"}, 'CFG="${APPDATA}/radarr"\nX=${Y}\n') == {
        "APPDATA": "/mnt/tank", "CFG": "/mnt/tank/radarr", "X": "${Y}"}
    assert resolved({}, 'A="${B}"\nB="${A}"\n')["A"].startswith("${")  # a cycle stays unresolved
    mig, fake, _, _ = setup()
    fake.projects["0"]["radarr"]["compose"] = RADARR_COMPOSE.replace("/mnt/user/appdata/radarr", "${CFG}")
    fake.projects["0"]["radarr"]["env"] = "CFG=/mnt/user/appdata/radarr\n"
    res = mig.run(["radarr"], "nas2", env_set={"CFG": "${APPDATA}/radarr"}, global_vars={"APPDATA": "/mnt/tank"})
    assert res["needs_confirmation"] and not res["refused"]
    res = mig.run(["radarr"], "nas2", env_set={"CFG": "${APPDATA}"}, global_vars={"APPDATA": "/etc"})
    assert "control of the Docker host" in res["refused"][0]["reason"]
