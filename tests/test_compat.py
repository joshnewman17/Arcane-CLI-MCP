"""Arcane v2 / v3 compatibility: server detection, CLI selection, and the v3 command surface."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from arcane_mcp import cli as cli_mod
from arcane_mcp import compat as compat_mod
from arcane_mcp import policy
from arcane_mcp.api import ApiClient
from arcane_mcp.audit import AuditLog, Redactor
from arcane_mcp.cli import CliRunner
from arcane_mcp.compat import GEN2, GEN3, Compat, CompatError, generation_for_major, parse_major
from arcane_mcp.config import ConfigError, load_settings

from .conftest import make_settings


def server(routes: dict[str, tuple[int, str]]):
    """A fake Arcane server: ``{path: (status, body)}``; anything else is the web UI's 200 HTML."""
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        status, body = routes.get(request.url.path, (200, "<html>Arcane</html>"))
        return httpx.Response(status, text=body)

    return httpx.MockTransport(handler), calls


def v(version: str) -> dict[str, tuple[int, str]]:
    return {"/api/version": (200, json.dumps({"currentVersion": version}))}


def auto(tmp_path, transport, *, v2="/bin/cli-v2", v3="/bin/cli-v3", **kw) -> Compat:
    s = make_settings(tmp_path, cli_generation="auto", cli_path_v2=v2, cli_path_v3=v3, **kw)
    return Compat(s, transport=transport, cli_version=lambda p: None)


# -- helpers -------------------------------------------------------------------


@pytest.mark.parametrize("text,major", [("3.0.0", 3), ("v2.17.3", 2), ("v3.1.0-rc.1", 3), ("next", None), ("", None),
                                        (None, None), ("dev-abc", None)])
def test_parse_major(text, major):
    assert parse_major(text) == major


def test_generation_for_major():
    assert generation_for_major(1) is GEN2 and generation_for_major(2) is GEN2
    assert generation_for_major(3) is GEN3 and generation_for_major(4) is GEN3


# -- server detection ------------------------------------------------------------


@pytest.mark.parametrize("version,gen,path", [("2.17.3", GEN2, "/bin/cli-v2"), ("v3.0.0", GEN3, "/bin/cli-v3"),
                                              ("3.4.1", GEN3, "/bin/cli-v3")])
def test_server_version_picks_cli(tmp_path, version, gen, path):
    transport, _ = server(v(version))
    r = auto(tmp_path, transport).resolve()
    assert (r.generation, r.cli_path, r.server_version, r.source) == (gen, path, version, "server")


def test_version_in_a_data_envelope(tmp_path):
    transport, _ = server({"/api/version": (200, json.dumps({"success": True, "data": {"currentVersion": "3.0.0"}}))})
    assert auto(tmp_path, transport).generation() is GEN3


@pytest.mark.parametrize("routes,gen", [
    ({"/api/version": (200, json.dumps({"currentVersion": "next", "displayVersion": "next"})),
      "/api/app/version": (200, json.dumps({"version": "next"}))}, GEN3),
    ({"/api/version": (200, json.dumps({"currentVersion": "dev"})),
      "/api/app-version": (200, json.dumps({"version": "dev"})),
      "/api/app/version": (404, "not found")}, GEN2),
])
def test_non_semver_build_is_told_apart_by_its_routes(tmp_path, routes, gen):
    transport, _ = server(routes)
    assert auto(tmp_path, transport).generation() is gen


def test_web_ui_html_is_not_mistaken_for_an_api_answer(tmp_path):
    # An unknown /api route may return the SPA's index.html with a 200; that must not count as v3.
    transport, _ = server({"/api/version": (200, json.dumps({"currentVersion": "dev"}))})
    r = auto(tmp_path, transport).resolve()
    assert r.source == "assumed" and r.note and "ARCANE_CLI_GENERATION" in r.note


def test_unreachable_server_assumes_the_newest_installed_cli(tmp_path):
    def boom(request):
        raise httpx.ConnectError("down")

    r = auto(tmp_path, httpx.MockTransport(boom)).resolve()
    assert (r.generation, r.source) == (GEN3, "assumed")
    only_v2 = auto(tmp_path, httpx.MockTransport(boom), v3=None).resolve()
    assert (only_v2.generation, only_v2.cli_path) == (GEN2, "/bin/cli-v2")


def test_newer_than_supported_uses_v3_with_a_note(tmp_path):
    transport, _ = server(v("4.0.0"))
    r = auto(tmp_path, transport).resolve()
    assert r.generation is GEN3 and "newer" in (r.note or "")


# -- binary selection --------------------------------------------------------------


def test_missing_cli_for_the_servers_major_is_a_clear_error(tmp_path):
    transport, _ = server(v("3.0.0"))
    with pytest.raises(CompatError) as e:
        auto(tmp_path, transport, v3=None).resolve()
    msg = str(e.value)
    assert "v3" in msg and "ARCANE_CLI_PATH_V3" in msg and "/bin/cli-v2" in msg
    assert isinstance(e.value, policy.PolicyError)  # reported like any other refusal


def test_single_legacy_binary_is_matched_by_its_own_version(tmp_path):
    transport, _ = server(v("2.17.3"))
    s = make_settings(tmp_path, cli_generation="auto", cli_path="/bin/arcane-cli")
    ok = Compat(s, transport=transport, cli_version=lambda p: 2)
    assert ok.cli_path() == "/bin/arcane-cli"
    wrong = Compat(s, transport=server(v("3.0.0"))[0], cli_version=lambda p: 2)
    with pytest.raises(CompatError):
        wrong.cli_path()


def test_legacy_binary_of_unknown_version_is_used_as_is(tmp_path):
    transport, _ = server(v("3.0.0"))
    s = make_settings(tmp_path, cli_generation="auto", cli_path="/bin/arcane-cli")
    r = Compat(s, transport=transport, cli_version=lambda p: None).resolve()
    assert (r.generation, r.cli_path) == (GEN3, "/bin/arcane-cli") and "unknown" in (r.note or "")


def test_pinned_generation_never_asks_the_server_or_the_binary(tmp_path):
    def boom(request):
        raise AssertionError("must not probe")

    s = make_settings(tmp_path, cli_generation="3", cli_path="/bin/arcane-cli")
    c = Compat(s, transport=httpx.MockTransport(boom), cli_version=lambda p: pytest.fail("must not run --version"))
    r = c.resolve()
    assert (r.generation, r.cli_path, r.source) == (GEN3, "/bin/arcane-cli", "forced")


def test_result_is_cached_and_rechecked_after_the_ttl(tmp_path):
    now = [0.0]
    answer = ["2.17.3"]
    calls: list[str] = []

    def handler(request):
        calls.append(request.url.path)
        return httpx.Response(200, json={"currentVersion": answer[0]})

    s = make_settings(tmp_path, cli_generation="auto", cli_path_v2="/bin/v2", cli_path_v3="/bin/v3")
    c = Compat(s, transport=httpx.MockTransport(handler), cli_version=lambda p: None, clock=lambda: now[0])
    assert c.generation() is GEN2 and c.generation() is GEN2
    assert calls == ["/api/version"]
    answer[0] = "3.0.0"  # the user upgrades Arcane while the MCP server keeps running
    now[0] = compat_mod.SUCCESS_TTL_S + 1
    assert c.generation() is GEN3
    assert len(calls) == 2


def test_failed_probe_is_retried_soon(tmp_path):
    now = [0.0]
    up = [False]

    def handler(request):
        if not up[0]:
            raise httpx.ConnectError("down")
        return httpx.Response(200, json={"currentVersion": "2.17.3"})

    s = make_settings(tmp_path, cli_generation="auto", cli_path_v2="/bin/v2", cli_path_v3="/bin/v3")
    c = Compat(s, transport=httpx.MockTransport(handler), cli_version=lambda p: None, clock=lambda: now[0])
    assert c.resolve().source == "assumed"
    up[0], now[0] = True, compat_mod.FAILURE_TTL_S + 1
    assert c.resolve().source == "server" and c.generation() is GEN2


# -- argument and path translation ------------------------------------------------------


def test_translate_args_uses_the_servers_word(tmp_path):
    c = Compat(make_settings(tmp_path, cli_generation="3"))
    assert c.translate_args(["environments", "list"])[0] == ["agents", "list"]
    assert "agents" in c.translate_args(["environments", "list"])[1]
    assert c.translate_args(["agents", "list"]) == (["agents", "list"], None)
    assert c.translate_args(["containers", "list"]) == (["containers", "list"], None)
    v2 = Compat(make_settings(tmp_path, cli_generation="2"))
    assert v2.translate_args(["agents", "get", "0"])[0] == ["environments", "get", "0"]


@pytest.mark.parametrize("gen,given,expected", [
    ("3", "/api/environments", "/api/agents"),
    ("3", "/api/environments/0/containers", "/api/agents/0/containers"),
    ("3", "/api/agents/0/projects", "/api/agents/0/projects"),
    ("2", "/api/agents/0/projects", "/api/environments/0/projects"),
    ("2", "/api/environments", "/api/environments"),
    ("3", "/api/environmentsX/1", "/api/environmentsX/1"),
    ("3", "/api/openapi.json", "/api/openapi.json"),
])
def test_api_path(tmp_path, gen, given, expected):
    assert Compat(make_settings(tmp_path, cli_generation=gen)).api_path(given) == expected


# -- the runner against a v3 server -------------------------------------------------------


class FakeRun:
    def __init__(self, stdout="{}"):
        self.stdout, self.calls = stdout, []

    def __call__(self, argv, **kw):
        self.calls.append(SimpleNamespace(argv=list(argv), **kw))
        return subprocess.CompletedProcess(argv, 0, self.stdout, "")

    @property
    def last(self):
        return self.calls[-1]


@pytest.fixture
def v3_runner(tmp_path, monkeypatch):
    s = make_settings(tmp_path, cli_generation="3", cli_path="/opt/arcane-cli-v3")
    redactor = Redactor(s.secrets())
    fake = FakeRun()
    monkeypatch.setattr(cli_mod.subprocess, "run", fake)
    runner = CliRunner(s, redactor, AuditLog(s.audit_log_path, redactor, io.StringIO()))
    return runner, fake


def test_v3_runner_selects_the_agent_with_the_agent_flag(v3_runner):
    runner, fake = v3_runner
    r = runner.run(["containers", "list"], env_id="2")
    assert r["ok"] is True
    argv = fake.last.argv
    assert argv[0] == "/opt/arcane-cli-v3"
    assert argv[-3:] == ["--agent", "2", "--json"] and "--env" not in argv


def test_v3_never_runs_without_an_agent_for_environment_scoped_commands(v3_runner):
    # Without --agent the v3 CLI fans out to every agent; the default environment must always be passed.
    runner, fake = v3_runner
    runner.run(["projects", "down", "web"], confirm=True)
    argv = fake.last.argv
    assert argv[argv.index("--agent") + 1] == "0" and "--yes" in argv


def test_v3_known_envs_use_the_agents_group(v3_runner):
    runner, fake = v3_runner
    fake.stdout = json.dumps({"data": [{"id": "0", "name": "local"}, {"id": "2", "name": "nas"}]})
    assert runner.resolve_env("nas") == "2"
    assert fake.last.argv[-4:] == ["agents", "list", "--all", "--json"]


def test_environments_tool_works_on_v3(v3_runner):
    runner, fake = v3_runner
    fake.stdout = json.dumps({"data": [{"id": "0", "name": "local", "status": "online", "x": 1}]})
    out = runner.environments()
    assert out["environments"] == [{"id": "0", "name": "local", "status": "online"}]
    assert "agents" in fake.last.argv and "--agent" not in fake.last.argv  # `agents` is a global group


def test_environments_command_is_translated_for_v3(v3_runner):
    runner, fake = v3_runner
    r = runner.run(["environments", "get", "2"])
    assert r["ok"] is True and "agents" in r["compat_note"]
    assert fake.last.argv[fake.last.argv.index("get") - 1] == "agents"


@pytest.mark.parametrize("args", [["admin", "events", "list"], ["agents", "list"], ["registries", "list"]])
def test_global_groups_get_no_agent_flag_on_v3(v3_runner, args):
    # `admin oidc|federated create` have their own --agent (a role scope) that a root one would silently fill in.
    runner, fake = v3_runner
    runner.run(args, confirm=True)
    assert fake.calls and "--agent" not in fake.last.argv


def test_no_matching_cli_is_reported_not_raised(tmp_path):
    s = make_settings(tmp_path, cli_generation="auto", cli_path_v2="/bin/v2")
    transport, _ = server(v("3.0.0"))
    redactor = Redactor(s.secrets())
    runner = CliRunner(s, redactor, AuditLog(s.audit_log_path, redactor, io.StringIO()),
                       compat=Compat(s, transport=transport, cli_version=lambda p: None))
    r = runner.run(["containers", "list"])
    assert r["ok"] is False and "ARCANE_CLI_PATH_V3" in r["error"]
    assert runner.environments()["ok"] is False
    code, _, err, _ = runner.exec(runner.base_argv() + ["doctor"], 5)  # help/doctor/compose paths fail the same way
    assert code == 127 and "ARCANE_CLI_PATH_V3" in err


def test_doctor_reports_which_cli_was_chosen(v3_runner):
    runner, fake = v3_runner
    fake.stdout = json.dumps({"healthy": True})
    out = runner.doctor()
    assert out["cli"]["generation"] == "v3" and out["cli"]["cli_path"] == "/opt/arcane-cli-v3"


# -- policy for the v3 command surface -------------------------------------------------------


def ev(*args, confirm=False, readonly=False):
    return policy.evaluate(list(args), confirm=confirm, readonly=readonly)


@pytest.mark.parametrize("args", [("agents", "create", "--name", "x"), ("agents", "update", "1", "--name", "y"),
                                  ("settings", "set", "k", "v"), ("environments", "update", "1")])
def test_host_and_settings_changes_stay_blocked_on_v3(args):
    assert ev(*args, confirm=True).decision is policy.Decision.BLOCK


@pytest.mark.parametrize("args", [("agents", "list"), ("agents", "get", "1"), ("agents", "test", "1"),
                                  ("agents", "version", "1"), ("gitops", "history", "x"), ("gitops", "preview", "x")])
def test_v3_read_commands_are_readonly(args):
    assert ev(*args, readonly=True).decision is policy.Decision.ALLOW


@pytest.mark.parametrize("args", [("agents", "delete", "1"), ("agents", "tunnel", "restart", "1"),
                                  ("gitops", "resolve", "x")])
def test_v3_mutations_need_confirmation(args):
    assert ev(*args).decision is policy.Decision.NEEDS_CONFIRM
    assert ev(*args, readonly=True).decision is policy.Decision.BLOCK


def test_agent_flag_is_rejected_like_env():
    for flag in ("--agent", "--env"):
        for args in (("containers", "list", flag, "9"), ("containers", "list", f"{flag}=9")):
            with pytest.raises(policy.PolicyError, match="env_id"):
                ev(*args)
    # a different flag that merely starts with the word is not the root flag
    assert ev("jobs", "schedules", "update", "--agent-health-interval", "* * * * *",
              confirm=True).decision is policy.Decision.ALLOW


def test_gitops_resolve_short_f_means_force_not_file():
    d = ev("gitops", "resolve", "sync1", "-f", confirm=True)
    assert d.decision is policy.Decision.ALLOW and "-f" in d.stripped


# -- the read-only API client against a v3 server --------------------------------------------


def test_api_client_asks_a_v3_server_for_agents_paths(tmp_path):
    seen: list[str] = []

    def handler(request):
        seen.append(request.url.path)
        return httpx.Response(200, json=[])

    s = make_settings(tmp_path, cli_generation="3")
    redactor = Redactor(s.secrets())
    api = ApiClient(s, redactor, AuditLog(s.audit_log_path, redactor, io.StringIO()),
                    transport=httpx.MockTransport(handler))
    assert api.get("/api/environments")["ok"] is True
    assert api.get("/api/environments/0/containers")["ok"] is True
    api.get_private("/api/environments/0/projects/p/compose")
    assert seen == ["/api/agents", "/api/agents/0/containers", "/api/agents/0/projects/p/compose"]


def test_api_client_keeps_v2_paths_for_a_v2_server(tmp_path):
    seen: list[str] = []

    def handler(request):
        seen.append(request.url.path)
        return httpx.Response(200, json=[])

    s = make_settings(tmp_path, cli_generation="2")
    redactor = Redactor(s.secrets())
    api = ApiClient(s, redactor, AuditLog(s.audit_log_path, redactor, io.StringIO()),
                    transport=httpx.MockTransport(handler))
    api.get("/api/agents/0/containers")
    assert seen == ["/api/environments/0/containers"]


# -- settings ---------------------------------------------------------------------------------


BASE_ENV = {"ARCANE_URL": "http://arcane:3552", "ARCANE_API_KEY": "k"}


def test_settings_defaults_and_overrides(monkeypatch):
    monkeypatch.setattr(compat_mod.__dict__.get("shutil", __import__("shutil")), "which", lambda name: None)
    s = load_settings(BASE_ENV)
    assert (s.cli_generation, s.cli_path_v2, s.cli_path_v3) == ("auto", None, None)
    s = load_settings({**BASE_ENV, "ARCANE_CLI_PATH_V2": "/a/v2", "ARCANE_CLI_PATH_V3": "/a/v3",
                       "ARCANE_CLI_GENERATION": "v3"})
    assert (s.cli_generation, s.cli_path_v2, s.cli_path_v3) == ("3", "/a/v2", "/a/v3")


def test_bad_generation_is_rejected():
    with pytest.raises(ConfigError, match="ARCANE_CLI_GENERATION"):
        load_settings({**BASE_ENV, "ARCANE_CLI_GENERATION": "4"})


def test_cli_path_helper_reads_the_binary_version(tmp_path):
    fake = tmp_path / "arcane-cli"
    fake.write_text("#!/bin/sh\necho 'Arcane CLI version: 3.0.0'\n")
    fake.chmod(0o755)
    assert compat_mod._cli_major_from_binary(str(fake)) == 3
    assert compat_mod._cli_major_from_binary(str(tmp_path / "missing")) is None
    assert Path(fake).exists()
