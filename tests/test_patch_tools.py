"""The image patching write tools and the arcane-cli commands behind them."""

import io
import json
import subprocess
from types import SimpleNamespace

import pytest
from mcp import Client

from arcane_mcp import patching, policy
from arcane_mcp import server as server_mod
from arcane_mcp.audit import AuditLog, Redactor
from arcane_mcp.caller import Caller, bound
from arcane_mcp.cli import CliRunner
from arcane_mcp.config import write_cli_config
from arcane_mcp.patch_cli import PatchCliError, check_write
from arcane_mcp.patch_tools import MAX_PATCH_BATCH, PatchTools, patched_ref, valid_cron
from arcane_mcp.writer import WriteRefused

from .conftest import make_settings
from .test_patching import REAL_FAILURES

MEALIE = "sha256:" + "a" * 64
NGINX = "sha256:" + "b" * 64
LOCAL = "sha256:" + "c" * 64
PINNED = "sha256:" + "d" * 64
TARGETS = {"data": [
    {"imageId": MEALIE, "imageRef": "ghcr.io/mealie-recipes/mealie:nightly", "fixableCount": 93, "totalCount": 102},
    {"imageId": NGINX, "imageRef": "nginx:1.27", "fixableCount": 7, "totalCount": 20,
     "lastPatch": {"id": "old", "status": "failed", "error": REAL_FAILURES["unsupported_os"],
                   "createdAt": "2026-12-21T03:00:00Z"}},
    {"imageId": LOCAL, "imageRef": "monarch-mcp-server:local", "fixableCount": 12, "totalCount": 64,
     "localOnly": True},
    {"imageId": PINNED, "imageRef": "ghcr.io/x/y@sha256:" + "e" * 64, "fixableCount": 1, "totalCount": 2},
], "pagination": {"totalItems": 4, "hasNextPage": False}}
SETTINGS = {"settings": [
    {"key": "imageAutoPatchEnabled", "value": "true"},
    {"key": "imagePatchTimeoutSec", "value": "600"},
    {"key": "imageAutoPatchProjects", "value": '{"paperless":"approval"}'},
    {"key": "imagePatchAllPlatforms", "value": "false", "locked": True},
]}
DEPLOYMENTS = {"data": [
    {"id": "d-pend", "workload": "paperless/webserver", "status": "pending",
     "previousRef": "ghcr.io/paperless-ngx/paperless-ngx:latest",
     "patchedRef": "ghcr.io/paperless-ngx/paperless-ngx:latest-patched"},
    {"id": "d-dep", "workload": "web", "status": "deployed", "previousRef": "nginx:1.27",
     "patchedRef": "nginx:1.27-patched", "rollbackRef": "nginx:1.27-rollback"},
    {"id": "d-self", "workload": "arcane-cli-mcp/arcane-cli-mcp", "status": "pending",
     "previousRef": "ghcr.io/joshnewman17/arcane-cli-mcp:latest",
     "patchedRef": "ghcr.io/joshnewman17/arcane-cli-mcp:latest-patched"},
]}


IMAGES = {"data": [{"id": MEALIE, "repoTags": ["ghcr.io/mealie-recipes/mealie:nightly"],
                    "usedBy": [{"name": "mealie"}], "updateInfo": {"hasUpdate": True, "latestVersion": "v3"}}]}
WRITES = {("images", "patch"), ("updater", "patches", "approve"), ("updater", "patches", "reject"),
          ("updater", "patches", "rollback"), ("settings", "update"), ("jobs", "schedules", "update")}


class FakeArcane:
    """subprocess.run stand-in for arcane-cli v3.6: canned reads, recorded writes, patches that finish after a few
    polls."""

    def __init__(self, outcomes=None, polls_until_done=1):
        self.calls = []  # (args without the global flags, stdin)
        self.outcomes = outcomes or {}  # image id -> ("completed", packages) | ("failed", message)
        self.polls_until_done = polls_until_done
        self.records = {}
        self.polls = 0
        self.settings = json.loads(json.dumps(SETTINGS))
        self.fail = {}  # command words -> stderr

    def writes(self):
        return [(a, i) for a, i in self.calls if any(tuple(a[:len(w)]) == w for w in WRITES)]

    def __call__(self, argv, **kw):
        args = argv[4:]
        if args[:2] == ["agents", "list"]:
            return self._ok({"data": [{"id": "0", "name": "homelab"}]})
        assert args[-3:-1] == ["--agent", "0"] and args[-1] == "--json", args  # never without an agent
        args = args[:-3]
        stdin = kw.get("input")
        assert stdin is not None or kw.get("stdin") is subprocess.DEVNULL
        self.calls.append((args, json.loads(stdin) if stdin else None))
        for words, err in self.fail.items():
            if tuple(args[:len(words)]) == words:
                return SimpleNamespace(returncode=1, stdout="", stderr=f"  Error  \n\n{err}\n")
        match args:
            case ["images", "list", *_]:
                return self._ok(IMAGES)
            case ["images", "patches", "targets", *_]:
                return self._ok(TARGETS)
            case ["images", "patches", "list", *_]:
                self.polls += 1
                data = []
                for image_id, rec in self.records.values():
                    if self.polls >= self.polls_until_done:
                        status, extra = self.outcomes.get(image_id, ("completed", 4))
                        rec = {**rec, "status": status, "durationMs": 61000,
                               **({"packagesUpdated": extra} if status == "completed" else {"error": extra})}
                    data.append(rec)
                return self._ok({"data": data})
            case ["settings", "list"]:
                return self._ok(self.settings)
            case ["updater", "patches", "list"]:
                return self._ok(DEPLOYMENTS["data"])  # the real command prints the bare list
            case ["images", "patch", image_id, "--scan"]:
                rid = f"rec-{len(self.records) + 1}"
                rec = {"id": rid, "status": "patching", "originalImageId": image_id, "patchedRef": "x:patched"}
                self.records[rid] = (image_id, rec)
                return self._ok({"success": True, "data": rec})
            case ["updater", "patches", _, _, "--force"]:
                return self._ok({"success": True, "data": {"message": "Patch deployment updated"}})
            case ["settings", "update", "--file", "-"]:
                return self._ok({"settings": [{"key": k, "value": v} for k, v in json.loads(stdin).items()]})
            case ["jobs", "schedules", "update", _]:
                return self._ok({"success": True, "data": {}})
        raise AssertionError(f"unexpected command {args}")

    @staticmethod
    def _ok(data):
        return SimpleNamespace(returncode=0, stdout=json.dumps(data), stderr="")


@pytest.fixture
def settings(tmp_path):
    s = make_settings(tmp_path, cli_generation="3")
    write_cli_config(s)
    return s


@pytest.fixture
def use(monkeypatch):
    def install(fake):
        monkeypatch.setattr("arcane_mcp.cli.subprocess.run", fake)
        return fake
    return install


@pytest.fixture
def fake(use):
    return use(FakeArcane())


def build(settings, audit_stream=None):
    redactor = Redactor(settings.secrets())
    runner = CliRunner(settings, redactor, AuditLog(None, redactor, audit_stream or io.StringIO()))
    return PatchTools(runner, clock=iter(range(0, 10**6, 5)).__next__, sleep=lambda s: None)


@pytest.fixture
def tools(settings, fake):
    return build(settings)


# -- the allowlist ----------------------------------------------------------------------------------------------

CRON = "--image-auto-patch-interval="


@pytest.mark.parametrize("args,body", [
    (["images", "patch", MEALIE, "--scan"], None),
    (["updater", "patches", "approve", "0193f0c2-7b1e", "--force"], None),
    (["updater", "patches", "rollback", "d1", "--force"], None),
    (["settings", "update", "--file", "-"], {"imageAutoPatchDeploy": "true", "imageAutoPatchApproval": "true"}),
    (["jobs", "schedules", "update", CRON + "0 3 * * *"], None),
])
def test_allowlist_accepts_exactly_the_patching_writes(args, body):
    check_write(args, body)


@pytest.mark.parametrize("args,body", [
    ([], None),
    (["images", "patch", "nginx:1.27", "--scan"], None),
    (["images", "patch", MEALIE], None),
    (["images", "patch", MEALIE + "\n", "--scan"], None),
    (["images", "patch", MEALIE, "--scan", "--tag", "latest"], None),
    (["images", "remove", MEALIE], None),
    (["updater", "run"], None),
    (["updater", "patches", "delete", "d1", "--force"], None),
    (["updater", "patches", "approve", "--agent=other", "--force"], None),
    (["updater", "patches", "approve", "a/b", "--force"], None),
    (["updater", "patches", "approve", "d1", "--force"], {"x": "1"}),
    (["settings", "set", "imageAutoPatchEnabled", "true"], None),
    (["settings", "update", "--file", "/config/x"], {"imageAutoPatchEnabled": "true"}),
    (["settings", "update", "--file", "-", "--scope", "manager"], {"imageAutoPatchEnabled": "true"}),
    (["settings", "update", "--file", "-"], None),
    (["settings", "update", "--file", "-"], {}),
    (["settings", "update", "--file", "-"], {"authOidcClientSecret": "x"}),
    (["settings", "update", "--file", "-"], {"imageAutoPatchEnabled": "true", "autoUpdate": "true"}),
    (["settings", "update", "--file", "-"], {"imageAutoPatchEnabled": True}),
    (["settings", "update", "--file", "-"], {"imageAutoPatchInterval": "0 3 * * *"}),
    (["jobs", "schedules", "update", "--auto-update-interval=0 3 * * *"], None),
    (["jobs", "schedules", "update", CRON + "0 3 * * *", "--scheduled-prune-interval=* * * * *"], None),
    (["jobs", "schedules", "update", CRON], None),
])
def test_allowlist_refuses_everything_else(args, body):
    with pytest.raises(WriteRefused):
        check_write(args, body)


def test_writes_are_refused_before_running_and_audited(settings, fake):
    stream = io.StringIO()
    t = build(settings, stream)
    with pytest.raises(WriteRefused):
        t.cli.write("x", ["images", "remove", MEALIE], "0")
    with pytest.raises(WriteRefused):
        t.cli.update_settings("0", {"autoUpdate": "true"})
    assert fake.calls == []
    assert [json.loads(x)["outcome"] for x in stream.getvalue().splitlines()] == ["rejected", "rejected"]


def test_read_only_runs_only_read_only_commands(tools, fake):
    with pytest.raises(AssertionError):
        tools.cli.read(["images", "patch", MEALIE], "0")
    assert fake.calls == []


def test_writes_are_refused_in_read_only_modes(tmp_path, fake):
    ro = make_settings(tmp_path, readonly=True, cli_generation="3")
    write_cli_config(ro)
    with pytest.raises(WriteRefused, match="ARCANE_MCP_READONLY"):
        build(ro).cli.patch_image("0", MEALIE)
    rw = make_settings(tmp_path / "rw", cli_generation="3")
    write_cli_config(rw)
    t = build(rw)
    with bound(Caller("token:hermes", "token", readonly=True)):
        with pytest.raises(WriteRefused, match="MCP_AUTH_TOKEN_READONLY"):
            t.cli.patch_image("0", MEALIE)
        # And the tools refuse before planning anything.
        assert t.patch_images(["nginx:1.27"], "0", confirm=True)["blocked"] is True
        assert t.decide("d-pend", "approve", "0", confirm=True)["blocked"] is True
        assert t.change_settings("0", {"enabled": False}, confirm=True)["blocked"] is True
    assert fake.writes() == []


def test_arcane_v2_has_no_patching(tmp_path, use):
    s = make_settings(tmp_path, cli_generation="2")
    write_cli_config(s)
    fake = use(FakeArcane())
    t = build(s)
    with pytest.raises(PatchCliError, match="v3.4 or newer"):
        t.cli.read(["images", "patches", "list"], "0")
    with pytest.raises(WriteRefused, match="v3.4 or newer"):
        t.cli.patch_image("0", MEALIE)
    assert fake.calls == []


def test_writes_are_audited_with_the_caller(settings, fake):
    stream = io.StringIO()
    t = build(settings, stream)
    with bound(Caller("token:hermes", "token")):
        t.change_settings("0", {"enabled": False}, confirm=True)
    lines = [json.loads(x) for x in stream.getvalue().splitlines()]
    sent = next(x for x in lines if x.get("argv", [])[:2] == ["settings", "update"])
    assert sent["user"] == "token:hermes" and sent["keys"] == ["imageAutoPatchEnabled"] and sent["exit_code"] == 0
    assert any(x.get("tool") == "arcane_patch_settings" and "keys" in x and "argv" not in x for x in lines)


def test_cancelling_a_task_never_kills_a_write(settings, use, monkeypatch):
    """`tasks/cancel` stops arcane-cli, but Arcane recreates containers inside the approve request."""
    fake = use(FakeArcane())
    monkeypatch.setattr("arcane_mcp.cli.tasks_mod.current_job", lambda: object())
    monkeypatch.setattr("arcane_mcp.cli.tasks_mod.run_cancellable",
                        lambda *a: pytest.fail("a write must not be cancellable"))
    assert build(settings).cli.decide_deployment("0", "d-pend", "approve")["ok"] is True
    assert len(fake.writes()) == 1


def test_a_write_that_times_out_says_it_may_still_run(settings, use):
    def slow(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw["timeout"])
    use(slow)
    r = build(settings).cli.decide_deployment("0", "d-pend", "approve")
    assert r["ok"] is False and r["timed_out"] is True and "may still be working" in r["error"]


# -- arcane_patch_image ---------------------------------------------------------------------------------------

def test_patched_ref():
    assert patched_ref("nginx:1.27", "patched") == "nginx:1.27-patched"
    assert patched_ref("ghcr.io/a/b", "cve") == "ghcr.io/a/b:latest-cve"
    assert patched_ref("registry:5000/a/b", "p") == "registry:5000/a/b:latest-p"
    assert patched_ref("a/b@sha256:" + "e" * 64, "p") is None


def test_patch_preview_is_a_dry_run(tools, fake):
    r = tools.patch_images(["ghcr.io/mealie-recipes/mealie:nightly", "nginx:1.27", LOCAL[:19]], "0")
    assert r["needs_confirmation"] is True and r["ok"] is False and fake.writes() == []
    assert r["would_fix"] == 93 + 7 + 12
    mealie, nginx, local = r["plan"]
    assert mealie["patched_ref"] == "ghcr.io/mealie-recipes/mealie:nightly-patched"
    # A newer upstream image exists for mealie: the preview says to update instead, with the hand-off.
    assert mealie["recommend"] == "update" and "newer upstream image" in mealie["warnings"][0]
    assert mealie["update_handoffs"][0]["args"] == ["containers", "update", "mealie"]
    assert r["update_instead"] == ["ghcr.io/mealie-recipes/mealie:nightly"] and "consider updating" in r["reason"]
    assert "update" not in nginx
    assert nginx["last_failure"]["cause"] == "unsupported_os" and "retry doesn't fix" in nginx["warnings"][0]
    assert local["image"] == "monarch-mcp-server:local" and "local_build" in local["warnings"][0]
    assert "one at a time" in r["reason"]


def test_patch_refuses_non_targets_and_caps(tools, fake):
    r = tools.patch_images(["nginx:1.27", "redis:7", "nginx:1.27"], "0", confirm=True)
    assert r["ok"] is False and fake.writes() == []
    assert [x["image"] for x in r["refused"]] == ["redis:7", "nginx:1.27"]
    assert "not a patch target" in r["refused"][0]["reason"] and r["refused"][1]["reason"] == "listed twice"
    r = tools.patch_images(["x"] * (MAX_PATCH_BATCH + 1), "0", confirm=True)
    assert "At most" in r["error"]
    assert tools.patch_images([], "0")["ok"] is False
    assert tools.patch_images(["nginx:1.27"], "0", on_failure="maybe")["ok"] is False
    assert tools.patch_images(["nginx:1.27"], "nope")["ok"] is False


def test_patch_runs_one_at_a_time_and_waits(tools, fake):
    fake.polls_until_done = 2
    r = tools.patch_images(["ghcr.io/mealie-recipes/mealie:nightly", "nginx:1.27"], "0", confirm=True)
    assert r["ok"] is True and r["counts"] == {"completed": 2, "not_run": 0}
    assert [w[0] for w in fake.writes()] == [["images", "patch", i, "--scan"] for i in (MEALIE, NGINX)]
    assert r["results"][0]["packages"] == 4 and r["results"][0]["duration_s"] == 61


def test_patch_stops_at_first_failure_or_continues(settings, use):
    f = use(FakeArcane(outcomes={MEALIE: ("failed", REAL_FAILURES["repo_lag"])}))
    t = build(settings)
    r = t.patch_images(["ghcr.io/mealie-recipes/mealie:nightly", "nginx:1.27"], "0", confirm=True)
    assert r["ok"] is False and r["stopped"]["reason"] == "failed" and r["not_run"] == ["nginx:1.27"]
    assert r["results"][0]["cause"] == "repo_lag" and r["failure_groups"][0]["cause"] == "repo_lag"
    assert len(f.writes()) == 1

    f = use(FakeArcane(outcomes={MEALIE: ("failed", REAL_FAILURES["repo_lag"])}))
    t = build(settings)
    r = t.patch_images(["ghcr.io/mealie-recipes/mealie:nightly", "nginx:1.27"], "0", on_failure="continue",
                       confirm=True)
    assert r["counts"] == {"failed": 1, "completed": 1, "not_run": 0} and len(f.writes()) == 2


def test_patch_without_wait_submits_all(tools, fake):
    r = tools.patch_images(["ghcr.io/mealie-recipes/mealie:nightly", "nginx:1.27"], "0", wait=False, confirm=True)
    assert r["ok"] is True and [x["status"] for x in r["results"]] == ["submitted", "submitted"]
    assert fake.polls == 0 and len(fake.writes()) == 2


def test_patch_wait_times_out(settings, use):
    use(FakeArcane(polls_until_done=10**6))
    r = build(settings).patch_images(["nginx:1.27"], "0", confirm=True)
    assert r["results"][0]["status"] == "timeout" and r["stopped"]["reason"] == "timeout"


# -- arcane_patch_deployment ----------------------------------------------------------------------------------

def test_decide_preview_and_send(tools, fake):
    p = tools.decide("d-pend", "approve", "0")
    assert p["needs_confirmation"] is True and fake.writes() == []
    assert "Recreates paperless/webserver" in p["effect"] and p["deployment"]["actions"] == ["approve", "reject"]
    r = tools.decide("d-pend", "reject", "0", confirm=True)
    assert r["ok"] is True
    assert fake.writes() == [(["updater", "patches", "reject", "d-pend", "--force"], None)]


def test_decide_refuses_actions_that_dont_apply(tools, fake):
    r = tools.decide("d-dep", "approve", "0", confirm=True)
    assert r["ok"] is False and "Arcane accepts: rollback" in r["error"]
    assert tools.decide("d-pend", "retry", "0")["ok"] is False
    assert "No such patch deployment" in tools.decide("nope", "approve", "0")["error"]
    assert fake.writes() == []


def test_decide_refuses_own_project_except_reject(tools, fake):
    r = tools.decide("d-self", "approve", "0", confirm=True)
    assert r["self_target"] is True and fake.writes() == []
    assert tools.decide("d-self", "reject", "0", confirm=True)["ok"] is True


def test_decide_reports_arcanes_refusal(tools, fake):
    fake.fail[("updater", "patches", "rollback")] = (
        "failed to roll back the patch: request failed with status 409: patch action no longer applies")
    r = tools.decide("d-dep", "rollback", "0", confirm=True)
    assert r["ok"] is False and r["status"] == 409 and "no longer applies" in r["error"]


# -- arcane_patch_settings ------------------------------------------------------------------------------------

def test_settings_need_an_explicit_agent(tools, fake):
    for env in (None, "", "   "):
        r = tools.change_settings(env, {"enabled": False}, confirm=True)
        assert "env_id is required" in r["error"]
    assert fake.calls == []


@pytest.mark.parametrize("start,mode", [("require_approval", "patch_only"), ("patch_only", "require_approval"),
                                        ("require_approval", "deploy_automatically"),
                                        ("deploy_automatically", "require_approval")])
def test_settings_after_verification_writes_both_flags(tools, fake, start, mode):
    flags = {"imageAutoPatchDeploy": "false", "imageAutoPatchApproval": "false", **patching.AFTER_VERIFICATION[start]}
    fake.settings["settings"] += [{"key": k, "value": v} for k, v in flags.items()]
    r = tools.change_settings("0", {"after_verification": mode}, confirm=True)
    assert r["ok"] is True and r["after"]["after_verification"] == mode
    sent = fake.writes()[0][1]
    assert sent == patching.AFTER_VERIFICATION[mode]
    # Setting the mode it already has sends nothing.
    fake.settings["settings"] += [{"key": k, "value": v} for k, v in sent.items()]
    assert "Nothing to change" in tools.change_settings("0", {"after_verification": mode}, confirm=True)["message"]


def test_settings_preview_is_a_diff_and_sends_nothing(tools, fake):
    r = tools.change_settings("0", {"after_verification": "deploy_automatically", "schedule": "30 2 * * *"})
    assert r["needs_confirmation"] is True and fake.writes() == []
    assert {d["key"] for d in r["diff"]} == {"imageAutoPatchDeploy", "imageAutoPatchApproval", "imageAutoPatchInterval"}
    assert "deployment becomes automatic" in r["reason"]


def test_settings_schedule_goes_to_the_job_schedules_command(tools, fake):
    r = tools.change_settings("0", {"schedule": "30 2 * * *"}, confirm=True)
    assert r["ok"] is True and r["after"]["schedule"] == "30 2 * * *"
    assert fake.writes() == [(["jobs", "schedules", "update", CRON + "30 2 * * *"], None)]


def test_settings_schedule_with_other_changes_is_two_writes(tools, fake):
    r = tools.change_settings("0", {"schedule": "30 2 * * *", "enabled": False}, confirm=True)
    assert r["ok"] is True and "applied" not in r
    assert fake.writes() == [(["jobs", "schedules", "update", CRON + "30 2 * * *"], None),
                             (["settings", "update", "--file", "-"], {"imageAutoPatchEnabled": "false"})]


def test_settings_reports_when_only_the_schedule_was_applied(tools, fake):
    fake.fail[("settings", "update")] = "failed to update settings: request failed with status 403: forbidden"
    r = tools.change_settings("0", {"schedule": "30 2 * * *", "enabled": False}, confirm=True)
    assert r["ok"] is False and r["applied"] == ["imageAutoPatchInterval"] and "after" not in r
    assert "Only the schedule was changed" in r["message"]


def test_settings_project_policies_merge_or_replace(tools, fake):
    tools.change_settings("0", {"project_policies": {"postgres": "disabled", "paperless": None}}, confirm=True)
    assert fake.writes()[-1][1] == {"imageAutoPatchProjects": '{"postgres":"disabled"}'}
    tools.change_settings("0", {"project_policies": {"immich": "automatic"}, "replace_project_policies": False},
                          confirm=True)
    assert json.loads(fake.writes()[-1][1]["imageAutoPatchProjects"]) == {"immich": "automatic",
                                                                          "paperless": "approval"}
    tools.change_settings("0", {"project_policies": {"immich": "automatic"}, "replace_project_policies": True},
                          confirm=True)
    assert fake.writes()[-1][1] == {"imageAutoPatchProjects": '{"immich":"automatic"}'}


@pytest.mark.parametrize("changes,error", [
    ({"schedule": "every night"}, "cron"),
    ({"schedule": "0 25 * * *"}, "cron"),
    ({"schedule": "0 0 3 * * *"}, "cron"),
    ({"after_verification": "yolo"}, "after_verification"),
    ({"project_policies": {"paperless": "always"}}, "policy must be"),
    ({"project_policies": {"../x": "disabled"}}, "Compose project name"),
    ({"project_policies": ["paperless"]}, "project_policies must be"),
    ({"replace_project_policies": True}, "only applies"),
    ({"sources": ["nginx:1.27,redis:7"]}, "sources"),
    ({"sources": "nginx:1.27"}, "sources"),
    ({"suffix": "-patched"}, "suffix"),
    ({"suffix": "a b"}, "suffix"),
    ({"timeout_s": 0}, "timeout_s"),
    ({"timeout_s": True}, "timeout_s"),
    ({"enabled": "yes"}, "enabled must be"),
])
def test_settings_validation(tools, fake, changes, error):
    r = tools.change_settings("0", changes, confirm=True)
    assert r["ok"] is False and error in r["error"] and fake.writes() == []


def test_settings_locked_keys_and_no_ops(tools, fake):
    assert "Locked by environment variables" in tools.change_settings("0", {"all_platforms": True}, confirm=True)["error"]
    r = tools.change_settings("0", {"enabled": True}, confirm=True)  # already true
    assert r["ok"] is True and "Nothing to change" in r["message"] and fake.writes() == []


def test_valid_cron():
    for ok in ("0 3 * * *", "*/15 * * * *", "0 2 * * MON-FRI", "0 0 1,15 * *", "@daily", "@every 6h"):
        assert valid_cron(ok), ok
    for bad in ("", "0 3 * *", "60 * * * *", "0 0 3 * * *", "@sometimes", "0 3 * * 9"):
        assert not valid_cron(bad), bad


# -- policy and wiring ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("args", [["settings", "set", "imageAutoPatchEnabled", "true"],
                                  ["settings", "set", "autoUpdate", "true"],
                                  ["settings", "update", "--file", "x.json"]])
def test_settings_writes_stay_blocked_through_arcane_run(args):
    try:
        decision = policy.evaluate(args, confirm=True, readonly=False).decision
    except policy.PolicyError:
        return  # refused even earlier (a flag that reads a local file)
    assert decision is policy.Decision.BLOCK


def test_jobs_run_asks_first_with_a_reason():
    r = policy.evaluate(["jobs", "run", "auto-patch"], confirm=False, readonly=False)
    assert r.decision is policy.Decision.NEEDS_CONFIRM and "auto-patch" in r.reason
    assert policy.evaluate(["jobs", "run", "auto-patch"], confirm=False, readonly=True).decision \
        is policy.Decision.BLOCK


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_tools_are_registered_gated_and_read_only_refused(tmp_path, fake):
    s = make_settings(tmp_path, readonly=True, cli_generation="3")
    write_cli_config(s)
    async with Client(server_mod.build_server(s)) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
        for name in ("arcane_patch_image", "arcane_patch_deployment", "arcane_patch_settings"):
            assert "confirm" in tools[name].input_schema["properties"] and "Example" in tools[name].description
        assert "env_id" in tools["arcane_patch_settings"].input_schema["required"]
        r = await c.call_tool("arcane_patch_settings", {"env_id": "0", "enabled": False, "confirm": True})
    assert r.structured_content["blocked"] is True and fake.writes() == []


def test_patch_tools_can_run_as_background_tasks():
    from arcane_mcp import tasks
    assert {"arcane_patch_image", "arcane_patch_deployment"} <= tasks.TASK_TOOLS
