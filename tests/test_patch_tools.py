"""The image patching write tools and the allowlisted write client behind them."""

import io
import json

import httpx
import pytest
from mcp import Client

from arcane_mcp import patching, policy
from arcane_mcp import server as server_mod
from arcane_mcp.api import ApiClient
from arcane_mcp.audit import AuditLog, Redactor
from arcane_mcp.caller import Caller, bound
from arcane_mcp.compat import Compat
from arcane_mcp.config import write_cli_config
from arcane_mcp.patch_tools import MAX_PATCH_BATCH, PatchTools, patched_ref, valid_cron
from arcane_mcp.writer import ALLOWLIST, ArcaneWriter, WriteRefused, check

from .conftest import make_settings
from .test_patching import REAL_FAILURES
from .test_shaping import cli  # noqa: F401 - fixture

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


class FakeArcane:
    """MockTransport handler: canned GETs, recorded writes, patch records that finish after a few polls."""

    def __init__(self, outcomes=None, polls_until_done=1):
        self.requests = []
        self.outcomes = outcomes or {}  # image id -> ("completed", packages) | ("failed", message)
        self.polls_until_done = polls_until_done
        self.records = {}
        self.polls = 0
        self.settings = json.loads(json.dumps(SETTINGS))
        self.decide_status = 200
        self.settings_status = 200

    def writes(self):
        return [r for r in self.requests if r[0] != "GET"]

    def __call__(self, request):
        path = request.url.path
        body = json.loads(request.content) if request.content else None
        self.requests.append((request.method, path, dict(request.url.params), body))
        if request.method == "GET":
            if path.endswith("/images/patches/targets"):
                return httpx.Response(200, json=TARGETS)
            if path.endswith("/images/patches"):
                self.polls += 1
                data = []
                for rid, (image_id, rec) in self.records.items():
                    if self.polls >= self.polls_until_done:
                        status, extra = self.outcomes.get(image_id, ("completed", 4))
                        rec = {**rec, "status": status, "durationMs": 61000,
                               **({"packagesUpdated": extra} if status == "completed" else {"error": extra})}
                    data.append(rec)
                return httpx.Response(200, json={"data": data})
            if path.endswith("/settings"):
                return httpx.Response(200, json=self.settings)
            if path.endswith("/updater/patches"):
                return httpx.Response(200, json=DEPLOYMENTS)
            return httpx.Response(404)
        if request.method == "POST" and path.endswith("/patch"):
            image_id = path.split("/images/")[1].removesuffix("/patch")
            rid = f"rec-{len(self.records) + 1}"
            rec = {"id": rid, "status": "patching", "originalImageId": image_id,
                   "patchedRef": "x:patched"}
            self.records[rid] = (image_id, rec)
            return httpx.Response(200, json={"success": True, "data": rec})
        if request.method == "POST" and "/updater/patches/" in path:
            return httpx.Response(self.decide_status, json={"success": self.decide_status == 200,
                                                            "detail": "patch action no longer applies"})
        if request.method == "PATCH" and path.endswith("/jobs/schedules"):
            return httpx.Response(200, json={"success": True, "data": body})
        if request.method == "PATCH" and path.endswith("/settings"):
            if self.settings_status != 200 or "imageAutoPatchInterval" in body:  # Arcane 3.5 refuses the schedule here
                return httpx.Response(400 if self.settings_status == 200 else self.settings_status,
                                      json={"detail": "settings refused"})
            return httpx.Response(200, json={"settings": [{"key": k, "value": v} for k, v in body.items()]})
        return httpx.Response(405)


@pytest.fixture
def fake():
    return FakeArcane()


def build(settings, fake, audit_stream=None, generation=None):
    redactor = Redactor(settings.secrets())
    audit = AuditLog(None, redactor, audit_stream or io.StringIO())
    compat = Compat(settings) if generation is None else Compat(settings)
    api = ApiClient(settings, redactor, audit, transport=httpx.MockTransport(fake), compat=compat)
    from arcane_mcp.cli import CliRunner
    runner = CliRunner(settings, redactor, audit, compat=compat)
    return PatchTools(runner, api, ArcaneWriter(api), redactor, audit, clock=iter(range(0, 10**6, 5)).__next__,
                      sleep=lambda s: None)


IMAGES = {"data": [{"id": MEALIE, "repoTags": ["ghcr.io/mealie-recipes/mealie:nightly"],
                    "usedBy": [{"name": "mealie"}], "updateInfo": {"hasUpdate": True, "latestVersion": "v3"}}]}


@pytest.fixture
def tools(settings, fake, cli):  # noqa: F811
    cli(responses={("images", "list"): (0, IMAGES, "")})
    return build(settings, fake)


# -- the allowlist ----------------------------------------------------------------------------------------------

ENV = "c7860cdc-226b-41f3-8890-9c52628c4bfb"


@pytest.mark.parametrize("method,path,query,body", [
    ("POST", f"/api/agents/{ENV}/images/{MEALIE}/patch", None, {"scanId": MEALIE}),
    ("POST", f"/api/environments/0/images/{MEALIE}/patch", None, {}),
    ("POST", f"/api/agents/{ENV}/updater/patches/0193f0c2-7b1e", {"action": "approve"}, None),
    ("POST", "/api/agents/0/updater/patches/d1", {"action": "rollback"}, None),
    ("PATCH", f"/api/agents/{ENV}/settings", None, {"imageAutoPatchDeploy": "true", "imageAutoPatchApproval": "true"}),
    ("PATCH", f"/api/agents/{ENV}/jobs/schedules", None, {"imageAutoPatchInterval": "0 3 * * *"}),
])
def test_allowlist_accepts_exactly_the_patching_writes(method, path, query, body):
    assert check(method, path, query, body).method == method


@pytest.mark.parametrize("method,path,query,body,why", [
    ("GET", f"/api/agents/{ENV}/settings", None, None, "not one of"),
    ("DELETE", f"/api/agents/{ENV}/images/{MEALIE}", None, None, "not one of"),
    ("PUT", f"/api/agents/{ENV}/settings", None, {"imageAutoPatchEnabled": "true"}, "not one of"),
    ("POST", f"/api/agents/{ENV}/updater/run", None, None, "not one of"),
    ("POST", f"/api/agents/{ENV}/images/pull", None, {"imageName": "x"}, "not one of"),
    ("POST", "/api/settings", None, {"imageAutoPatchEnabled": "true"}, "not one of"),
    ("PATCH", "/api/settings", None, {"imageAutoPatchEnabled": "true"}, "not one of"),
    ("PATCH", "/api/agents/0/settings/../users", None, {"imageAutoPatchEnabled": "true"}, "never sends"),
    ("POST", "/api/agents/0/images/nginx:1.27/patch", None, {}, "not one of"),
    ("POST", f"/api/agents/0/images/{MEALIE}/patch", {"force": "1"}, {}, "query parameter"),
    ("POST", f"/api/agents/0/images/{MEALIE}/patch", None, {"suffix": "x"}, "body"),
    ("POST", f"/api/agents/0/images/{MEALIE}/patch", None, {"scanId": "../x"}, "body"),
    ("POST", "/api/agents/0/updater/patches/d1", {"action": "delete"}, None, "query parameter"),
    ("POST", "/api/agents/0/updater/patches/d1", None, None, "required"),
    ("POST", "/api/agents/0/updater/patches/d1", {"action": "approve"}, {"x": 1}, "body"),
    ("POST", "/api/agents/0/updater/patches/d%2F1", {"action": "approve"}, None, "never sends"),
    ("PATCH", "/api/agents/0/settings", None, {"authOidcClientSecret": "x"}, "body"),
    ("PATCH", "/api/agents/0/settings", None, {"imageAutoPatchEnabled": "true", "autoUpdate": "true"}, "body"),
    ("PATCH", "/api/agents/0/settings", None, {}, "body"),
    ("PATCH", "/api/agents/0/settings", None, {"imageAutoPatchEnabled": True}, "body"),
    ("PATCH", "/api/agents/0/settings", None, {"imageAutoPatchInterval": "0 3 * * *"}, "body"),
    ("PATCH", "/api/agents/0/jobs/schedules", None, {"autoUpdateInterval": "0 3 * * *"}, "body"),
    ("PATCH", "/api/agents/0/jobs/schedules", None,
     {"imageAutoPatchInterval": "0 3 * * *", "scheduledPruneInterval": "* * * * *"}, "body"),
    ("PATCH", "/api/agents/0/jobs/schedules", None, {"imageAutoPatchInterval": ""}, "body"),
    ("POST", "/api/agents/0/jobs/schedules", None, {"imageAutoPatchInterval": "0 3 * * *"}, "not one of"),
])
def test_allowlist_refuses_everything_else(method, path, query, body, why):
    with pytest.raises(WriteRefused, match=why):
        check(method, path, query, body)


def test_allowlist_is_exactly_the_documented_writes():
    assert [(a.method, a.name) for a in ALLOWLIST] == [
        ("POST", "patch_image"), ("POST", "decide_deployment"), ("PATCH", "patch_settings"),
        ("PATCH", "patch_schedule"),
        ("POST", "create_secret"), ("PATCH", "replace_secret")]


def test_writer_refuses_before_sending_and_audits(settings, fake, cli):  # noqa: F811
    cli()
    stream = io.StringIO()
    t = build(settings, fake, stream)
    with pytest.raises(WriteRefused):
        t.writer.send("x", "DELETE", f"/api/environments/0/images/{MEALIE}")
    with pytest.raises(WriteRefused):
        t.writer.patch_settings("0", {"autoUpdate": "true"})
    assert fake.requests == []
    lines = [json.loads(x) for x in stream.getvalue().splitlines()]
    assert [x["outcome"] for x in lines] == ["rejected", "rejected"]


def test_writer_refuses_in_read_only_modes(tmp_path, fake, cli):  # noqa: F811
    cli()
    ro = make_settings(tmp_path, readonly=True)
    write_cli_config(ro)
    with pytest.raises(WriteRefused, match="ARCANE_MCP_READONLY"):
        build(ro, fake).writer.patch_image("0", MEALIE)
    rw = make_settings(tmp_path / "rw")
    write_cli_config(rw)
    t = build(rw, fake)
    with bound(Caller("token:hermes", "token", readonly=True)):
        with pytest.raises(WriteRefused, match="MCP_AUTH_TOKEN_READONLY"):
            t.writer.patch_image("0", MEALIE)
        # And the tools refuse before planning anything.
        assert t.patch_images(["nginx:1.27"], "0", confirm=True)["blocked"] is True
        assert t.decide("d-pend", "approve", "0", confirm=True)["blocked"] is True
        assert t.change_settings("0", {"enabled": False}, confirm=True)["blocked"] is True
    assert fake.writes() == []


def test_v3_paths_are_rewritten_and_still_allowlisted(tmp_path, fake, cli):  # noqa: F811
    cli()
    s = make_settings(tmp_path, cli_generation="3")
    write_cli_config(s)
    t = build(s, fake)
    assert t.writer.patch_image("0", MEALIE)["ok"] is True
    assert fake.writes()[0][1] == f"/api/agents/0/images/{MEALIE}/patch"


def test_writes_are_audited_with_the_caller(settings, fake, cli):  # noqa: F811
    cli()
    stream = io.StringIO()
    t = build(settings, fake, stream)
    with bound(Caller("token:hermes", "token")):
        t.change_settings("0", {"enabled": False}, confirm=True)
    lines = [json.loads(x) for x in stream.getvalue().splitlines()]
    sent = next(x for x in lines if x.get("method") == "PATCH")
    assert sent["user"] == "token:hermes" and sent["keys"] == ["imageAutoPatchEnabled"] and sent["status"] == 200
    assert any(x.get("tool") == "arcane_patch_settings" and x.get("outcome") == "ok" for x in lines)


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
    assert [w[3] for w in fake.writes()] == [{"scanId": MEALIE}, {"scanId": NGINX}]
    assert r["results"][0]["packages"] == 4 and r["results"][0]["duration_s"] == 61


def test_patch_stops_at_first_failure_or_continues(settings, cli):  # noqa: F811
    cli()
    f = FakeArcane(outcomes={MEALIE: ("failed", REAL_FAILURES["repo_lag"])})
    t = build(settings, f)
    r = t.patch_images(["ghcr.io/mealie-recipes/mealie:nightly", "nginx:1.27"], "0", confirm=True)
    assert r["ok"] is False and r["stopped"]["reason"] == "failed" and r["not_run"] == ["nginx:1.27"]
    assert r["results"][0]["cause"] == "repo_lag" and r["failure_groups"][0]["cause"] == "repo_lag"
    assert len(f.writes()) == 1

    f = FakeArcane(outcomes={MEALIE: ("failed", REAL_FAILURES["repo_lag"])})
    t = build(settings, f)
    r = t.patch_images(["ghcr.io/mealie-recipes/mealie:nightly", "nginx:1.27"], "0", on_failure="continue",
                       confirm=True)
    assert r["counts"] == {"failed": 1, "completed": 1, "not_run": 0} and len(f.writes()) == 2


def test_patch_without_wait_submits_all(tools, fake):
    r = tools.patch_images(["ghcr.io/mealie-recipes/mealie:nightly", "nginx:1.27"], "0", wait=False, confirm=True)
    assert r["ok"] is True and [x["status"] for x in r["results"]] == ["submitted", "submitted"]
    assert fake.polls == 0 and len(fake.writes()) == 2


def test_patch_wait_times_out(settings, cli):  # noqa: F811
    cli()
    f = FakeArcane(polls_until_done=10**6)
    r = build(settings, f).patch_images(["nginx:1.27"], "0", confirm=True)
    assert r["results"][0]["status"] == "timeout" and r["stopped"]["reason"] == "timeout"


# -- arcane_patch_deployment ----------------------------------------------------------------------------------

def test_decide_preview_and_send(tools, fake):
    p = tools.decide("d-pend", "approve", "0")
    assert p["needs_confirmation"] is True and fake.writes() == []
    assert "Recreates paperless/webserver" in p["effect"] and p["deployment"]["actions"] == ["approve", "reject"]
    r = tools.decide("d-pend", "reject", "0", confirm=True)
    assert r["ok"] is True
    assert fake.writes() == [("POST", "/api/environments/0/updater/patches/d-pend", {"action": "reject"}, None)]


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
    fake.decide_status = 409
    r = tools.decide("d-dep", "rollback", "0", confirm=True)
    assert r["ok"] is False and r["status"] == 409 and "no longer applies" in r["error"]


# -- arcane_patch_settings ------------------------------------------------------------------------------------

def test_settings_need_an_explicit_agent(tools, fake):
    for env in (None, "", "   "):
        r = tools.change_settings(env, {"enabled": False}, confirm=True)
        assert "env_id is required" in r["error"]
    assert fake.requests == []


@pytest.mark.parametrize("start,mode", [("require_approval", "patch_only"), ("patch_only", "require_approval"),
                                        ("require_approval", "deploy_automatically"),
                                        ("deploy_automatically", "require_approval")])
def test_settings_after_verification_writes_both_flags(tools, fake, start, mode):
    flags = {"imageAutoPatchDeploy": "false", "imageAutoPatchApproval": "false", **patching.AFTER_VERIFICATION[start]}
    fake.settings["settings"] += [{"key": k, "value": v} for k, v in flags.items()]
    r = tools.change_settings("0", {"after_verification": mode}, confirm=True)
    assert r["ok"] is True and r["after"]["after_verification"] == mode
    sent = fake.writes()[0][3]
    assert sent == patching.AFTER_VERIFICATION[mode]
    # Setting the mode it already has sends nothing.
    fake.settings["settings"] += [{"key": k, "value": v} for k, v in sent.items()]
    assert "Nothing to change" in tools.change_settings("0", {"after_verification": mode}, confirm=True)["message"]


def test_settings_preview_is_a_diff_and_sends_nothing(tools, fake):
    r = tools.change_settings("0", {"after_verification": "deploy_automatically", "schedule": "30 2 * * *"})
    assert r["needs_confirmation"] is True and fake.writes() == []
    assert {d["key"] for d in r["diff"]} == {"imageAutoPatchDeploy", "imageAutoPatchApproval", "imageAutoPatchInterval"}
    assert "deployment becomes automatic" in r["reason"]


def test_settings_schedule_goes_to_the_job_schedules_endpoint(tools, fake):
    r = tools.change_settings("0", {"schedule": "30 2 * * *"}, confirm=True)
    assert r["ok"] is True and r["after"]["schedule"] == "30 2 * * *"
    assert [(w[0], w[1].split("/0/")[1], w[3]) for w in fake.writes()] == [
        ("PATCH", "jobs/schedules", {"imageAutoPatchInterval": "30 2 * * *"})]


def test_settings_schedule_with_other_changes_is_two_writes(tools, fake):
    r = tools.change_settings("0", {"schedule": "30 2 * * *", "enabled": False}, confirm=True)
    assert r["ok"] is True and "applied" not in r
    assert [(w[1].split("/0/")[1], w[3]) for w in fake.writes()] == [
        ("jobs/schedules", {"imageAutoPatchInterval": "30 2 * * *"}), ("settings", {"imageAutoPatchEnabled": "false"})]


def test_settings_reports_when_only_the_schedule_was_applied(tools, fake):
    fake.settings_status = 403
    r = tools.change_settings("0", {"schedule": "30 2 * * *", "enabled": False}, confirm=True)
    assert r["ok"] is False and r["applied"] == ["imageAutoPatchInterval"] and "after" not in r
    assert "Only the schedule was changed" in r["message"]


def test_settings_project_policies_merge_or_replace(tools, fake):
    tools.change_settings("0", {"project_policies": {"postgres": "disabled", "paperless": None}}, confirm=True)
    assert fake.writes()[-1][3] == {"imageAutoPatchProjects": '{"postgres":"disabled"}'}
    tools.change_settings("0", {"project_policies": {"immich": "automatic"}, "replace_project_policies": False},
                          confirm=True)
    assert json.loads(fake.writes()[-1][3]["imageAutoPatchProjects"]) == {"immich": "automatic",
                                                                          "paperless": "approval"}
    tools.change_settings("0", {"project_policies": {"immich": "automatic"}, "replace_project_policies": True},
                          confirm=True)
    assert fake.writes()[-1][3] == {"imageAutoPatchProjects": '{"immich":"automatic"}'}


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
async def test_tools_are_registered_gated_and_read_only_refused(tmp_path, cli):  # noqa: F811
    cli()
    s = make_settings(tmp_path, readonly=True)
    write_cli_config(s)
    fake = FakeArcane()
    redactor = Redactor(s.secrets())
    api = ApiClient(s, redactor, AuditLog(None, redactor, io.StringIO()), transport=httpx.MockTransport(fake))
    async with Client(server_mod.build_server(s, api=api)) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
        for name in ("arcane_patch_image", "arcane_patch_deployment", "arcane_patch_settings"):
            assert "confirm" in tools[name].input_schema["properties"] and "Example" in tools[name].description
        assert "env_id" in tools["arcane_patch_settings"].input_schema["required"]
        r = await c.call_tool("arcane_patch_settings", {"env_id": "0", "enabled": False, "confirm": True})
    assert r.structured_content["blocked"] is True and fake.writes() == []


def test_patch_tools_can_run_as_background_tasks():
    from arcane_mcp import tasks
    assert {"arcane_patch_image", "arcane_patch_deployment"} <= tasks.TASK_TOOLS
