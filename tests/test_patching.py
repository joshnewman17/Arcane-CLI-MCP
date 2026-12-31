"""Scheduled Image Patching: cause codes, settings decoding, deployment actions and the read-only patch board."""

import io
import json
from types import SimpleNamespace

import httpx
import pytest

from arcane_mcp import patching, policy
from arcane_mcp.api import ApiClient
from arcane_mcp.audit import AuditLog, Redactor
from arcane_mcp.cli import CliRunner
from arcane_mcp.config import write_cli_config
from arcane_mcp.screens import patches

from .conftest import API_KEY, make_settings

# Messages as Arcane reported them on a real agent (Dec 2026).
REAL_FAILURES = {
    "local_build": "locally built image has no registry source to patch from; rebuild it to update its packages",
    "digest_pinned": "failed to resolve patched image name: failed to generate tag: no tag found in image reference "
                     "ghcr.io/berriai/litellm@sha256:978a6546f3789c5632eed2416c3fd9e908632d7ce330ab9ba3d48fe1022029d6",
    "unsupported_os": "failed to solve: unsupported osType wolfi specified",
    "repo_lag": "failed to solve: 3 errors occurred:\n\t* downloaded package busybox version 1.37.0-r32 lower than "
                "required 1.37.0-r35 for update\n",
    "interrupted": "image patch was interrupted before its result was recorded; start a new patch",
    "timeout": "patch exceeded timeout 10m0s",
    "containerd_store": "image patching requires Docker's containerd image store",
    "package_manager": "process \"/bin/sh -c apt-get -y update\" did not complete successfully: exit code: 100",
    "other": "something nobody has seen before",
}


@pytest.mark.parametrize("code,message", REAL_FAILURES.items())
def test_classify_real_messages(code, message):
    assert patching.classify(message) == code


def test_worker_gone_counts_as_interrupted():
    assert patching.classify("the patch worker is no longer running") == "interrupted"


def test_group_failures_is_stable_and_capped():
    fails = [{"image": f"local/app{i}:dev", "message": REAL_FAILURES["local_build"]} for i in range(30)]
    fails += [{"image": "donetick/donetick:latest", "message": REAL_FAILURES["repo_lag"]},
              {"image": "x:1", "message": REAL_FAILURES["containerd_store"]}]
    groups = patching.group_failures(fails)
    assert [g["cause"] for g in groups] == ["containerd_store", "local_build", "repo_lag"]
    local = groups[1]
    assert local["count"] == 30 and len(local["images"]) == 25 and local["more_images"] == 5
    assert local["retryable"] is False and groups[2]["retryable"] is True
    assert "\n" not in groups[2]["example"]


@pytest.mark.parametrize("values,mode", [
    ({}, "patch_only"),
    ({"imageAutoPatchDeploy": "false", "imageAutoPatchApproval": "true"}, "patch_only"),
    ({"imageAutoPatchDeploy": "true", "imageAutoPatchApproval": "true"}, "require_approval"),
    ({"imageAutoPatchDeploy": "true", "imageAutoPatchApproval": "false"}, "deploy_automatically"),
])
def test_after_verification_mapping(values, mode):
    assert patching.after_verification(values) == mode
    # The mapping table writes back the same mode.
    assert patching.after_verification({**values, **patching.AFTER_VERIFICATION[mode]}) == mode


def test_setting_values_keeps_only_patching_keys_and_locks():
    values, locked = patching.setting_values({"settings": [
        {"key": "imageAutoPatchEnabled", "value": "true"},
        {"key": "imagePatchSuffix", "value": "cve", "locked": True},
        {"key": "oidcClientSecret", "value": "nope"},
    ]})
    assert values["imageAutoPatchEnabled"] == "true" and values["imagePatchSuffix"] == "cve"
    assert values["imageAutoPatchInterval"] == "0 3 * * *"  # default when missing
    assert "oidcClientSecret" not in values and locked == ["imagePatchSuffix"]


def test_describe_settings_decodes_lists_and_bad_json():
    d = patching.describe_settings({**patching.SETTING_DEFAULTS, "imageAutoPatchSources": "a:1, b:2 ,",
                                    "imageAutoPatchProjects": "not json"})
    assert d["sources"] == ["a:1", "b:2"] and d["project_policies"] == {} and d["timeout_s"] == 600


@pytest.mark.parametrize("row,actions", [
    ({"status": "pending"}, ["approve", "reject"]),
    ({"status": "failed"}, ["approve"]),
    ({"status": "failed", "rollbackRef": "x:rb"}, ["approve", "rollback"]),
    ({"status": "deployed", "rollbackRef": "x:rb"}, ["rollback"]),
    ({"status": "deployed"}, []),
    ({"status": "rejected"}, []),
    ({"status": "rolled_back", "rollbackRef": "x:rb"}, []),
])
def test_deployment_actions(row, actions):
    assert patching.deployment_actions(row) == actions


def test_run_counts():
    assert patching.run_counts("Image patch completed: 2 patched, 0 unchanged, 0 redeployed, 22 failed") == {
        "patched": 2, "unchanged": 0, "redeployed": 0, "failed": 22}


# -- the board -------------------------------------------------------------------------------------------------

def _target(failed_id, status, message):
    return {"id": failed_id, "status": status, "message": message, "resourceType": "image"}


JOBS = {"durableRuns": True, "jobs": [
    {"id": "vulnerability-scan", "name": "Vulnerability Scan", "enabled": True},
    {"id": "auto-patch", "name": "Image Auto Patch", "enabled": True, "schedule": "0 3 * * *",
     "nextRun": "2026-12-23T03:00:00Z", "prerequisites": [{"label": "Vulnerability scanning enabled", "isMet": True}],
     "lastRun": {"status": "partial", "finishedAt": "2026-12-22T03:04:42Z", "outcome": {
         "status": "partial",
         "message": "Image patch completed: 2 patched, 0 unchanged, 0 redeployed, 7 failed",
         "targets": [
             _target("monarch-mcp-server:local", "failed", REAL_FAILURES["local_build"]),
             _target("mealie-mcp-server:main", "failed", REAL_FAILURES["local_build"]),
             _target("ghcr.io/berriai/litellm@sha256:978a", "failed", REAL_FAILURES["digest_pinned"]),
             _target("ghcr.io/berriai/litellm:main-stable", "failed", REAL_FAILURES["unsupported_os"]),
             _target("donetick/donetick:latest", "failed", REAL_FAILURES["repo_lag"]),
             _target("monarch-mcp-server:upstream", "failed", REAL_FAILURES["interrupted"]),
             _target("flaky:1", "failed", f"apt-get update exit code: 100 token={API_KEY}"),
             _target("nousresearch/hermes-agent:latest", "succeeded", ""),
             _target("workflow", "failed", "ignored: a workflow target"),
         ]}}},
]}
JOBS["jobs"][1]["lastRun"]["outcome"]["targets"][-1]["resourceType"] = "workflow"

SETTINGS = {"settings": [
    {"key": "imageAutoPatchEnabled", "value": "true"},
    {"key": "imageAutoPatchDeploy", "value": "true"},
    {"key": "imageAutoPatchApproval", "value": "true"},
    {"key": "imageAutoPatchProjects", "value": json.dumps({"paperless": "approval", "db": "disabled"})},
    {"key": "imageAutoPatchSources", "value": "ghcr.io/paperless-ngx/paperless-ngx:latest"},
    {"key": "authOidcClientSecret", "value": "zzz-oidc-secret"},
]}
TARGETS = {"data": [
    {"imageId": "sha256:aa", "imageRef": "ghcr.io/mealie-recipes/mealie:nightly", "fixableCount": 93,
     "totalCount": 102, "scanTime": "2026-12-22T04:52:06Z"},
    {"imageId": "sha256:bb", "imageRef": "ghcr.io/paperless-ngx/paperless-ngx:latest", "fixableCount": 811,
     "totalCount": 821, "scanTime": "2026-12-22T04:53:03Z",
     "lastPatch": {"id": "p1", "status": "completed", "originalRef": "ghcr.io/paperless-ngx/paperless-ngx:latest",
                   "patchedRef": "ghcr.io/paperless-ngx/paperless-ngx:latest-patched", "packagesUpdated": 40}},
    {"imageId": "sha256:cc", "imageRef": "opnsense-mcp-reimagined:main", "fixableCount": 12, "totalCount": 64,
     "localOnly": True},
], "pagination": {"totalItems": 3, "hasNextPage": False}}
HISTORY = {"data": [
    {"id": "h1", "createdAt": "2026-12-22T03:02:44Z", "status": "failed", "originalRef": "donetick/donetick:latest",
     "error": REAL_FAILURES["repo_lag"], "durationMs": 4200},
    {"id": "h2", "createdAt": "2026-12-22T03:01:35Z", "status": "completed",
     "originalRef": "nousresearch/hermes-agent:latest", "patchedRef": "docker.io/nousresearch/hermes-agent:latest-patched",
     "packagesUpdated": 3},
], "pagination": {"totalItems": -1, "hasNextPage": False}}
DEPLOYMENTS = {"success": True, "data": [
    {"id": "d-dep", "patchId": "p0", "workload": "web", "sourceRef": "nginx:1.27", "previousRef": "nginx:1.27",
     "patchedRef": "nginx:1.27-patched", "rollbackRef": "nginx:1.27-rollback", "status": "deployed"},
    {"id": "d-pend", "patchId": "p1", "workload": "paperless/webserver",
     "sourceRef": "ghcr.io/paperless-ngx/paperless-ngx:latest", "previousRef": "ghcr.io/paperless-ngx/paperless-ngx:latest",
     "patchedRef": "ghcr.io/paperless-ngx/paperless-ngx:latest-patched", "status": "pending"},
    {"id": "d-fail", "patchId": "p2", "workload": "cache", "sourceRef": "redis:7", "previousRef": "redis:7",
     "patchedRef": "redis:7-patched", "status": "failed", "error": "cache: failed unhealthy"},
]}


ROUTES = {
    ("0", "jobs", "list"): JOBS, ("0", "settings", "list"): SETTINGS,
    ("0", "images", "patches", "targets"): TARGETS, ("0", "images", "patches", "list"): HISTORY,
    ("0", "updater", "patches", "list"): DEPLOYMENTS["data"],  # the real command prints the bare list
    ("e5c1", "settings", "list"): {"settings": []}, ("e5c1", "updater", "patches", "list"): [],
}


IMAGES = {"data": [
    {"id": "sha256:" + "a1" * 32, "repoTags": ["ghcr.io/mealie-recipes/mealie:nightly"], "usedBy": [{"name": "mealie"}],
     "updateInfo": {"hasUpdate": True, "currentVersion": "nightly", "latestVersion": "nightly",
                    "updateType": "digest", "checkTime": "2026-12-22T04:00:00Z"}},
    {"id": "sha256:" + "b2" * 32, "repoTags": ["donetick/donetick:latest"], "usedBy": [{"name": "donetick"}],
     "updateInfo": {"hasUpdate": True, "currentVersion": "v0.1.40", "latestVersion": "v0.1.41"}},
    {"id": "sha256:" + "c3" * 32, "repoTags": ["opnsense-mcp-reimagined:main"], "updateInfo": {"hasUpdate": False}},
]}


@pytest.fixture
def board(tmp_path, monkeypatch):
    """``patches.collect`` against a scripted arcane-cli v3: ``routes`` maps (agent, *command words) to JSON."""
    settings = make_settings(tmp_path, cli_generation="3")
    write_cli_config(settings)

    def make(routes=None, **kw):
        table = {("0", "images", "list"): IMAGES, **(routes or ROUTES)}
        seen = []

        def run(argv, **_):
            args = argv[4:]
            if args[:2] == ["agents", "list"]:
                return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps({"data": [
                    {"id": "0", "name": "homelab"}, {"id": "e5c1", "name": "AWS ARM Micro"}]}))
            agent = args[args.index("--agent") + 1]
            seen.append((agent, *args[:args.index("--agent")]))
            for key, body in table.items():
                if seen[-1][:len(key)] == key:
                    return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps(body))
            return SimpleNamespace(returncode=1, stdout="",
                                   stderr="Error: failed to list: request failed with status 404: x")

        monkeypatch.setattr("arcane_mcp.cli.subprocess.run", run)
        redactor = Redactor(settings.secrets())
        runner = CliRunner(settings, redactor, AuditLog(None, redactor, io.StringIO()))
        return patches.collect(runner, **kw), seen
    return make


def test_board_payload(board):
    p, seen = board()
    assert p["ok"] and p["env_name"] == "homelab"
    # Only read-only commands, each for the one agent.
    assert {a for a, *_ in seen} == {"0"} and all(
        policy.evaluate(args, confirm=False, readonly=True).decision is policy.Decision.ALLOW for _, *args in seen)
    assert p["job"]["enabled"] is True and p["job"]["last_run"]["counts"] == {
        "patched": 2, "unchanged": 0, "redeployed": 0, "failed": 7}
    s = p["settings"]
    assert s["after_verification"] == "require_approval" and s["enabled"] is True
    assert s["project_policies"] == {"paperless": "approval", "db": "disabled"}
    assert s["sources"] == ["ghcr.io/paperless-ngx/paperless-ngx:latest"]
    causes = {g["cause"]: g for g in p["failure_groups"]}
    assert list(causes) == ["local_build", "digest_pinned", "unsupported_os", "repo_lag", "interrupted",
                            "package_manager"]
    assert causes["local_build"]["images"] == ["monarch-mcp-server:local", "mealie-mcp-server:main"]
    assert p["counts"]["failures"] == 7  # succeeded targets and workflow rows are left out
    # Pending first, then failed, then deployed; each with the actions Arcane accepts.
    assert [(d["id"], d["actions"]) for d in p["deployments"]] == [
        ("d-pend", ["approve", "reject"]), ("d-fail", ["approve"]), ("d-dep", ["rollback"])]
    assert p["deployments"][0]["agent"] == "homelab" and p["counts"]["pending"] == 1
    assert [t["image"] for t in p["targets"]] == ["ghcr.io/paperless-ngx/paperless-ngx:latest",
                                                  "ghcr.io/mealie-recipes/mealie:nightly", "opnsense-mcp-reimagined:main"]
    assert p["targets"][2]["local_only"] is True and p["targets"][0]["last_patch"]["packages"] == 40
    assert p["history"][0]["cause"] == "repo_lag" and p["history"][0]["duration_s"] == 4
    assert p["handoffs"][0]["args"] == ["jobs", "run", "auto-patch"] and p["handoffs"][0]["approval"] == "asks first"
    assert "all_agents" not in p and "deployments_empty" not in p


def test_board_is_redacted(board):
    p, _ = board()
    text = patches.render_text(p)
    blob = json.dumps(p)
    for secret in (API_KEY, "zzz-oidc-secret"):
        assert secret not in blob and secret not in text


def test_board_text_is_compact_and_actionable(board):
    p, _ = board()
    text = patches.render_text(p)
    assert text.splitlines()[0] == ("Image patching in homelab: on (0 3 * * *), after verification: Require approval; "
                                    "3 targets with 916 fixable CVEs, 7 failures, 1 pending deployments")
    assert "- local_build x2: Locally built image." in text
    assert "- paperless/webserver pending: ghcr.io/paperless-ngx/paperless-ngx:latest -> " \
           "ghcr.io/paperless-ngx/paperless-ngx:latest-patched [can: approve, reject] id=d-pend" in text
    assert 'arcane_run {"args":["jobs","run","auto-patch"],"env_id":"0"}' in text


def test_board_all_agents_and_empty_state(board):
    p, seen = board(all_agents=True)
    assert p["all_agents"] is True
    assert [(a["name"], a["after_verification"], a["deployments"]) for a in p["agents"]] == [
        ("homelab", "require_approval", 3), ("AWS ARM Micro", "patch_only", 0)]
    assert ("e5c1", "updater", "patches", "list") in seen

    routes = {**ROUTES, ("0", "updater", "patches", "list"): {"data": []},
              ("0", "settings", "list"): {"settings": []}}
    p, _ = board(routes)
    assert p["deployments"] == [] and "Patch only" in p["deployments_empty"]
    assert "Patch only" in patches.render_text(p)
    p, _ = board(routes, all_agents=True)
    assert "Every agent has After verification set to Patch only" in p["deployments_empty"]


def test_board_image_filter(board):
    p, _ = board(image="PAPERLESS")
    assert p["filter"] == {"image": "paperless"}
    assert [t["image"] for t in p["targets"]] == ["ghcr.io/paperless-ngx/paperless-ngx:latest"]
    assert [d["id"] for d in p["deployments"]] == ["d-pend"] and p["failure_groups"] == []
    assert board(image="x" * 200)[0]["ok"] is False


def test_board_without_patching_support(board):
    """Arcane older than v3.4: no auto-patch job and 404 on the patch endpoints. The board says so."""
    p, _ = board({("0", "jobs", "list"): {"jobs": [{"id": "auto-update"}]}})
    assert p["ok"] and p["job"] is None and "handoffs" not in p
    joined = " ".join(p["warnings"])
    assert "no Image Auto Patch job" in joined and "HTTP 404" in joined and "v3.4" in joined


def test_board_history_fallback_when_job_never_ran(board):
    jobs = {"jobs": [{"id": "auto-patch", "enabled": False, "prerequisites": [
        {"label": "Scheduled image patching enabled", "isMet": False}]}]}
    p, _ = board({**ROUTES, ("0", "jobs", "list"): jobs})
    assert [g["cause"] for g in p["failure_groups"]] == ["repo_lag"]
    assert p["prerequisites"] == [{"label": "Scheduled image patching enabled", "met": False}]


def test_board_flags_containerd_prerequisite(board):
    jobs = json.loads(json.dumps(JOBS))
    jobs["jobs"][1]["lastRun"]["outcome"]["targets"] = [_target("a:1", "failed", REAL_FAILURES["containerd_store"])]
    p, _ = board({**ROUTES, ("0", "jobs", "list"): jobs})
    assert p["prerequisites"][0]["label"] == "Docker containerd image store"
    assert "Missing prerequisite: Docker containerd image store" in patches.render_text(p)


def test_board_unknown_env(board):
    p, seen = board(env_id="nope")
    assert p["ok"] is False and "unknown env_id" in p["error"] and seen == []


@pytest.mark.parametrize("path", ["/api/environments/0/images/patches", "/api/environments/0/images/patches/targets",
                                  "/api/environments/0/updater/patches", "/api/agents/0/updater/patches"])
def test_api_get_reaches_patch_endpoints(settings, path):
    redactor = Redactor(settings.secrets())
    api = ApiClient(settings, redactor, AuditLog(None, redactor, io.StringIO()),
                    transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"data": []})))
    assert api.get(path, public=True)["ok"] is True


def test_board_prefers_an_update_over_a_patch(board):
    p, _ = board()
    by = {t["image"]: t for t in p["targets"]}
    mealie = by["ghcr.io/mealie-recipes/mealie:nightly"]
    assert mealie["recommend"] == "update" and mealie["update"]["used_by"] == ["mealie"]
    assert mealie["update_handoffs"][0]["args"] == ["containers", "update", "mealie"]
    assert mealie["update_handoffs"][0]["approval"] == "routine"
    assert "update" not in by["opnsense-mcp-reimagined:main"]
    assert p["counts"]["update_instead"] == 1 and "unknown until it is pulled and scanned" in p["update_note"]
    # A failed image with a newer upstream image says so in its group.
    lag = next(g for g in p["failure_groups"] if g["cause"] == "repo_lag")
    assert lag["with_update"] == ["donetick/donetick:latest"]
    text = patches.render_text(p)
    assert "UPDATE AVAILABLE" in text and 'arcane_run {"args":["containers","update","mealie"],"env_id":"0"}' in text
    assert "A newer upstream image exists for: donetick/donetick:latest" in text


def test_board_proposes_exact_tool_calls(board):
    p, _ = board()
    pend = p["deployments"][0]
    assert pend["propose"] == [
        {"tool": "arcane_patch_deployment", "args": {"deployment_id": "d-pend", "action": "approve", "env_id": "0"}},
        {"tool": "arcane_patch_deployment", "args": {"deployment_id": "d-pend", "action": "reject", "env_id": "0"}}]
    # Patch proposals leave out images with a newer upstream image (update instead) and local builds.
    assert p["propose_patch"] == {"tool": "arcane_patch_image",
                                  "args": {"images": ["ghcr.io/paperless-ngx/paperless-ngx:latest"], "env_id": "0"}}
    text = patches.render_text(p)
    assert 'propose (asks first): arcane_patch_deployment {"deployment_id":"d-pend","action":"approve","env_id":"0"}' in text
    assert 'Patch now (no newer image; asks first): arcane_patch_image {"images":' in text
