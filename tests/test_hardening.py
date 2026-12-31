"""Policy hardening: default confirmation, command shape, attached short flags and host-level settings."""

import io

import httpx
import pytest

from arcane_mcp import cli as cli_mod
from arcane_mcp import hostsafety
from arcane_mcp.api import ApiClient
from arcane_mcp.audit import AuditLog, Redactor
from arcane_mcp.cli import CliRunner
from arcane_mcp.compose_edit import ComposeEditor, parse_env
from arcane_mcp.policy import Decision, PolicyError, evaluate, sanitize_args

from .conftest import make_settings
from .test_compose_edit import PROJECT_ID, FakeCli


def ev(*args, confirm=False, readonly=False):
    return evaluate(list(args), confirm=confirm, readonly=readonly)


# --- default confirmation ---------------------------------------------------------------------

NOW_NEED_CONFIRM = [
    ["containers", "create", "--name", "web", "--image", "nginx"],
    ["containers", "edit", "web"],
    ["containers", "commit", "web"],
    ["images", "vulnerabilities", "ignore", "CVE-1", "--reason", "x"],
    ["images", "build", "https://github.com/me/app.git"],
    ["images", "tag", "a", "b"],
    ["projects", "build", "app"],
    ["projects", "create", "--name", "x"],
    ["projects", "archive", "app"],
    ["gitops", "create", "--name", "x"],
    ["webhooks", "trigger", "tok"],
    ["updater", "run"],
    ["jobs", "run", "x"],
    ["variables", "sync"],
    ["volumes", "create", "v"],
    ["networks", "connect", "n", "c"],
    ["podman", "pods", "restart", "p"],
    ["admin", "notifications", "test"],
]


@pytest.mark.parametrize("args", NOW_NEED_CONFIRM, ids=lambda a: " ".join(a))
def test_state_changes_need_confirm_by_default(args):
    r = ev(*args)
    assert r.decision is Decision.NEEDS_CONFIRM and r.reason
    assert ev(*args, confirm=True).decision is Decision.ALLOW


ROUTINE = [
    ["containers", "restart", "web"],
    ["containers", "stop", "web"],
    ["containers", "update", "web"],
    ["projects", "redeploy", "app"],
    ["projects", "up", "app"],
    ["projects", "pull", "app"],
    ["images", "pull", "nginx:latest"],
    ["images", "updates", "check", "nginx:latest"],
    ["images", "vulnerabilities", "scan", "nginx:latest"],
]


@pytest.mark.parametrize("args", ROUTINE, ids=lambda a: " ".join(a))
def test_routine_operations_run_without_confirm(args):
    assert ev(*args).decision is Decision.ALLOW


@pytest.mark.parametrize(
    "args",
    [["environments", "create", "--name", "x"], ["environments", "update", "1"], ["environments", "switch", "1"],
     ["admin", "backups", "s3", "create"], ["admin", "backups", "s3", "update", "1"],
     ["admin", "backups", "destinations", "create"], ["admin", "backups", "destinations", "update", "1"],
     ["admin", "backups", "destinations", "test", "1"]],
    ids=lambda a: " ".join(a),
)
def test_newly_blocked(args):
    assert ev(*args, confirm=True).decision is Decision.BLOCK


# --- command shape -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["admin", "--no-color", "users", "delete", "bob"],
        ["projects", "--request-timeout", "30s", "destroy", "app"],
        ["volumes", "--no-color", "delete", "data"],
        ["auth", "--no-color", "api-keys", "list"],
        ["images", "builds", "--limit", "5", "get", "b1"],
    ],
    ids=lambda a: " ".join(a),
)
def test_flags_before_the_subcommand_are_rejected(args):
    with pytest.raises(PolicyError, match="Put flags after the full command"):
        sanitize_args(args)


@pytest.mark.parametrize(
    "args", [["volumes", "rm", "data"], ["containers", "ls"], ["admin", "user", "list"], ["projects", "rm", "x"]],
    ids=lambda a: " ".join(a),
)
def test_aliases_and_unknown_subcommands_are_rejected(args):
    with pytest.raises(PolicyError, match="not a subcommand"):
        sanitize_args(args)


@pytest.mark.parametrize("args", [["container", "list"], ["newgroup", "list"], ["help", "containers"]])
def test_unknown_command_groups_are_rejected(args):
    with pytest.raises(PolicyError, match="not an arcane-cli command"):
        sanitize_args(args)


def test_leading_flag_rejected():
    with pytest.raises(PolicyError, match="command words"):
        sanitize_args(["--no-color", "admin", "users", "list"])


@pytest.mark.parametrize(
    "args",
    [["volumes", "backups", "policy", "data"], ["images", "builds", "--status", "running"],
     ["images", "builds", "--limit", "5"], ["containers", "get", "list"], ["containers", "list", "--all"]],
    ids=lambda a: " ".join(a),
)
def test_well_formed_commands_still_work(args):
    assert ev(*args).decision is Decision.ALLOW


def test_group_help_still_works():
    assert ev("containers", "--help").help is True


# --- attached short flags ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "args,message",
    [
        (["projects", "update", "app", "-f/root/compose.yml"], "filesystem"),
        (["projects", "update", "app", "-f=/root/compose.yml"], "filesystem"),
        (["containers", "create", "--image", "x", "-f/x.json"], "filesystem"),
        (["containers", "list", "-c/etc/arcanecli.yml"], "managed by the MCP server"),
        (["containers", "list", "-c=/etc/arcanecli.yml"], "managed by the MCP server"),
    ],
)
def test_attached_short_flag_values_are_recognised(args, message):
    with pytest.raises(PolicyError, match=message):
        sanitize_args(args)


def test_attached_force_is_stripped():
    assert sanitize_args(["volumes", "delete", "data", "-f=true"]) == (["volumes", "delete", "data"], ["-f=true"])


def test_attached_value_on_value_flags_is_not_a_bundle():
    clean, _ = sanitize_args(["containers", "create", "--image", "nginx", "-eTZ=UTC", "-p8080:80"])
    assert clean[-2:] == ["-eTZ=UTC", "-p8080:80"]


# --- host-level container settings ----------------------------------------------------------------

TAKEOVER = [
    ["--privileged"],
    ["--privileged=true"],
    ["--privileged=1"],
    ["-v", "/:/host"],
    ["-v/:/host"],
    ["-v=/:/host"],
    ["--volume", "//:/host"],
    ["--volume=/var/run/docker.sock:/var/run/docker.sock"],
    ["-v", "/run/podman/podman.sock:/s"],
    ["-v", "/etc:/x"],
    ["-v", "/etc/shadow:/x:ro"],
    ["-v", "/root/.ssh:/k"],
    ["-v", "~/.ssh:/k"],
    ["-v", "/proc/1/root:/x"],
    ["-v", "/var/lib/docker/../..:/x"],
    ["-v", "/srv/apps/../../:/x"],
]


@pytest.mark.parametrize("flags", TAKEOVER, ids=lambda a: " ".join(a))
@pytest.mark.parametrize("confirm", [False, True])
def test_host_takeover_flags_blocked_even_with_confirm(flags, confirm):
    r = ev("containers", "create", "--name", "x", "--image", "alpine", *flags, confirm=confirm)
    assert r.decision is Decision.BLOCK and "control of the Docker host" in r.reason


@pytest.mark.parametrize(
    "flags",
    [["--privileged=false"], ["-v", "/srv/appdata/web:/config"], ["-v", "data:/data"], ["-v", "./conf:/conf"],
     ["-v", "/etc/localtime:/etc/localtime:ro"], ["-v", "/mnt/media:/media"], ["-v", "/home/me/docker:/d"],
     ["-v", "/opt/appdata:/a"]],
    ids=lambda a: " ".join(a),
)
def test_ordinary_container_settings_only_need_confirm(flags):
    r = ev("containers", "create", "--name", "x", "--image", "alpine", *flags)
    assert r.decision is Decision.NEEDS_CONFIRM


# --- compose lint ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value,env,expected",
    [
        ("${A}", {"A": "/x"}, "/x"),
        ("${A:-/d}", {}, "/d"),
        ("${A:-/d}", {"A": ""}, "/d"),
        ("${A-/d}", {"A": ""}, ""),
        ("$A/b", {"A": "/x"}, "/x/b"),
        ("$$A", {}, "$A"),
        ("${A}", {}, None),
        ("${A:?need it}", {}, None),
    ],
)
def test_interpolate(value, env, expected):
    assert hostsafety.interpolate(value, env) == expected


RISKY = {
    "privileged": "services:\n  a:\n    image: x\n    privileged: true\n",
    "privileged string": "services:\n  a:\n    image: x\n    privileged: 'yes'\n",
    "privileged var": "services:\n  a:\n    image: x\n    privileged: ${PRIV}\n",
    "pid host": "services:\n  a:\n    image: x\n    pid: host\n",
    "cap_add": "services:\n  a:\n    image: x\n    cap_add: [NET_ADMIN, SYS_ADMIN]\n",
    "cap_add prefixed": "services:\n  a:\n    image: x\n    cap_add: [CAP_SYS_MODULE]\n",
    "seccomp": "services:\n  a:\n    image: x\n    security_opt: ['seccomp:unconfined']\n",
    "root mount": "services:\n  a:\n    image: x\n    volumes: ['/:/host']\n",
    "socket": "services:\n  a:\n    image: x\n    volumes: ['/var/run/docker.sock:/var/run/docker.sock:ro']\n",
    "long syntax": "services:\n  a:\n    image: x\n    volumes:\n      - type: bind\n        source: /etc\n        target: /x\n",
    "default to root": "services:\n  a:\n    image: x\n    volumes: ['${ROOT:-/}:/host']\n",
    "unknown var": "services:\n  a:\n    image: x\n    volumes: ['${NOPE}:/host']\n",
    "driver_opts": ("services:\n  a:\n    image: x\n    volumes: ['h:/host']\nvolumes:\n  h:\n    driver_opts:\n"
                    "      type: none\n      o: bind\n      device: /\n"),
    "include": "include: [other.yaml]\nservices:\n  a:\n    image: x\n",
    "extends file": "services:\n  a:\n    extends:\n      file: base.yaml\n      service: b\n",
}


@pytest.mark.parametrize("name", RISKY)
def test_compose_risks_found(name):
    import yaml

    assert hostsafety.compose_risks(yaml.safe_load(RISKY[name]))


def test_compose_risks_resolve_env_and_ignore_ordinary_settings():
    import yaml

    doc = yaml.safe_load(
        "services:\n  a:\n    image: x\n    privileged: false\n    network_mode: host\n    cap_add: [NET_ADMIN]\n"
        "    devices: ['/dev/dri:/dev/dri']\n    volumes: ['${DATA}:/data', '/etc/localtime:/etc/localtime:ro',"
        " 'named:/x', './cfg:/cfg']\n"
    )
    assert hostsafety.compose_risks(doc, {"DATA": "/srv/app"}) == []
    assert hostsafety.compose_risks(doc, {"DATA": "/"}) == ["service a: mounts the host path /"]


def test_parse_env():
    assert parse_env("# c\nA=1\nexport B='two'\nC=\"/x\"\nbad line\n") == {"A": "1", "B": "two", "C": "/x"}


SAFE_CURRENT = "services:\n  app:\n    image: nginx:1.27\n    volumes: ['${DATA}:/data']\n"
RISKY_CURRENT = ("services:\n  app:\n    image: nginx:1.27\n  agent:\n    image: agent:1\n"
                 "    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n")


@pytest.fixture
def editor(tmp_path, monkeypatch):
    def build(current, env_content="DATA=/srv/app\n"):
        settings = make_settings(tmp_path)
        settings.state_dir.mkdir(parents=True, exist_ok=True)
        red = Redactor(settings.secrets())
        audit = AuditLog(settings.audit_log_path, red, io.StringIO())

        def handler(request):
            return httpx.Response(200, json={"data": {
                "id": PROJECT_ID, "name": "app", "composeFileName": "compose.yaml", "composeContent": current,
                "envContent": env_content, "services": [{"service": "app", "state": "running"}]}})
        fake = FakeCli(existing=("app",))
        monkeypatch.setattr(cli_mod.subprocess, "run", fake)
        api = ApiClient(settings, red, audit, transport=httpx.MockTransport(handler))
        return ComposeEditor(CliRunner(settings, red, audit), api, red, audit), fake
    return build


def _updated(fake):
    return any(c[:2] == ["projects", "update"] for c in fake.calls)


@pytest.mark.parametrize("confirm", [False, True])
def test_write_adding_socket_mount_refused(editor, confirm):
    ed, fake = editor(SAFE_CURRENT)
    new = SAFE_CURRENT + "    privileged: true\n"
    r = ed.write("app", new, "0", confirm=confirm)
    assert r["blocked"] is True and r["risks"] == ["service app: privileged: true"] and not _updated(fake)


def test_write_resolves_variables_from_the_project_env(editor):
    ed, fake = editor(SAFE_CURRENT, env_content="DATA=/srv/app\nROOTISH=/\n")
    ok = ed.write("app", SAFE_CURRENT.replace("nginx:1.27", "nginx:1.28"), "0", confirm=True)
    assert ok["ok"] is True and _updated(fake)
    ed, fake = editor(SAFE_CURRENT, env_content="DATA=/srv/app\nROOTISH=/\n")
    bad = ed.write("app", SAFE_CURRENT.replace("${DATA}", "${ROOTISH}"), "0", confirm=True)
    assert bad["blocked"] is True and "mounts the host path /" in bad["risks"][0] and not _updated(fake)
    # The .env value itself is never echoed back.
    assert "ROOTISH=" not in str(bad)


def test_write_keeps_existing_host_settings_editable(editor):
    ed, fake = editor(RISKY_CURRENT)
    r = ed.write("app", RISKY_CURRENT.replace("nginx:1.27", "nginx:1.28"), "0", confirm=True)
    assert r["ok"] is True and _updated(fake)


def test_write_adding_a_second_host_setting_is_refused(editor):
    ed, fake = editor(RISKY_CURRENT)
    new = RISKY_CURRENT + "    pid: host\n"
    r = ed.write("app", new, "0", confirm=True)
    assert r["risks"] == ["service agent: pid: host"] and not _updated(fake)


@pytest.mark.parametrize("name", ["privileged", "socket", "default to root", "include"])
def test_create_refuses_host_settings(editor, name):
    ed, fake = editor(SAFE_CURRENT)
    r = ed.create("newapp", RISKY[name], "0", confirm=True)
    assert r["blocked"] is True and r["risks"]
    assert not any(c[:2] == ["projects", "create"] for c in fake.calls)


def test_create_with_ordinary_mounts_still_previews(editor):
    ed, _ = editor(SAFE_CURRENT)
    r = ed.create("newapp", "services:\n  a:\n    image: x\n    volumes: ['${CFG:-/srv/a}:/config']\n", "0")
    assert r["needs_confirmation"] is True
