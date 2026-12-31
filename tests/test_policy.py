import pytest

from arcane_mcp import policy
from arcane_mcp.policy import Decision, PolicyError, command_path, evaluate, sanitize_args


def ev(*args, confirm=False, readonly=False):
    return evaluate(list(args), confirm=confirm, readonly=readonly)


# --- blocked ---------------------------------------------------------------------

BLOCKED_CASES = [
    ["auth", "login"],
    ["auth", "logout"],
    ["auth", "api-keys", "create", "--name", "x"],
    ["self-update", "run"],
    ["self-update", "channel", "next"],
    ["admin", "backups", "restore", "b1"],
    ["admin", "backups", "recovery", "generate"],
    ["system", "upgrade"],
    ["system", "upgrade", "--all"],
    ["generate", "secret"],
    ["generate", "apikey"],
    ["admin", "users", "list"],
    ["admin", "users", "create", "--username", "bob"],
    ["admin", "roles", "assign", "x"],
    ["admin", "federated", "list"],
    ["admin", "oidc", "list"],
    ["admin", "api-keys", "list"],
    ["settings", "update", "k", "v"],
    ["config", "show"],
    ["config", "set", "api-key", "x"],
    ["images", "upload", "/tmp/x.tar"],
    ["images", "export", "nginx", "/tmp/out.tar"],
    ["projects", "export", "immich", "/tmp/immich.tar.gz"],
    ["projects", "export", "immich", "--all-volumes"],
    ["projects", "import", "/tmp/immich.tar.gz", "--start"],
    ["volumes", "workspace", "put", "vol", "/etc/passwd", "/x"],
    ["volumes", "backups", "download", "v", "b"],
    ["templates", "download", "t1"],
    ["podman", "kube", "play", "/data/pod.yaml"],
    ["podman", "kube", "down", "/data/pod.yaml"],
    ["podman", "quadlets", "install", "/data/app.container"],
    ["podman", "secrets", "create", "s"],
    ["podman", "secrets", "update", "s"],
    # arcane-cli v3.5
    ["plugin"],
    ["plugin", "build"],
    ["plugin", "build", "/data", "--archive", "/data/x.zip"],
    # arcane-cli v3.4
    ["secrets", "create", "--key", "K", "--value", "v"],
    ["secrets", "create", "--key", "K"],
    ["secrets", "update", "s1", "--value", "v"],
    ["secrets", "update", "s1", "--inject"],
    ["variables", "create", "--key", "K", "--value", "v", "--secret"],
    ["variables", "create", "--secret=true", "--key", "K", "--value", "v"],
    ["variables", "create", "--key", "K", "--value", "v", "--secret=1", "--secret=false"],
    ["variables", "create", "--key", "K", "--value", "v", "--secret", "false"],  # pflag reads this as --secret
    ["variables", "create", "--key", "DB_PASSWORD", "--value", "v"],
    ["variables", "create", "--key=api_key", "--value=v"],
    ["variables", "update", "v1", "--secret"],
    ["variables", "update", "v1", "--key", "DB_PASSWORD", "--value", "v"],
    ["repos", "credentials", "create"],
    ["repos", "credentials", "update", "c1"],
    ["secrets", "providers", "create", "--name", "x", "--preset", "p", "--credential", "token=t"],
    ["secrets", "providers", "update", "p1", "--input", "url=https://other.example.com"],
    ["secrets", "providers", "test", "--id", "p1", "--input", "url=https://other.example.com"],
    ["secrets", "providers", "test", "--id", "p1"],
]


@pytest.mark.parametrize("args", BLOCKED_CASES, ids=lambda a: " ".join(a))
@pytest.mark.parametrize("confirm", [False, True])
@pytest.mark.parametrize("readonly", [False, True])
def test_blocked_even_with_confirm(args, confirm, readonly):
    r = ev(*args, confirm=confirm, readonly=readonly)
    assert r.decision is Decision.BLOCK
    assert "blocked" in r.reason or "read-only" in r.reason


@pytest.mark.parametrize("flag", ["--check", "--status"])
def test_system_upgrade_check_allowed(flag):
    assert ev("system", "upgrade", flag).decision is Decision.ALLOW
    assert ev("system", "upgrade", flag, readonly=True).decision is Decision.ALLOW


def test_help_on_blocked_command_still_blocked():
    assert ev("auth", "login", "--help").decision is Decision.BLOCK


# --- confirm ---------------------------------------------------------------------

CONFIRM_CASES = [
    ["projects", "destroy", "foo"],
    ["projects", "destroy", "foo", "--remove-volumes"],
    ["projects", "down", "foo"],
    ["system", "prune"],
    ["images", "prune"],
    ["images", "prune", "--dangling"],
    ["images", "remove", "nginx:old"],
    ["volumes", "delete", "data"],
    ["volumes", "prune"],
    ["containers", "delete", "web"],
    ["networks", "delete", "n1"],
    ["networks", "prune"],
    ["podman", "secrets", "delete", "s"],
    ["podman", "quadlets", "delete", "q"],
    ["podman", "pods", "delete", "p"],
    ["gitops", "delete", "s1"],  # generic *delete* verb
    ["activities", "clear"],
    # arcane-cli v3.1
    ["projects", "move", "web", "--to", "2"],
    ["projects", "copy", "web", "--to", "2"],
    ["projects", "copy", "web", "--to", "2", "--volumes"],
    ["projects", "run-job", "web", "migrate"],
    # arcane-cli v3.5
    ["jobs", "schedules", "update", "--auto-update-interval", "0 4 * * *"],
    # arcane-cli v3.4
    ["repos", "credentials", "delete", "c1"],
    ["secrets", "delete", "s1"],
    ["variables", "create", "--key", "APPDATA", "--value", "/mnt/a"],
    ["variables", "create", "--key", "APPDATA", "--value", "/mnt/a", "--secret=false"],
    ["variables", "create", "--key", "USE_TOKEN", "--value", "true"],
    ["variables", "update", "v1", "--value", "/mnt/b"],
    ["variables", "delete", "v1"],
    ["secrets", "providers", "delete", "p1"],
    ["secrets", "providers", "refresh", "p1"],
]


@pytest.mark.parametrize("args", CONFIRM_CASES, ids=lambda a: " ".join(a))
def test_confirm_required(args):
    r = ev(*args)
    assert r.decision is Decision.NEEDS_CONFIRM
    assert ev(*args, confirm=True).decision is Decision.ALLOW


@pytest.mark.parametrize("args", CONFIRM_CASES, ids=lambda a: " ".join(a))
def test_confirm_commands_denied_in_readonly(args):
    assert ev(*args, confirm=True, readonly=True).decision is Decision.BLOCK


def test_projects_destroy_with_yes_still_needs_confirm():
    r = ev("projects", "destroy", "foo", "--yes")
    assert r.decision is Decision.NEEDS_CONFIRM
    assert "--yes" not in r.args and "--yes" in r.stripped


# --- readonly ----------------------------------------------------------------------

READONLY_OK = [
    ["containers", "list", "--all"],
    ["containers", "get", "web"],
    ["containers", "updates"],
    ["projects", "list"],
    ["projects", "get", "immich"],
    ["volumes", "sizes"],
    ["volumes", "usage", "data"],
    ["updater", "status"],
    ["updater", "history", "-n", "5"],
    ["images", "vulnerabilities", "summary"],
    ["images", "vulnerabilities", "image", "nginx:latest", "--severity", "critical,high"],
    ["auth", "me"],
    ["environments", "test", "0"],
    ["environments", "list"],
    ["doctor"],
    ["activities", "list", "--status", "failed"],
    ["gitops", "status", "s1"],
    ["version"],
    ["projects", "redeploy", "--help"],
    ["variables", "sync", "--status"],
    ["podman", "status"],
    ["podman", "pods", "inspect", "p"],
    ["podman", "quadlets", "list", "--status", "active"],
    ["podman", "secrets", "inspect", "s"],
    ["podman", "autoupdate", "--dry-run"],
    ["gitops", "status", "s1", "--check-drift"],
    ["repos", "credentials", "list"],
    ["secrets", "list"],
    ["secrets", "providers", "list"],
    ["secrets", "providers", "presets"],
]

READONLY_DENY = [
    ["containers", "update", "web"],
    ["containers", "restart", "web"],
    ["containers", "stop", "web"],
    ["projects", "up", "foo"],
    ["projects", "redeploy", "foo"],
    ["images", "pull", "nginx"],
    ["images", "updates", "check"],
    ["images", "vulnerabilities", "ignore", "CVE-1", "--reason", "x"],
    ["gitops", "sync", "s1"],
    ["updater", "run"],
    ["webhooks", "trigger", "tok"],
    ["variables", "sync"],
    ["podman", "autoupdate"],
    ["podman", "pods", "restart", "p"],
]


@pytest.mark.parametrize("args", READONLY_OK, ids=lambda a: " ".join(a))
def test_readonly_allows(args):
    assert ev(*args, readonly=True).decision is Decision.ALLOW


@pytest.mark.parametrize("args", READONLY_DENY, ids=lambda a: " ".join(a))
def test_readonly_denies(args):
    r = ev(*args, readonly=True, confirm=True)
    assert r.decision is Decision.BLOCK
    assert "read-only" in r.reason
    # ...in normal mode routine operations run, everything else asks for confirmation
    expected = Decision.ALLOW if r.command_path in policy.ROUTINE else Decision.NEEDS_CONFIRM
    assert ev(*args).decision is expected


def test_every_readonly_rule_is_a_known_command():
    unknown = [r.prefix for r in policy.READONLY if r.prefix not in policy.KNOWN_COMMANDS]
    assert unknown == []


def test_no_readonly_rule_is_blocked_or_needs_confirm():
    for rule in policy.READONLY:
        args = list(rule.prefix) + list(rule.requires_flags[:1])
        assert ev(*args, readonly=True).decision is Decision.ALLOW, rule


# --- command path resolution -----------------------------------------------------------


@pytest.mark.parametrize(
    "args,expected",
    [
        (["containers", "get", "list"], ("containers", "get")),
        (["images", "vulnerabilities", "image", "nginx"], ("images", "vulnerabilities", "image")),
        (["admin", "backups", "restore", "x"], ("admin", "backups", "restore")),
        (["projects", "destroy", "--remove-volumes", "x"], ("projects", "destroy")),
        (["doctor"], ("doctor",)),
        (["mystery", "cmd", "arg"], ("mystery", "cmd")),
    ],
)
def test_command_path(args, expected):
    assert command_path(args) == expected


def test_positional_named_like_blocked_group_is_not_blocked():
    # A container literally named "auth" must not trip the `auth` rules.
    assert ev("containers", "get", "auth").decision is Decision.ALLOW


# --- sanitisation ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "args,clean,stripped",
    [
        (["containers", "list", "--json"], ["containers", "list"], ["--json"]),
        (["containers", "list", "--json=true"], ["containers", "list"], ["--json=true"]),
        (["containers", "list", "--output", "json"], ["containers", "list"], ["--output", "json"]),
        (["containers", "list", "--output=text"], ["containers", "list"], ["--output=text"]),
        (["projects", "destroy", "x", "--yes"], ["projects", "destroy", "x"], ["--yes"]),
        (["projects", "destroy", "x", "-y"], ["projects", "destroy", "x"], ["-y"]),
        (["projects", "destroy", "x", "--force"], ["projects", "destroy", "x"], ["--force"]),
        (["projects", "destroy", "x", "--force=true"], ["projects", "destroy", "x"], ["--force=true"]),
        (["containers", "delete", "x", "-f"], ["containers", "delete", "x"], ["-f"]),
        (["volumes", "delete", "x", "-f"], ["volumes", "delete", "x"], ["-f"]),
        (["podman", "quadlets", "delete", "q", "-f"], ["podman", "quadlets", "delete", "q"], ["-f"]),
        (["podman", "autoupdate", "-f"], ["podman", "autoupdate"], ["-f"]),
        (["projects", "move", "web", "--to", "2", "-f"], ["projects", "move", "web", "--to", "2"], ["-f"]),
        (["containers", "list", "--log-level", "debug"], ["containers", "list"], ["--log-level", "debug"]),
        (["containers", "list", "--log-json"], ["containers", "list"], ["--log-json"]),
    ],
)
def test_sanitize_strips(args, clean, stripped):
    assert sanitize_args(args) == (clean, stripped)


@pytest.mark.parametrize(
    "args,message",
    [
        (["containers", "list", "--config", "/etc/x"], "managed by the MCP server"),
        (["containers", "list", "-c", "/etc/x"], "managed by the MCP server"),
        (["containers", "list", "--config=/etc/x"], "managed by the MCP server"),
        (["containers", "list", "--env", "2"], "env_id"),
        (["containers", "list", "--env=2"], "env_id"),
        (["projects", "update", "p", "-f", "/root/compose.yml"], "filesystem"),
        (["projects", "update", "p", "--file", "/x"], "filesystem"),
        (["projects", "create", "--env-file", "/proc/1/environ"], "filesystem"),
        (["containers", "create", "--file=/x.json"], "filesystem"),
        (["projects", "destroy", "x", "-yf"], "Combined short flags"),
        (["containers", "list", "a\nb"], "control characters"),
        (["containers", "list", "a\x00b"], "control characters"),
        (["arcane-cli", "containers", "list"], "binary name"),
        (["images", "build", "/srv/app"], "git URL"),
        (["x"] * (policy.MAX_ARGS + 1), "too many"),
        (["containers", "get", "a" * (policy.MAX_ARG_LEN + 1)], "too long"),
    ],
)
def test_sanitize_rejects(args, message):
    with pytest.raises(PolicyError, match=message):
        sanitize_args(args)


def test_images_build_git_context_with_dockerfile_path_ok():
    clean, _ = sanitize_args(["images", "build", "https://github.com/me/app.git", "-f", "docker/Dockerfile"])
    assert clean[-2:] == ["-f", "docker/Dockerfile"]


def test_args_must_be_strings():
    with pytest.raises(PolicyError):
        sanitize_args(["containers", 5])  # type: ignore[list-item]


def test_empty_command_rejected():
    with pytest.raises(PolicyError, match="command words"):
        ev("--all")


# --- long-running ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [["projects", "up", "x"], ["projects", "redeploy", "x"], ["projects", "pull", "x"], ["projects", "build", "x"],
     ["images", "pull", "nginx"], ["images", "build", "https://g/x.git"]],
)
def test_long_running(args):
    assert ev(*args).long_running is True


def test_not_long_running():
    assert ev("containers", "list").long_running is False


def test_known_commands_match_pinned_clis():
    # tests/fixtures/cli-commands-v{2,3}.txt are `--help` of the pinned arcane-cli v2 and v3. The policy holds
    # the union, because the MCP server drives whichever matches the Arcane server. A CLI bump must update both.
    from pathlib import Path

    real: set[tuple[str, ...]] = set()
    for major in (2, 3):
        lines = (Path(__file__).parent / "fixtures" / f"cli-commands-v{major}.txt").read_text().splitlines()
        real |= {tuple(line.split()) for line in lines if line and not line.startswith("#")}
    assert policy.KNOWN_COMMANDS == real


def test_every_policy_rule_targets_a_real_command():
    for table in (policy.BLOCKED, policy.READONLY, policy.CONFIRM):
        for rule in table:
            assert rule.prefix in policy.KNOWN_COMMANDS, rule.prefix
    for path in policy.LONG_RUNNING | policy.FORCE_SHORT_F | policy.ROUTINE | policy.RUNNABLE_GROUPS:
        assert path in policy.KNOWN_COMMANDS, path


def test_cli_v3_1_project_commands():
    # New in arcane-cli v3.1: they leave or copy data to another agent, or run a job's command, so each asks first
    # with its own reason, and the move/copy ones count as self-mutating (they stop the source project).
    for verb in ("copy", "move", "run-job"):
        r = ev("projects", verb, "web", "x")
        assert r.decision is Decision.NEEDS_CONFIRM
        assert r.reason != policy.CONFIRM_DEFAULT_REASON
        assert r.long_running is True
    assert {("projects", "copy"), ("projects", "move")} <= policy.SELF_MUTATING
    assert ("projects", "run-job") not in policy.SELF_MUTATING


# --- arcane-cli v3.4: global secrets, secret providers, saved Git credentials ------------

@pytest.mark.parametrize("args", [["secrets", "delete", "s1"], ["secrets", "providers", "delete", "p1"],
                                  ["repos", "credentials", "delete", "c1"]], ids=lambda a: " ".join(a))
def test_v34_deletes_strip_the_short_force_flag(args):
    r = ev(*args, "-f")
    assert r.decision is Decision.NEEDS_CONFIRM and "-f" in r.stripped and "-f" not in r.args


@pytest.mark.parametrize("flag", ["--credentials-file", "--definition-file"])
def test_secret_provider_file_flags_are_rejected(flag):
    for tail in ([flag, "/data/arcanecli.yml"], [f"{flag}=/data/arcanecli.yml"]):
        with pytest.raises(PolicyError, match="filesystem"):
            ev("secrets", "providers", "create", "--name", "x", *tail, confirm=True)


def test_v35_git_public_key_is_read_only():
    args = ["repos", "credentials", "public-key", "c1"]
    assert ev(*args).decision is Decision.ALLOW
    assert ev(*args, readonly=True).decision is Decision.ALLOW
    assert not policy.env_scoped(("repos", "credentials", "public-key"), 3)


def test_secrets_never_get_a_root_agent_flag():
    # `secrets create --agent` is the secret's scope, so a filled-in root flag would change where it applies.
    for path in (("secrets", "create"), ("secrets", "list"), ("secrets", "providers", "refresh")):
        assert not policy.env_scoped(path, 3)
    assert policy.env_scoped(("podman", "secrets", "list"), 3)


@pytest.mark.parametrize("tail, expected", [
    (["v1", "--value", "x"], "v1"),
    (["--value", "x", "--key", "K", "v1"], "v1"),
    (["--value=x", "--inject", "v1"], "v1"),
    (["--value", "x"], None),
    (["v1", "v2"], None),
    (["--unknown", "v1", "s1"], None),
    (["--", "s1"], None),
])
def test_variable_update_id_is_read_the_way_the_cli_reads_it(tail, expected):
    assert policy.variable_update_id(["variables", "update", *tail]) == expected


# --- arcane-cli v3.6 ----------------------------------------------------------------------------

V36_BLOCKED = """
auth mfa disable;auth mfa status;auth passkeys list;auth profile get;auth profile update;auth avatar upload /data/x;
auth backdrop download;admin groups members add admins bob;admin groups list;admin ldap sync;admin scim rotate;
admin scim status;admin branding set logo /data/x;admin notifications email default /data/x;admin diagnostics logs;
admin diagnostics cmdline;admin diagnostics profile heap;admin backups destinations create;admin backups recovery verify;
admin backups destinations test d1;agents enrollment create --name x;agents enrollment reveal x;agents mtls bundle a;
agents snippets a;swarm tokens get;swarm tokens rotate;swarm key get;swarm unlock;swarm init;swarm join 10.0.0.1;
swarm agents join a;swarm nodes agents deploy n;swarm secrets create s;swarm stacks source shop;
swarm stacks source shop --path .env;swarm stacks render shop;containers exec web sh;containers attach web;
containers logs web;projects logs app;swarm services logs web;podman quadlets journal q;activities watch;
admin events watch;containers stats;containers stats web;system stats;admin diagnostics runtime;
projects compose app;containers compose web;updater patches approve app/web;updater patches rollback app/web;
updater patches reject app/web;projects workspace put app /config/arcanecli.yml x;volumes export data;
images builds workspace put /config/arcanecli.yml x;images builds workspace upload /config/arcanecli.yml;
images builds workspace download x;images vulnerabilities export;podman quadlets preview /config/arcanecli.yml;
secrets providers validate /config/arcanecli.yml;plugin install x;plugin call x y;plugin list;plugin signin x
"""
V36_READONLY = """
admin backups destinations list;admin backups browse b1;admin backups policies list;admin events recent;
containers stats --once;containers stats web --once;system stats --once;system stats --once=true;system df;search nginx;
ports list;swarm services list;swarm status;images patches targets;updater patches list;projects revisions get a r1;
projects updates;projects updates --limit 5;projects updates get app;volumes backups contains b1 a.txt;registries tags list r x
"""
V36_CONFIRM = """
images patch nginx:1;projects backups restore app b1;projects workspace delete app conf;swarm services scale web 3;
swarm services update web --image nginx:2;swarm configs get c;containers top web;podman pods top p;agents sync a;
images builds workspace cat x;podman quadlets file q;admin events clear;registries tags delete r x 1;jobs runs retry j r;
containers edit web --env-rm OLD;projects up app --recreate-volumes;projects redeploy app --remove-orphans
"""


def _cases(spec):
    return [c.split() for c in spec.replace("\n", "").split(";")]


@pytest.mark.parametrize("args", _cases(V36_BLOCKED), ids=" ".join)
def test_v36_blocked(args):
    assert ev(*args, confirm=True).decision is Decision.BLOCK


@pytest.mark.parametrize("args", _cases(V36_READONLY), ids=" ".join)
def test_v36_read_only(args):
    assert ev(*args, readonly=True).decision is Decision.ALLOW


@pytest.mark.parametrize("args", _cases(V36_CONFIRM), ids=" ".join)
def test_v36_needs_confirm(args):
    r = ev(*args)
    assert r.decision is Decision.NEEDS_CONFIRM and r.reason
    assert ev(*args, confirm=True).decision is Decision.ALLOW
    assert ev(*args, readonly=True).decision is Decision.BLOCK


def test_deleting_volume_data_is_named_in_the_reason():
    assert "their data" in ev("projects", "up", "app", "--recreate-volumes").reason
    assert "volumes" in ev("system", "prune", "--volumes", "all").reason
    assert "volumes" not in ev("system", "prune", "--volumes=none").reason
    assert "destroys" in ev("gitops", "create", "--name", "x", "--discover-prune").reason
    assert ev("projects", "up", "app", "--pull", "always", "--build").decision is Decision.ALLOW


def test_registry_check_is_routine_but_not_read_only():
    assert ev("projects", "updates", "get", "app", "--check").decision is Decision.ALLOW
    assert ev("projects", "updates", "get", "app", "--check", readonly=True).decision is Decision.BLOCK


@pytest.mark.parametrize("args", [
    ["system", "upgrade", "--check=false"],
    ["system", "upgrade", "--check", "--check=false"],
    ["system", "upgrade", "--target", "--check"],  # `--check` is the version here
    ["containers", "stats", "--once=false"],
], ids=" ".join)
def test_a_safety_flag_only_counts_when_it_is_really_set(args):
    assert ev(*args, confirm=True).decision is Decision.BLOCK


def test_dry_run_as_another_flags_value_still_asks():
    assert ev("podman", "autoupdate", "--authfile", "--dry-run").decision is Decision.NEEDS_CONFIRM
    assert ev("podman", "autoupdate", "--dry-run").decision is Decision.ALLOW


@pytest.mark.parametrize("args", [
    ["projects", "update", "a", "--override-file", "/config/x"],
    ["projects", "create", "--name", "a", "--include", "/config"],
    ["variables", "update", "v1", "--value-file", "/config/x"],
    ["admin", "backups", "create", "--recovery-key-file", "/config/x"],
    ["gitops", "create", "--predeploy-env-file", "/config/x"],
    ["swarm", "services", "create", "w", "--registry-auth-file=/config/x"],
    ["podman", "pods", "create", "--name", "p", "--label-file", "/config/x"],
], ids=" ".join)
def test_v36_local_file_flags_are_rejected(args):
    with pytest.raises(PolicyError, match="reads a file"):
        sanitize_args(args)


@pytest.mark.parametrize("args, message", [
    (["admin", "diagnostics", "actors", "--watch"], "interrupted"),
    (["admin", "diagnostics", "actors", "-w"], "interrupted"),
    (["swarm", "services", "create", "web", "--", "sleep", "infinity"], "not supported"),
    (["projects", "restart", "app", "--"], "not supported"),
], ids=str)
def test_streaming_flags_and_bare_double_dash_are_rejected(args, message):
    with pytest.raises(PolicyError, match=message):
        sanitize_args(args)


@pytest.mark.parametrize("args", [
    ["containers", "edit", "web", "--privileged"],
    ["containers", "edit", "web", "-v", "/:/host"],
    ["containers", "edit", "web", "-v/var/run/docker.sock:/s"],
    ["containers", "edit", "web", "--mount", "type=bind,source=/etc,target=/x"],
    ["containers", "create", "--mount=type=bind,target=/x,src=/var/run/docker.sock"],
    ["containers", "create", "--cap-add", "SYS_ADMIN"],
    ["containers", "create", "--cap-add=cap_sys_admin"],
    ["podman", "pods", "create", "--name", "p", "-v", "/:/host"],
    ["podman", "pods", "create", "--name", "p", "--device", "/dev/sda"],
    ["podman", "pods", "create", "--name", "p", "--pid", "host"],
    ["podman", "pods", "create", "--name", "p", "--security-opt", "seccomp=unconfined"],
    ["podman", "pods", "create", "--name", "p", "--hosts-file", "/etc/shadow"],
    ["podman", "pods", "create", "--name", "p", "--infra-conmon-pidfile", "/srv/x"],
    ["swarm", "services", "create", "web", "--volume", "/var/run/docker.sock:/s"],
    ["swarm", "services", "update", "web", "-v", "/:/host"],
    ["gitops", "update", "s", "--predeploy-mount", "/:/host"],
    ["volumes", "create", "--name", "v", "--opt", "type=none", "--opt", "o=bind", "--opt", "device=/"],
], ids=" ".join)
def test_host_takeover_flags_beyond_containers_create(args):
    r = ev(*args, confirm=True)
    assert r.decision is Decision.BLOCK and "control of the Docker host" in r.reason


@pytest.mark.parametrize("args", [
    ["containers", "edit", "web", "--mount", "type=bind,source=/mnt/user/appdata,target=/config"],
    ["containers", "edit", "web", "-v", "appdata:/config", "--cap-add", "NET_ADMIN", "-eTZ=UTC"],
    ["podman", "pods", "create", "-n", "p", "--device", "/dev/dri", "--hosts-file", "image"],
    ["volumes", "create", "--name", "v", "--opt", "device=:/export/media", "--opt", "type=nfs"],
], ids=" ".join)
def test_ordinary_container_settings_only_ask(args):
    assert ev(*args).decision is Decision.NEEDS_CONFIRM


@pytest.mark.parametrize("args", [
    ["projects", "workspace", "rename", "app", ".env", "notes.txt"],
    ["volumes", "workspace", "move", "data", "app/.env", "public"],
    ["images", "builds", "workspace", "cat", "app/.env"],
    ["images", "builds", "workspace", "rename", ".env.prod", "x"],
], ids=" ".join)
def test_env_files_cannot_be_renamed_and_then_read(args):
    r = ev(*args, confirm=True)
    assert r.decision is Decision.BLOCK and ".env" in r.reason
