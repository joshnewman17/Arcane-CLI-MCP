"""Declarative command policy for ``arcane_run``.

Everything that decides whether a command may run lives in this file, so it can
be audited in one place. The tables are keyed by *command paths*: the leading
subcommand words of an ``arcane-cli`` invocation, e.g. ``("projects", "destroy")``.

Evaluation order (first match wins):

1. Argument sanitisation: confirmation and output flags are stripped, unsafe
   flags are rejected, and the command words must come first, spelled out in
   full (see ``sanitize_args``). This keeps the path the policy sees identical
   to the command the CLI will run.
2. ``BLOCKED``: always rejected, even with ``confirm=true`` ("do it in the UI").
   So are container settings that hand over the Docker host (``host_takeover``).
3. Read-only mode: when ``ARCANE_MCP_READONLY=true``, only ``READONLY`` paths
   run. Everything else is denied by default.
4. ``READONLY`` and ``ROUTINE`` paths run without confirmation. Every other
   command needs ``confirm=true`` (default deny); ``CONFIRM`` only supplies a
   more specific reason for some of them.

Verified against ``arcane-cli`` v2.17.x and v3.5.x ``--help`` (see ``compat.py``: the MCP server drives
whichever matches the Arcane server, so the tables below hold both generations' commands). Re-check this file
when you bump either pinned CLI version; ``tests/test_policy.py`` covers every rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

from . import hostsafety
from .audit import is_non_secret_var, is_secret_var_name

Path = tuple[str, ...]


def _p(spec: str) -> Path:
    return tuple(spec.split())


@dataclass(frozen=True)
class Rule:
    prefix: Path
    reason: str = ""
    # The rule does not apply when any of these flags is present
    # (e.g. ``system upgrade --check`` is allowed).
    unless_flags: tuple[str, ...] = ()
    # For READONLY rules: the rule only applies when one of these flags is present.
    requires_flags: tuple[str, ...] = ()


_UI = "Do this in the Arcane web UI."
_GITOPS = (
    "Deploys the compose file from a git repository as it is now. This server can't check that file for "
    "host-level settings (privileged mode, Docker socket mounts), so make sure you trust the repository and branch."
)
_GITOPS_PUSH = (
    "Links the project to a git repository and pushes its files there (bidirectional mode also deploys "
    "changes from git). Make sure the repository is private and only meant-to-share paths are pushed."
)
_GITOPS_UPDATE = (
    "Changes a GitOps sync. Depending on its mode it deploys from git (this server can't check that compose "
    "file for host-level settings) or pushes the project's files to git."
)
_GITOPS_SYNC = (
    "Runs the sync now: a deploy sync deploys the compose file from git as it is now (this server can't check it "
    "for host-level settings), a backup sync pushes the project's files to git, a bidirectional sync does both."
)
_GITOPS_RESOLVE = (
    "Settles a sync conflict: use_arcane (the default) pushes Arcane's copies of the files to git, "
    "use_repository overwrites the project's files with the repository's copies."
)
GLOBAL_SECRETS = (
    "Global secrets can't be set with arcane_run, because the value would pass through the chat. Use "
    "arcane_global_secret, where the user types the value on a one-time page, or the Arcane web UI."
)
_LOCAL_FS = (
    "This command reads or writes files on the MCP server's own filesystem, "
    "which holds no user files and does hold credentials. Use the Arcane web UI."
)

# --- 1. Blocked entirely -----------------------------------------------------
BLOCKED: tuple[Rule, ...] = (
    # Credentials, sessions and identity.
    Rule(_p("auth login"), f"Interactive login is not supported. {_UI}"),
    Rule(_p("auth logout"), f"Would break this server's session. {_UI}"),
    Rule(_p("auth refresh"), "Session management is not exposed."),
    Rule(_p("auth password"), f"Password changes are out of scope. {_UI}"),
    Rule(_p("auth api-keys"), f"API key management is out of scope. {_UI}"),
    Rule(_p("auth federated"), "Federated credential exchange is not exposed."),
    Rule(_p("auth oidc"), "OIDC login is not exposed."),
    Rule(_p("admin users"), f"User management is out of scope. {_UI}"),
    Rule(_p("admin roles"), f"Role management is out of scope. {_UI}"),
    Rule(_p("admin federated"), f"Federated credential management is out of scope. {_UI}"),
    Rule(_p("admin oidc"), f"OIDC management is out of scope. {_UI}"),
    Rule(_p("admin api-keys"), f"API key management is out of scope. {_UI}"),
    Rule(_p("admin backups restore"), f"Restoring an Arcane backup is too destructive for automation. {_UI}"),
    Rule(_p("admin backups recovery"), f"Backup recovery keys are credentials. {_UI}"),
    Rule(_p("admin notifications settings set"), f"Settings management is out of scope. {_UI}"),
    Rule(_p("admin notifications settings delete"), f"Settings management is out of scope. {_UI}"),
    Rule(_p("settings update"), f"Settings management is out of scope. {_UI}"),
    Rule(_p("settings set"), f"Settings management is out of scope. {_UI}"),
    # The CLI's own config holds the API key and is managed by this server.
    Rule(_p("config backup"), "The CLI config is managed by the MCP server."),
    Rule(_p("config init"), "The CLI config is managed by the MCP server."),
    Rule(_p("config set"), "The CLI config is managed by the MCP server."),
    Rule(_p("config show"), "The CLI config is managed by the MCP server."),
    # Binary / platform lifecycle.
    Rule(_p("self-update"), "The CLI version is pinned in the Docker image. Rebuild the image to upgrade."),
    Rule(
        _p("system upgrade"),
        f"Upgrading Arcane itself is not allowed here (only `--check` / `--status`). {_UI}",
        unless_flags=("--check", "--status"),
    ),
    Rule(_p("generate"), "Generating secrets and certificates is out of scope."),
    # Connections to Docker hosts and backup storage carry credentials and decide where data goes.
    Rule(_p("environments create"), f"Adding Docker hosts is out of scope. {_UI}"),
    Rule(_p("environments update"), f"Changing a Docker host connection is out of scope. {_UI}"),
    Rule(_p("environments switch"), "The CLI config is managed by the MCP server. Pass `env_id` instead."),
    # Arcane v3 renamed environments to agents.
    Rule(_p("agents create"), f"Adding Docker hosts is out of scope. {_UI}"),
    Rule(_p("agents update"), f"Changing a Docker host connection is out of scope. {_UI}"),
    Rule(_p("admin backups s3 create"), f"Backup storage credentials are out of scope. {_UI}"),
    Rule(_p("admin backups s3 update"), f"Backup storage credentials are out of scope. {_UI}"),
    # Local filesystem of the MCP container.
    Rule(_p("images upload"), _LOCAL_FS),
    Rule(_p("images export"), _LOCAL_FS),
    Rule(_p("projects workspace download"), _LOCAL_FS),
    # arcane-cli v3.2: project archives (compose files plus volume data) are local tar.gz files.
    Rule(_p("projects export"), _LOCAL_FS),
    Rule(_p("projects import"), _LOCAL_FS),
    Rule(_p("volumes workspace download"), _LOCAL_FS),
    Rule(_p("volumes workspace put"), _LOCAL_FS),
    Rule(_p("volumes backups download"), _LOCAL_FS),
    Rule(_p("volumes backups upload"), _LOCAL_FS),
    Rule(_p("templates download"), _LOCAL_FS),
    # arcane-cli v3.5: compiles a local directory of Go code, runs it here and writes a zip.
    Rule(_p("plugin"), "Building Arcane plugins compiles and runs local code, which this server never does. "
                       "Run `arcane-cli plugin build` on your own machine."),
    Rule(_p("podman kube play"), _LOCAL_FS),
    Rule(_p("podman kube down"), _LOCAL_FS),
    Rule(_p("podman quadlets install"), _LOCAL_FS),
    # The secret value can only come from --file (a local file) or stdin (never connected),
    # so through MCP these could only create empty secrets.
    Rule(_p("podman secrets create"), f"Secret values can't be passed safely through MCP. {_UI}"),
    Rule(_p("podman secrets update"), f"Secret values can't be passed safely through MCP. {_UI}"),
    # arcane-cli v3.4: saved Git credentials are read as JSON from stdin, which is never connected.
    Rule(_p("repos credentials create"), f"Git credentials can't be passed safely through MCP. {_UI}"),
    Rule(_p("repos credentials update"), f"Git credentials can't be passed safely through MCP. {_UI}"),
    # Global secrets: the value would pass through the chat. `variables create|update` can set them too, see
    # `global_secret_write`.
    Rule(_p("secrets create"), GLOBAL_SECRETS),
    Rule(_p("secrets update"), GLOBAL_SECRETS),
    # External secret providers carry credentials and decide where every agent's secrets come from. `update` and
    # `test --id` can also point a saved provider's stored credentials at another address.
    Rule(_p("secrets providers create"), f"Secret provider connections are out of scope. {_UI}"),
    Rule(_p("secrets providers update"), f"Secret provider connections are out of scope. {_UI}"),
    Rule(_p("secrets providers test"), f"Secret provider connections are out of scope. {_UI} "
                                       "`secrets providers list` shows each provider's last fetch and error."),
)

# --- 3. Read-only allowlist (default deny in read-only mode) -------------------
READONLY: tuple[Rule, ...] = tuple(
    Rule(_p(s))
    for s in (
        "activities get", "activities list",
        "admin backups discover", "admin backups list", "admin backups policies",
        "admin backups s3 get", "admin backups s3 list",
        "admin events list", "admin events stats", "admin notifications settings get",
        "auth me",
        "config path", "config test",
        "containers counts", "containers get", "containers list", "containers updates",
        "doctor",
        "environments get", "environments list", "environments test", "environments version",
        "agents get", "agents list", "agents test", "agents version",
        "gitops files", "gitops get", "gitops history", "gitops list", "gitops preview", "gitops status",
        "images attestations", "images builds", "images builds get", "images counts", "images get",
        "images history",
        "images list", "images search", "images updates summary",
        "images vulnerabilities ignored", "images vulnerabilities image", "images vulnerabilities list",
        "images vulnerabilities status", "images vulnerabilities summary",
        "jobs list", "jobs schedules get",
        "networks counts", "networks get", "networks list", "networks topology",
        "projects counts", "projects get", "projects list", "projects tags", "projects updates",
        "projects workspace cat",
        "registries get", "registries list", "registries test", "registries usage",
        "repos branches", "repos credentials list", "repos credentials public-key", "repos files", "repos get",
        "repos list", "repos test",
        # Names, scopes and fetch status only: Arcane never returns the values or the providers' credentials.
        "secrets list", "secrets providers list", "secrets providers presets",
        "settings list", "settings public",
        "system info",
        "templates content", "templates default", "templates get", "templates list",
        "templates registries",
        "updater history", "updater status",
        "variables list",
        "version",
        "volumes backups files", "volumes backups list", "volumes backups policy", "volumes counts",
        "volumes get", "volumes list",
        "volumes sizes", "volumes usage",
        "webhooks list",
        "podman status", "podman pods list", "podman pods inspect", "podman quadlets list", "podman quadlets get",
        "podman secrets list", "podman secrets inspect", "podman kube generate",
    )
) + (
    Rule(_p("system upgrade"), requires_flags=("--check", "--status")),
    Rule(_p("variables sync"), requires_flags=("--status",)),
    Rule(_p("podman autoupdate"), requires_flags=("--dry-run",)),
)

# --- 4. Routine changes that run without confirm=true ---------------------------
# Day-to-day operations the playbooks use: start/stop/restart, pull and redeploy, update checks and scans.
# They don't delete data and are easy to undo. Everything else outside READONLY needs confirm=true.
# (Aimed at the MCP server itself, these still need confirm=true and allow_self=true; see SELF_MUTATING.)
ROUTINE: frozenset[Path] = frozenset(
    _p(s)
    for s in (
        "containers start", "containers stop", "containers restart", "containers pause", "containers unpause",
        "containers update", "containers redeploy",
        "projects up", "projects redeploy", "projects restart", "projects pull", "projects upgrade",
        "images pull", "images updates check", "images vulnerabilities scan",
        "activities cancel", "system convert",
    )
)

# --- 5. Specific reasons for confirm=true ----------------------------------------
# Default reason for commands that change something and aren't listed here.
CONFIRM_DEFAULT_REASON = "This command changes your setup and isn't on the routine list."
CONFIRM: tuple[Rule, ...] = (
    Rule(_p("projects destroy"), "Removes the project's containers and, by default, its files."),
    Rule(_p("projects down"), "Stops every service in the project."),
    # arcane-cli v3.1: cross-agent copy/move and one-off Compose jobs.
    Rule(_p("projects move"), "Moves the project to another agent and stops it on this one (Arcane v3.2 keeps "
                              "its files and volumes here); by default it also copies volume data, stopping "
                              "the project while it does."),
    Rule(_p("projects copy"), "Deploys a copy of the project on another agent; with --volumes it stops the "
                              "project while its volume data is copied."),
    Rule(_p("projects run-job"), "Runs a one-off Compose job container with the command its compose file defines."),
    Rule(_p("system prune"), "Removes unused containers, images, networks and build cache."),
    Rule(_p("system containers stop"), "Stops every container in the environment."),
    Rule(_p("images prune"), "Removes unused images."),
    Rule(_p("images remove"), "Removes an image."),
    Rule(_p("volumes delete"), "Deletes a volume and its data."),
    Rule(_p("volumes prune"), "Deletes all unused volumes and their data."),
    Rule(_p("volumes backups restore"), "Overwrites volume contents from a backup."),
    Rule(_p("containers delete"), "Removes a container."),
    Rule(_p("containers kill"), "Kills a running container."),
    Rule(_p("networks delete"), "Removes a network."),
    Rule(_p("networks prune"), "Removes all unused networks."),
    Rule(_p("activities clear"), "Clears activity history."),
    # Not routine: `jobs run auto-patch` can recreate running workloads when image patching deploys automatically,
    # and `jobs run auto-update` applies every pending update.
    Rule(_p("jobs run"), "Runs an Arcane job now, outside its schedule. Image Auto Patch (auto-patch) builds patched "
                         "images and, when After verification is set to deploy automatically, recreates the "
                         "workloads using them; Auto Update (auto-update) applies pending updates."),
    # arcane-cli v3.5 added the auto-update, prune, auto-patch and auto-heal schedules.
    Rule(_p("jobs schedules update"), "Changes when Arcane's background jobs run, including the ones that apply "
                                      "updates, prune, patch images and restart unhealthy containers."),
    Rule(_p("volumes workspace cat"), "Prints a file from inside a volume, which can hold credentials (keys, "
                                      "databases, app secrets) that redaction may not recognise."),
    # GitOps deploys a compose file from git that this server never sees, so its host-level checks can't apply.
    # Backup and bidirectional syncs push project files to git instead (or as well); see _confirm_reason.
    # Templates are global (shared by every environment). Projects made from one keep their own copy.
    Rule(_p("templates delete"), "Deletes a template for every environment; projects already created from it "
                                 "keep their own compose file."),
    Rule(_p("templates update"), "Changes a template for every environment."),
    Rule(_p("templates registries update"), "Changes a template registry: where Arcane downloads community "
                                            "templates (third-party compose files) from, or whether it is used."),
    Rule(_p("templates registries delete"), "Removes a template registry and the templates it provides."),
    Rule(_p("templates fetch"), "Makes the Arcane server download a template registry index from the given URL."),
    # arcane-cli v3.4. No value is involved in these.
    Rule(_p("secrets delete"), "Deletes a global secret. Projects that reference it get an empty value the next time "
                               "they are deployed."),
    Rule(_p("secrets providers delete"), "Removes an external secret provider and every secret it supplies to "
                                         "projects."),
    Rule(_p("secrets providers refresh"), "Fetches the provider's secrets now and sends them to every agent, "
                                          "replacing the current values."),
    Rule(_p("repos credentials delete"), "Deletes a saved Git credential."),
    Rule(_p("gitops sync"), _GITOPS_SYNC),
    Rule(_p("gitops create"), _GITOPS),
    Rule(_p("gitops import"), _GITOPS),
    Rule(_p("gitops update"), _GITOPS_UPDATE),
    Rule(_p("gitops resolve"), _GITOPS_RESOLVE),
)

# Commands whose final word is one of these get the "removes data" reason.
CONFIRM_VERBS = frozenset({"delete", "remove", "prune", "destroy", "clear", "restore"})

# Commands that stream progress and can run for a long time (LONG_TIMEOUT_S).
LONG_RUNNING: frozenset[Path] = frozenset(
    _p(s)
    for s in (
        "projects up", "projects redeploy", "projects pull", "projects build", "projects upgrade",
        "projects copy", "projects move", "projects run-job",
        "images pull", "images build",
        "containers update", "containers redeploy",
        "updater run", "gitops sync", "system prune", "images vulnerabilities scan", "podman autoupdate",
    )
)

# Commands that stop, restart or recreate their target. Aimed at the MCP server's own project or
# containers they would kill the server mid-call, so they need confirm=true AND allow_self=true.
SELF_MUTATING: frozenset[Path] = frozenset(
    _p(s)
    for s in (
        "containers update", "containers redeploy", "containers restart", "containers stop", "containers kill",
        "containers delete", "containers pause", "containers edit",
        "projects redeploy", "projects down", "projects up", "projects pull", "projects restart",
        "projects destroy", "projects upgrade", "projects archive", "projects build",
        "projects copy", "projects move",
    )
)
# Environment-wide commands that would also take the MCP server down with everything else.
SELF_MUTATING_ALL: frozenset[Path] = frozenset({_p("system containers stop"), _p("updater run")})

# Command groups that don't take `--env` (everything else is environment-scoped).
NON_ENV_GROUPS = frozenset({"auth", "config", "version", "completion", "self-update", "generate", "doctor", "help"})
# Arcane v3's CLI marks more groups as global. `admin` must not get a root `--agent`: `admin oidc`/`admin federated`
# have their own `--agent` flag (the role-assignment scope) that the root one would silently fill in.
NON_ENV_GROUPS_V3 = NON_ENV_GROUPS | {"agents", "admin", "registries", "repos", "secrets", "templates",
                                       "variables"}

# Every command path in arcane-cli v2.17.x and v3.5.x (tests/fixtures/cli-commands-v{2,3}.txt).
# Used to work out where the command path ends and positional arguments begin.
KNOWN_COMMANDS: frozenset[Path] = frozenset(
    _p(s)
    for s in """
activities;activities cancel;activities clear;activities get;activities list;admin;admin api-keys;
admin api-keys create;admin api-keys delete;admin api-keys get;admin api-keys list;admin api-keys update;
admin backups;admin backups create;admin backups delete;admin backups discover;admin backups list;
admin backups policies;admin backups policies update;admin backups recovery;admin backups recovery generate;
admin backups recovery set;admin backups restore;admin backups s3;admin backups s3 create;
admin backups s3 delete;admin backups s3 get;admin backups s3 list;admin backups s3 test;
admin backups s3 update;admin backups upload;admin events;admin events delete;admin events list;
admin events stats;admin federated;admin federated create;admin federated delete;admin federated get;
admin federated list;admin federated update;admin notifications;admin notifications settings;
admin notifications settings delete;admin notifications settings get;admin notifications settings set;
admin notifications test;admin oidc;admin oidc create;admin oidc delete;admin oidc list;admin oidc update;
admin roles;admin roles assign;admin roles assignments;admin roles create;admin roles delete;admin roles get;
admin roles list;admin roles permissions;admin roles update;admin users;admin users create;
admin users delete;admin users get;admin users list;admin users update;auth;auth api-keys;
auth api-keys create;auth api-keys delete;auth api-keys list;auth federated;auth login;auth logout;auth me;
auth oidc;auth password;auth refresh;config;config backup;config init;config path;config set;config show;
config test;containers;containers auto-update;containers commit;containers counts;containers create;
containers delete;containers edit;containers get;containers kill;containers list;containers pause;
containers redeploy;containers restart;containers start;containers stop;containers unpause;
agents;agents create;agents delete;agents get;agents list;agents test;agents tunnel;agents tunnel restart;
agents update;agents version;gitops history;gitops preview;gitops resolve;settings set;
containers update;containers updates;doctor;environments;environments create;environments delete;
environments get;environments list;environments switch;environments test;environments update;
environments version;generate;generate apikey;generate mtls;generate secret;generate tls;gitops;
gitops create;gitops delete;gitops files;gitops get;gitops import;gitops list;gitops status;gitops sync;
gitops update;images;images attestations;images build;images builds;images builds get;images counts;
images export;images get;images history;images list;images prune;images pull;images remove;images search;
images tag;images updates;images updates check;images updates summary;images upload;images vulnerabilities;
images vulnerabilities ignore;images vulnerabilities ignored;images vulnerabilities image;
images vulnerabilities list;images vulnerabilities scan;images vulnerabilities status;
images vulnerabilities summary;images vulnerabilities unignore;jobs;jobs list;jobs run;jobs schedules;
jobs schedules get;jobs schedules update;networks;networks connect;networks counts;networks create;
networks delete;networks disconnect;networks get;networks list;networks prune;networks topology;projects;
projects archive;projects build;projects counts;projects create;projects destroy;projects down;
projects copy;projects export;projects get;projects import;projects list;projects move;projects pull;projects redeploy;projects restart;
projects run-job;projects tag;projects tags;
projects unarchive;projects up;projects update;projects updates;projects upgrade;projects workspace;
projects workspace cat;projects workspace download;projects workspace update;registries;registries create;
registries delete;registries get;registries list;registries test;registries update;registries usage;repos;
repos branches;repos create;repos credentials;repos credentials create;repos credentials delete;
repos credentials list;repos credentials public-key;repos credentials update;
repos delete;repos files;repos get;repos list;repos test;repos update;
secrets;secrets create;secrets delete;secrets list;secrets providers;secrets providers create;
secrets providers delete;secrets providers list;secrets providers presets;secrets providers refresh;
secrets providers test;secrets providers update;secrets update;
self-update;self-update channel;self-update channel next;self-update channel stable;self-update run;
settings;settings list;settings public;settings update;system;system containers;system containers start;
system containers stop;system convert;system info;system prune;system upgrade;templates;templates content;
templates create;templates default;templates default save;templates delete;templates download;
templates fetch;templates get;templates list;templates registries;templates registries delete;
templates registries update;templates update;updater;updater history;updater run;updater status;variables;
variables create;variables delete;variables list;variables sync;variables update;version;volumes;
volumes backups;volumes backups create;volumes backups delete;volumes backups download;
volumes backups files;volumes backups list;volumes backups policy;volumes backups policy update;
volumes backups restore;volumes backups upload;volumes counts;volumes create;volumes delete;volumes get;
volumes list;volumes prune;volumes rename;volumes sizes;volumes usage;volumes workspace;
volumes workspace cat;volumes workspace download;volumes workspace put;webhooks;webhooks create;
webhooks delete;webhooks list;webhooks trigger;webhooks update;
plugin;plugin build;
podman;podman autoupdate;podman kube;podman kube down;podman kube generate;podman kube play;podman pods;
podman pods create;podman pods delete;podman pods inspect;podman pods list;podman pods restart;podman pods start;
podman pods stop;podman quadlets;podman quadlets delete;podman quadlets get;podman quadlets install;
podman quadlets list;podman quadlets restart;podman quadlets start;podman quadlets stop;podman secrets;
podman secrets create;podman secrets delete;podman secrets inspect;podman secrets list;podman secrets update;
podman status
""".replace("\n", "").split(";")
    if s.strip()
)

# Command groups: paths that have subcommands of their own.
GROUPS: frozenset[Path] = frozenset(c[:-1] for c in KNOWN_COMMANDS if len(c) > 1)
# Groups that also run on their own with positional arguments or value flags. After any other group, the
# next word must be one of its subcommands, so an alias or a flag placed early can't change which command runs.
RUNNABLE_GROUPS: frozenset[Path] = frozenset({_p("images builds"), _p("volumes backups policy")})

# --- Argument sanitisation tables ---------------------------------------------

# Stripped silently; confirmation only comes from confirm=true, and the server
# always adds --json itself.
STRIP_FLAGS = frozenset({"--yes", "-y", "--force", "--json"})
STRIP_FLAGS_WITH_VALUE = frozenset({"--output"})
# Diagnostic flags that could make the CLI log request details.
STRIP_DIAGNOSTIC_FLAGS = frozenset({"--log-json"})
STRIP_DIAGNOSTIC_FLAGS_WITH_VALUE = frozenset({"--log-level"})

# Commands where ``-f`` is short for ``--force`` (stripped). Everywhere else
# ``-f`` means ``--file`` (rejected, see LOCAL_FILE_FLAGS).
FORCE_SHORT_F: frozenset[Path] = frozenset(
    _p(s)
    for s in (
        "activities cancel", "activities clear", "containers delete", "images remove",
        "networks delete", "networks prune", "projects destroy", "system upgrade",
        "volumes delete", "volumes prune", "podman pods delete", "podman quadlets delete",
        "podman secrets delete", "podman autoupdate", "podman kube down",
        "admin events delete", "gitops delete", "registries delete", "repos delete",
        "templates delete", "variables delete", "webhooks delete", "environments delete",
        "agents delete", "gitops resolve",
        "volumes backups delete", "admin backups delete", "admin backups s3 delete",
        "templates registries delete", "projects move",
        "repos credentials delete", "secrets delete", "secrets providers delete",
    )
)
# Where a dedicated tool replaces a command's local-file flags.
_FILE_FLAG_ALTERNATIVES: dict[Path, str] = {
    _p("projects create"): "Use arcane_project_create to create a project from compose content.",
    _p("projects update"): "Use arcane_project_compose to replace a project's compose file.",
    _p("templates create"): "Use arcane_template_save to create a template from compose content.",
    _p("templates update"): "Use arcane_template_save with `template` to change a template's compose file.",
    _p("templates default save"): "Change the default templates for new projects in the Arcane UI.",
    _p("containers edit"): "Use arcane_container_edit to change a standalone container's settings.",
    _p("containers create"): "Use arcane_container_create to create a container from a JSON spec.",
    _p("projects workspace update"): "Use arcane_project_file to write a file into a project's folder.",
    _p("images build"): "Use arcane_image_build to build from a Dockerfile given as text.",
}

# Commands where ``-f/--file`` is a path inside a remote build context, not a local file.
REMOTE_FILE_FLAG_OK: frozenset[Path] = frozenset({_p("images build")})

REJECT_FLAGS: dict[str, str] = {
    "--config": "The CLI config is managed by the MCP server.",
    "-c": "The CLI config is managed by the MCP server.",
    "--env": "Pass the environment with the `env_id` parameter instead of `--env`.",
    "--agent": "Pass the environment with the `env_id` parameter instead of `--agent`.",
}
LOCAL_FILE_FLAGS = frozenset(
    {"--file", "-f", "--env-file", "--dockerfile-inline", "--token-file", "--extra-file", "--provider-config",
     # `repos create/update`: paths of SSH and OpenPGP key files the CLI reads and uploads.
     "--ssh-key", "--signing-key",
     # `secrets providers create/update/test`.
     "--credentials-file", "--definition-file"}
)

MAX_ARGS = 64
MAX_ARG_LEN = 4096
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class Decision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    NEEDS_CONFIRM = "needs_confirmation"


@dataclass
class PolicyResult:
    decision: Decision
    command_path: Path
    args: list[str]
    reason: str = ""
    stripped: list[str] = field(default_factory=list)
    long_running: bool = False
    help: bool = False


class PolicyError(ValueError):
    """Raised for malformed or disallowed arguments."""


def command_path(args: list[str]) -> Path:
    """Return the longest known command path at the start of ``args``.

    Unknown commands fall back to the leading non-flag words (at most two), so
    prefix rules still apply to commands added in newer CLI versions.
    """
    words: list[str] = []
    for a in args:
        if a.startswith("-"):
            break
        words.append(a)
    best: Path = ()
    for i in range(1, len(words) + 1):
        if tuple(words[:i]) in KNOWN_COMMANDS:
            best = tuple(words[:i])
    if not best:
        best = tuple(words[:2])
    return best


def env_scoped(path: Path, major: int = 2) -> bool:
    """Whether the command takes the environment flag (`--env` in v2, `--agent` in v3; see NON_ENV_GROUPS)."""
    return bool(path) and path[0] not in (NON_ENV_GROUPS_V3 if major >= 3 else NON_ENV_GROUPS)


def positionals(args: list[str], path: Path) -> list[str]:
    """Non-flag words after the command path (targets such as container or project names)."""
    return [a for a in args[len(path):] if not a.startswith("-")]


_SHORT = re.compile(r"^-[A-Za-z]")


def _flag_name(token: str) -> str:
    """The flag a token sets: ``--name=v`` -> ``--name``; ``-fVALUE`` / ``-f=v`` -> ``-f`` (pflag's attached form)."""
    if token.startswith("--"):
        return token.split("=", 1)[0]
    if _SHORT.match(token):
        return token[:2]
    return ""


def _inline_value(token: str) -> str | None:
    """The value attached to a flag token (``--a=v``, ``-a=v``, ``-av``), or None."""
    if token.startswith("--"):
        return token.split("=", 1)[1] if "=" in token else None
    if _SHORT.match(token) and len(token) > 2:
        return token[3:] if token[2] == "=" else token[2:]
    return None


def _matches(path: Path, rule: Rule) -> bool:
    return path[: len(rule.prefix)] == rule.prefix


def _has_flag(args: list[str], names: tuple[str, ...]) -> bool:
    return any(_flag_name(a) in names for a in args)


def check_command_shape(args: list[str]) -> None:
    """Require the full command words first, so the CLI runs exactly the command the policy checked.

    The CLI's parser skips flags while it looks for subcommands and also accepts aliases, so
    ``group --flag sub`` or an abbreviated subcommand would otherwise run a different command than the
    one the policy saw.
    """
    if not args:
        return
    if args[0].startswith("-"):
        raise PolicyError("Start with the command words, then the flags, e.g. ['containers', 'list', '--all'].")
    path = command_path(args)
    if path not in KNOWN_COMMANDS:
        raise PolicyError(
            f"`{args[0]}` is not an arcane-cli command group. Use the full names that arcane_cli_help lists "
            "(aliases and abbreviations aren't accepted)."
        )
    if path not in GROUPS:
        return
    rest = args[len(path):]
    if not rest:
        return
    children = {c[-1] for c in KNOWN_COMMANDS if len(c) == len(path) + 1 and c[: len(path)] == path}
    where = " ".join(path)
    if not rest[0].startswith("-") and path not in RUNNABLE_GROUPS:
        raise PolicyError(
            f"`{rest[0]}` is not a subcommand of `{where}`. Use the full name from arcane_cli_help "
            f"(one of: {', '.join(sorted(children))}); aliases and abbreviations aren't accepted."
        )
    if path in RUNNABLE_GROUPS:
        # The group takes its own arguments; only a subcommand name further on would change the command.
        misplaced = [a for a in rest if not a.startswith("-") and a in children]
    else:
        misplaced = [a for a in rest[1:] if not a.startswith("-")]
    if misplaced:
        example = ", ".join(f"'{w}'" for w in (*path, "<subcommand>"))
        raise PolicyError(
            f"Put flags after the full command: the command words must come first, e.g. [{example}, ..., '--flag']."
        )


def check_tokens(args: list[str]) -> None:
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise PolicyError("args must be a list of strings")
    if len(args) > MAX_ARGS:
        raise PolicyError(f"too many arguments (max {MAX_ARGS})")
    for a in args:
        if len(a) > MAX_ARG_LEN:
            raise PolicyError(f"argument too long (max {MAX_ARG_LEN} characters)")
        if _CONTROL.search(a):
            raise PolicyError("arguments may not contain control characters or newlines")


def sanitize_args(args: list[str]) -> tuple[list[str], list[str]]:
    """Strip confirmation/output flags and reject unsafe ones.

    Returns ``(clean_args, stripped)``. Raises ``PolicyError`` on rejection.
    """
    check_tokens(args)
    if args and args[0] in {"arcane-cli", "arcane"}:
        raise PolicyError("Do not include the binary name; start with the command group, e.g. ['containers', 'list'].")
    check_command_shape(args)
    path = command_path(args)
    clean: list[str] = []
    stripped: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        name = _flag_name(tok)
        has_inline_value = _inline_value(tok) is not None
        if name in REJECT_FLAGS:
            raise PolicyError(REJECT_FLAGS[name])
        attached_value = path in _CONTAINER_SPEC_COMMANDS and name in _SHORT_WITH_VALUE
        if re.match(r"^-[A-Za-z]{2,}$", tok) and not attached_value:
            # Bundled short flags like `-yf` would hide --yes/--force from the checks above.
            raise PolicyError(f"Combined short flags ({tok}) are not supported; pass each flag separately.")
        if name == "-f" and path in FORCE_SHORT_F:
            stripped.append(tok)
            i += 1
            continue
        if name in LOCAL_FILE_FLAGS and not (path in REMOTE_FILE_FLAG_OK and name in {"-f", "--file"}):
            raise PolicyError(
                f"`{name}` reads a file from the MCP server's filesystem, which is not supported. "
                + _FILE_FLAG_ALTERNATIVES.get(path, "Use the Arcane web UI for operations that need local files.")
            )
        if name in STRIP_FLAGS or name in STRIP_DIAGNOSTIC_FLAGS:
            stripped.append(tok)
            i += 1
            continue
        if name in STRIP_FLAGS_WITH_VALUE or name in STRIP_DIAGNOSTIC_FLAGS_WITH_VALUE:
            stripped.append(tok)
            i += 1
            if not has_inline_value and i < len(args) and not args[i].startswith("-"):
                stripped.append(args[i])
                i += 1
            continue
        clean.append(tok)
        i += 1

    if path == _p("images build"):
        positionals = [a for a in clean[len(path):] if not a.startswith("-")]
        if positionals and not re.match(r"^(https?://|git@|ssh://)", positionals[0]):
            raise PolicyError("`images build` only accepts a git URL as the build context through MCP.")
    return clean, stripped


# Short flags of ``containers create`` that take a value, so ``-eKEY`` is a value, not a bundle of short flags.
_SHORT_WITH_VALUE = frozenset({"-e", "-l", "-p", "-v"})

_BOOL_FALSE = {"false", "0", "f"}
# Commands whose flags can create a container with host-level settings.
_CONTAINER_SPEC_COMMANDS: frozenset[Path] = frozenset({_p("containers create")})


def host_takeover(path: Path, args: list[str]) -> str | None:
    """Why a command's flags would give a container control of the Docker host, or None."""
    if path not in _CONTAINER_SPEC_COMMANDS:
        return None
    i = len(path)
    while i < len(args):
        tok = args[i]
        name = _flag_name(tok)
        value = _inline_value(tok)
        if name == "--privileged":
            if value is None or value.strip().lower() not in _BOOL_FALSE:
                return "runs the container in privileged mode"
        elif name in ("-v", "--volume"):
            if value is None and i + 1 < len(args):
                i += 1
                value = args[i]
            reason = hostsafety.dangerous_mount((value or "").split(":", 1)[0])
            if reason:
                return reason
        i += 1
    return None


# Commands that print a file by path (`<project|volume> <path>`).
_FILE_READ_COMMANDS: frozenset[Path] = frozenset({_p("projects workspace cat"), _p("volumes workspace cat")})
_ENV_NAME = re.compile(r"(?i)^(?:\.env(?:\..*)?|.*\.env)$")


def env_file_read(path: Path, args: list[str]) -> str | None:
    """The `.env` file a file-printing command would read, or None.

    Arcane v3 refuses project configuration files itself; this also covers v2 and volumes.
    """
    if path not in _FILE_READ_COMMANDS:
        return None
    for target in positionals(args, path)[1:]:
        name = target.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        if _ENV_NAME.match(name.strip()):
            return target
    return None


def _flag_values(args: list[str], name: str) -> list[str]:
    """Every value given for ``name`` (``--name v`` and ``--name=v``)."""
    values: list[str] = []
    for i, tok in enumerate(args):
        if tok == name and i + 1 < len(args):
            values.append(args[i + 1])
        elif tok.startswith(name + "="):
            values.append(tok[len(name) + 1:])
    return values


# GitOps commands that choose which project files a backup or bidirectional sync pushes to git.
_GITOPS_PUSH_PATHS: frozenset[Path] = frozenset({_p("gitops create"), _p("gitops update")})


def env_file_push(path: Path, args: list[str]) -> str | None:
    """The `.env` file a GitOps sync would be told to push to git with ``--backup-path``, or None."""
    if path not in _GITOPS_PUSH_PATHS:
        return None
    for value in _flag_values(args, "--backup-path"):
        name = value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        if _ENV_NAME.match(name.strip()):
            return value
    return None


_VARIABLE_WRITES: frozenset[Path] = frozenset({_p("variables create"), _p("variables update")})
_VARIABLE_VALUE_FLAGS = frozenset({"--key", "--value", "--request-timeout"})
_VARIABLE_BOOL_FLAGS = frozenset({"--inject", "--secret", "--no-color"})


def names_a_credential(key: str, args: list[str]) -> bool:
    """Whether a `variables create|update` call would put a value in a variable whose name says it's a credential."""
    return is_secret_var_name(key.strip()) and any(
        v and not is_non_secret_var(key.strip(), v) for v in _flag_values(args, "--value"))


def global_secret_write(path: Path, args: list[str]) -> str | None:
    """Why a `variables create|update` call would set a global secret, or None.

    `--secret` makes the variable a secret, and a credential-named one is a secret kept as a plain variable. An update
    names its variable only by id, so ``CliRunner`` also looks the id up (``variable_update_id``)."""
    if path not in _VARIABLE_WRITES:
        return None
    for tok in args[len(path):]:
        if _flag_name(tok) == "--secret" and (_inline_value(tok) or "true").strip().lower() not in _BOOL_FALSE:
            return GLOBAL_SECRETS
    if any(names_a_credential(k, args) for k in _flag_values(args, "--key")):
        return f"This variable's name says it holds a credential. {GLOBAL_SECRETS}"
    return None


def variable_update_id(args: list[str]) -> str | None:
    """The id in a `variables update` command, or None when it isn't exactly one id and flags this server knows
    (the caller then refuses: guessing wrong could let a secret through as a plain variable)."""
    ids: list[str] = []
    rest = iter(args[len(_p("variables update")):])
    for tok in rest:
        name = _flag_name(tok)
        if not tok.startswith("-"):
            ids.append(tok)
        elif name in _VARIABLE_VALUE_FLAGS:
            if _inline_value(tok) is None:
                next(rest, None)
        elif name not in _VARIABLE_BOOL_FLAGS:
            return None
    return ids[0] if len(ids) == 1 else None


def _confirm_reason(path: Path, args: list[str]) -> str:
    if path == _p("gitops create"):
        modes = [m.strip().lower() for m in _flag_values(args, "--mode")]
        if any(m in {"backup", "bidirectional"} for m in modes):
            return _GITOPS_PUSH
    reason = next((r.reason for r in CONFIRM if _matches(path, r)), None)
    if reason is None:
        reason = "This command removes data." if path[-1] in CONFIRM_VERBS else CONFIRM_DEFAULT_REASON
    return reason


def evaluate(args: list[str], *, confirm: bool, readonly: bool) -> PolicyResult:
    clean, stripped = sanitize_args(args)
    path = command_path(clean)
    if not path:
        raise PolicyError("No command given. Example: ['containers', 'list'].")
    long_running = path in LONG_RUNNING

    def result(decision: Decision, reason: str = "") -> PolicyResult:
        return PolicyResult(decision, path, clean, reason, stripped, long_running, is_help)

    is_help = _has_flag(clean, ("--help", "-h"))

    for rule in BLOCKED:
        if _matches(path, rule) and not (rule.unless_flags and _has_flag(clean, rule.unless_flags)):
            return result(Decision.BLOCK, f"`{' '.join(path)}` is blocked: {rule.reason}")

    if is_help:
        return result(Decision.ALLOW)

    env_file = env_file_read(path, clean)
    if env_file:
        return result(
            Decision.BLOCK,
            f"`{' '.join(path)}` is blocked for {env_file}: .env files hold secrets and are only read or edited in "
            f"the Arcane web UI. arcane_project_compose reports which .env values are still unfilled.",
        )

    pushed_env = env_file_push(path, clean)
    if pushed_env:
        return result(
            Decision.BLOCK,
            f"`{' '.join(path)}` is blocked for --backup-path {pushed_env}: .env files hold secrets and would be "
            f"pushed to the git repository. Leave them out of the backup paths, or set this up in the Arcane web UI.",
        )

    secret_write = global_secret_write(path, clean)
    if secret_write:
        return result(Decision.BLOCK, f"`{' '.join(path)}` is blocked: {secret_write}")

    takeover = host_takeover(path, clean)
    if takeover:
        return result(
            Decision.BLOCK,
            f"`{' '.join(path)}` is blocked: it {takeover}, which gives the container control of the Docker host. "
            f"That can't be approved through MCP, even with confirm=true. {_UI}",
        )

    read_only_ok = any(
        path == rule.prefix and (not rule.requires_flags or _has_flag(clean, rule.requires_flags))
        for rule in READONLY
    )
    if readonly:
        if not read_only_ok:
            return result(
                Decision.BLOCK,
                f"`{' '.join(path)}` is not permitted: the server is in read-only mode (ARCANE_MCP_READONLY=true).",
            )
        return result(Decision.ALLOW)

    if read_only_ok or path in ROUTINE:
        return result(Decision.ALLOW)
    if not confirm:
        return result(Decision.NEEDS_CONFIRM, _confirm_reason(path, clean))
    return result(Decision.ALLOW)
