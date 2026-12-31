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

Verified against ``arcane-cli`` v2.17.x and v3.6.x ``--help`` (see ``compat.py``: the MCP server drives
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
    # The rule does not apply when any of these flags is set
    # (e.g. ``system upgrade --check`` is allowed).
    unless_flags: tuple[str, ...] = ()
    # For READONLY rules: the rule only applies when one of these flags is set.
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
_LOGS = "Logs go through arcane_logs, which applies LOGS_ENABLED, LOGS_EXCLUDE and log redaction."
_LOGS_UI = f"These logs can't be filtered by LOGS_EXCLUDE or this server's log redaction. {_UI}"
_STREAMS = "It runs until it is interrupted, which a tool call can't do."
_ONCE = f"{_STREAMS} Add `--once` to get one sample."
_SWARM_KEYS = f"Swarm join tokens and unlock keys are credentials. {_UI}"
_IDENTITY = f"User, group and sign-in management is out of scope. {_UI}"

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
    # arcane-cli v3.6: the API key owner's own account.
    Rule(_p("auth mfa"), _IDENTITY),
    Rule(_p("auth passkeys"), _IDENTITY),
    Rule(_p("auth profile"), _IDENTITY),
    Rule(_p("auth avatar"), _LOCAL_FS),
    Rule(_p("auth backdrop"), _LOCAL_FS),
    Rule(_p("admin users"), f"User management is out of scope. {_UI}"),
    Rule(_p("admin roles"), f"Role management is out of scope. {_UI}"),
    Rule(_p("admin federated"), f"Federated credential management is out of scope. {_UI}"),
    Rule(_p("admin oidc"), f"OIDC management is out of scope. {_UI}"),
    Rule(_p("admin api-keys"), f"API key management is out of scope. {_UI}"),
    # arcane-cli v3.6: group membership grants roles, and LDAP/SCIM create users and groups.
    Rule(_p("admin groups"), _IDENTITY),
    Rule(_p("admin ldap"), _IDENTITY),
    Rule(_p("admin scim"), _IDENTITY),
    Rule(_p("admin branding"), _LOCAL_FS),
    Rule(_p("admin notifications email"), _LOCAL_FS),
    # The server process's log, start command and memory can hold credentials; a profile is also a local file.
    Rule(_p("admin diagnostics logs"), _LOGS_UI),
    Rule(_p("admin diagnostics cmdline"), f"The server's command line can hold credentials. {_UI}"),
    Rule(_p("admin diagnostics profile"), _LOCAL_FS),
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
    # Enrollment tokens and mTLS files let a host join Arcane as an agent. `snippets` creates a token too.
    Rule(_p("agents enrollment"), f"Agent enrollment tokens are credentials. {_UI}"),
    Rule(_p("agents mtls"), f"Agent certificates are credentials. {_UI}"),
    Rule(_p("agents snippets"), f"Agent enrollment tokens are credentials. {_UI}"),
    Rule(_p("admin backups s3 create"), f"Backup storage credentials are out of scope. {_UI}"),
    Rule(_p("admin backups s3 update"), f"Backup storage credentials are out of scope. {_UI}"),
    # `admin backups s3` is `admin backups destinations` since arcane-cli v3.6. `test` can also send a saved
    # destination's secret to another address.
    Rule(_p("admin backups destinations create"), f"Backup storage credentials are out of scope. {_UI}"),
    Rule(_p("admin backups destinations update"), f"Backup storage credentials are out of scope. {_UI}"),
    Rule(_p("admin backups destinations test"), f"Backup storage credentials are out of scope. {_UI}"),
    # Docker Swarm (arcane-cli v3.6): what prints or takes a join token, unlock key or enrollment token.
    Rule(_p("swarm tokens"), _SWARM_KEYS),
    Rule(_p("swarm key"), _SWARM_KEYS),
    Rule(_p("swarm unlock"), _SWARM_KEYS),
    Rule(_p("swarm init"), _SWARM_KEYS),
    Rule(_p("swarm join"), _SWARM_KEYS),
    Rule(_p("swarm agents join"), f"Adding hosts to a swarm is out of scope. {_UI}"),
    Rule(_p("swarm nodes agents deploy"), f"Agent enrollment tokens are credentials. {_UI}"),
    Rule(_p("swarm secrets create"), f"Secret values can't be passed safely through MCP. {_UI}"),
    # These print a stack's saved files, or its compose file with every variable filled in.
    Rule(_p("swarm stacks source"), f"A stack's saved files include its .env and secret files. {_UI}"),
    Rule(_p("swarm stacks render"), f"The rendered file has the values of the stack's .env filled in. {_UI}"),
    # Arbitrary commands and interactive or endless sessions (arcane-cli v3.6).
    Rule(_p("containers exec"), f"Running commands inside containers is not exposed. {_UI}"),
    Rule(_p("containers attach"), f"Interactive sessions are not exposed. {_UI}"),
    Rule(_p("activities watch"), f"{_STREAMS} Use `activities list` or `activities get`."),
    Rule(_p("admin events watch"), f"{_STREAMS} Use `admin events recent` or `admin events list`."),
    Rule(_p("containers stats"), _ONCE, unless_flags=("--once",)),
    Rule(_p("system stats"), _ONCE, unless_flags=("--once",)),
    Rule(_p("admin diagnostics connections"), _ONCE, unless_flags=("--once",)),
    Rule(_p("admin diagnostics database"), _ONCE, unless_flags=("--once",)),
    Rule(_p("admin diagnostics runtime"), _ONCE, unless_flags=("--once",)),
    # Logs have their own tool, with its own switches and stronger redaction.
    Rule(_p("containers logs"), _LOGS),
    Rule(_p("projects logs"), _LOGS),
    Rule(_p("swarm services logs"), _LOGS_UI),
    Rule(_p("podman quadlets journal"), _LOGS_UI),
    # These would skip what a dedicated tool checks or withholds.
    Rule(_p("projects compose"), "Use arcane_project_compose to read a project's compose file. It never returns the "
                                 ".env."),
    Rule(_p("containers compose"), "The file would hold every environment value in plain text. Use "
                                   "arcane_container_convert, which moves the values into a .env on the server."),
    Rule(_p("updater patches approve"), "Use arcane_patch_deployment, which checks the deployment and protects this "
                                        "server's own containers."),
    Rule(_p("updater patches reject"), "Use arcane_patch_deployment."),
    Rule(_p("updater patches rollback"), "Use arcane_patch_deployment, which checks the deployment and protects this "
                                         "server's own containers."),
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
    # arcane-cli v3.6. Each takes a local file as a plain argument, which the flag checks can't see.
    Rule(_p("projects workspace put"), "This command reads a file from the MCP server's own filesystem. Use "
                                       "arcane_project_file to write a file into a project's folder."),
    Rule(_p("images builds workspace put"), _LOCAL_FS),
    Rule(_p("images builds workspace upload"), _LOCAL_FS),
    Rule(_p("images builds workspace download"), _LOCAL_FS),
    Rule(_p("images vulnerabilities export"), f"{_LOCAL_FS} `images vulnerabilities list` shows the same rows."),
    Rule(_p("volumes export"), _LOCAL_FS),
    Rule(_p("podman quadlets preview"), _LOCAL_FS),
    Rule(_p("secrets providers validate"), _LOCAL_FS),
    # `build` compiles and runs local Go code. Since arcane-cli v3.6 the group also installs and calls plugins:
    # third-party code on the manager and every agent, which can use Arcane's API or replace its sign-in page.
    Rule(_p("plugin"), f"Plugins are third-party code that runs inside Arcane and on every agent. {_UI}"),
    Rule(_p("podman kube play"), _LOCAL_FS),
    Rule(_p("podman kube down"), _LOCAL_FS),
    Rule(_p("podman quadlets install"), _LOCAL_FS),
    # The secret value can only come from --file (a local file) or stdin (never connected),
    # so through MCP these could only create empty secrets.
    Rule(_p("podman secrets create"), f"Secret values can't be passed safely through MCP. {_UI}"),
    Rule(_p("podman secrets update"), f"Secret values can't be passed safely through MCP. {_UI}"),
    # Saved Git credentials come from stdin (never connected) or, since arcane-cli v3.6, from local files.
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
        "admin backups destinations get", "admin backups destinations list",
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
        # arcane-cli v3.6
        "admin backups browse", "admin backups get", "admin backups history", "admin backups options",
        "admin backups policies list", "admin backups projects options", "admin backups projects policies list",
        "admin backups stats", "admin backups volumes options", "admin backups volumes policies list",
        "admin diagnostics actors", "admin diagnostics goroutines", "admin events recent",
        "containers metrics",
        "gitops revision",
        "images builds workspace list", "images patches list", "images patches targets",
        "images updates get", "images updates notes",
        "images vulnerabilities get", "images vulnerabilities images", "images vulnerabilities overview",
        "images vulnerabilities scans",
        "jobs get", "jobs runs get", "jobs runs list",
        "podman info", "podman pods stats",
        "ports list",
        "projects backups get", "projects backups list", "projects backups options",
        "projects backups policies list", "projects directories", "projects jobs", "projects metrics",
        "projects references", "projects revisions get", "projects revisions list", "projects services",
        "projects workspace list",
        "registries repositories list", "registries tags list", "registries tools",
        "search",
        "secrets providers get",
        "settings categories", "settings search",
        "swarm agents list", "swarm configs list", "swarm info", "swarm nodes get", "swarm nodes list",
        "swarm nodes tasks", "swarm secrets get", "swarm secrets list", "swarm services get",
        "swarm services list", "swarm services tasks", "swarm stacks get", "swarm stacks list",
        "swarm stacks services", "swarm stacks tasks", "swarm status", "swarm tasks list",
        "system df", "system metrics", "system temperatures",
        "updater overview", "updater patches list",
        "volumes backups browse", "volumes backups contains", "volumes backups get",
    )
) + (
    Rule(_p("system upgrade"), requires_flags=("--check", "--status")),
    Rule(_p("variables sync"), requires_flags=("--status",)),
    Rule(_p("podman autoupdate"), requires_flags=("--dry-run",)),
    Rule(_p("containers stats"), requires_flags=("--once",)),
    Rule(_p("system stats"), requires_flags=("--once",)),
    Rule(_p("admin diagnostics connections"), requires_flags=("--once",)),
    Rule(_p("admin diagnostics database"), requires_flags=("--once",)),
    Rule(_p("admin diagnostics runtime"), requires_flags=("--once",)),
    # `--check` asks the registries and stores the answer, like `images updates check` (routine, not read-only).
    Rule(_p("projects updates get"), unless_flags=("--check",)),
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
        "activities cancel", "system convert", "projects updates get",
    )
)
# Flags that take a routine command off that list, because they delete something (arcane-cli v3.6).
_REDEPLOY_DELETES = {
    "--recreate-volumes": "Deletes and recreates the project's volumes whose configuration changed, with all "
                          "their data.",
    "--remove-orphans": "Also removes the containers of services that are no longer in the compose file.",
}
ROUTINE_UNLESS: dict[Path, dict[str, str]] = {
    _p("projects up"): _REDEPLOY_DELETES,
    _p("projects redeploy"): _REDEPLOY_DELETES,
}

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
    # arcane-cli v3.6
    Rule(_p("images patch"), "Builds a patched copy of the image under a new tag; an image that already has that tag "
                             "loses it. arcane_patch_image does the same and also checks the image and waits."),
    Rule(_p("containers top"), "Prints the command line of every process, which can hold credentials that redaction may "
                               "not recognise."),
    Rule(_p("podman pods top"), "Prints the command line of every process, which can hold credentials that redaction "
                                "may not recognise."),
    Rule(_p("images builds workspace cat"), "Prints a file from the build workspace, which can hold credentials that "
                                            "redaction may not recognise."),
    Rule(_p("podman quadlets file"), "Prints a quadlet file, whose environment can hold credentials that redaction may "
                                     "not recognise."),
    Rule(_p("swarm configs get"), "Prints a swarm config's content, which can hold credentials that redaction may not "
                                  "recognise."),
    Rule(_p("admin events clear"), "Deletes every stored event of every agent."),
    Rule(_p("admin backups destinations delete"), "Deletes a saved backup destination (what is stored there stays)."),
    Rule(_p("agents sync"), "Sends Arcane's registry logins, backup destinations and Git repositories to the agent."),
    Rule(_p("images vulnerabilities bulk ignore"), "Hides every vulnerability that matches the filters."),
    Rule(_p("jobs runs retry"), "Runs the job again now. Depending on the job that applies updates, prunes, or "
                                "recreates workloads."),
    Rule(_p("projects backups restore"), "Stops the project and overwrites its files and volume data from a backup."),
    Rule(_p("projects backups create"), "Stores a copy of the project's files (its .env included) and volume data; "
                                        "with --stop-containers it stops the project meanwhile."),
    Rule(_p("projects backups clone"), "Creates a new project, with new volumes, from a backup."),
    Rule(_p("projects revisions restore"), "Replaces the project's compose files with an earlier version."),
    Rule(_p("projects workspace delete"), "Deletes a file or folder from the project's folder."),
    Rule(_p("volumes workspace delete"), "Deletes a file or folder from the volume."),
    Rule(_p("volumes workspace restore"), "Overwrites a file in the volume with the one from a backup, while its "
                                          "containers keep running."),
    Rule(_p("podman pods prune"), "Deletes every stopped pod and its containers."),
    Rule(_p("podman pods kill"), "Signals every container in the pod; by default kills them at once."),
    Rule(_p("registries tags delete"), "Deletes the image behind the tag from the registry itself, with every other "
                                       "tag of the same image."),
    Rule(_p("templates registries create"), "Adds a template registry: a place Arcane downloads community templates "
                                            "(third-party compose files) from."),
    Rule(_p("swarm leave"), "Takes the agent's host out of its swarm."),
    Rule(_p("swarm nodes delete"), "Removes a node from the swarm."),
    Rule(_p("swarm nodes drain"), "Moves every task off the node."),
    Rule(_p("swarm nodes promote"), "Makes the node a swarm manager, with control of the whole swarm."),
    Rule(_p("swarm services delete"), "Deletes the service and stops its tasks."),
    Rule(_p("swarm stacks delete"), "Deletes the stack and its saved files."),
    Rule(_p("swarm stacks down"), "Removes the stack from the swarm; its saved files stay."),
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
        "projects backups create", "projects backups restore", "projects backups clone",
        "admin backups projects run", "admin backups volumes run",
        "swarm services redeploy", "swarm services rollback", "swarm services scale",
        "swarm stacks up", "swarm stacks redeploy",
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
        "projects copy", "projects move", "projects backups create", "projects backups restore",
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

# Every command path in arcane-cli v2.17.x and v3.6.x (tests/fixtures/cli-commands-v{2,3}.txt).
# Used to work out where the command path ends and positional arguments begin.
KNOWN_COMMANDS: frozenset[Path] = frozenset(
    _p(s)
    for s in """
activities;activities cancel;activities clear;activities get;activities list;activities watch;admin;
admin api-keys;admin api-keys create;admin api-keys delete;admin api-keys get;admin api-keys list;
admin api-keys update;admin backups;admin backups browse;admin backups create;admin backups delete;
admin backups destinations;admin backups destinations create;admin backups destinations delete;
admin backups destinations get;admin backups destinations list;admin backups destinations test;
admin backups destinations update;admin backups discover;admin backups get;admin backups history;
admin backups list;admin backups options;admin backups policies;admin backups policies create;
admin backups policies delete;admin backups policies list;admin backups policies update;
admin backups projects;admin backups projects discover;admin backups projects options;
admin backups projects policies;admin backups projects policies create;admin backups projects policies delete;
admin backups projects policies list;admin backups projects policies update;admin backups projects run;
admin backups recovery;admin backups recovery generate;admin backups recovery set;
admin backups recovery verify;admin backups restore;admin backups s3;admin backups s3 create;
admin backups s3 delete;admin backups s3 get;admin backups s3 list;admin backups s3 test;
admin backups s3 update;admin backups stats;admin backups upload;admin backups volumes;
admin backups volumes options;admin backups volumes policies;admin backups volumes policies create;
admin backups volumes policies delete;admin backups volumes policies list;
admin backups volumes policies update;admin backups volumes run;admin branding;admin branding get;
admin branding list;admin branding remove;admin branding set;admin diagnostics;admin diagnostics actors;
admin diagnostics cmdline;admin diagnostics connections;admin diagnostics database;
admin diagnostics goroutines;admin diagnostics leaks;admin diagnostics logs;admin diagnostics profile;
admin diagnostics runtime;admin events;admin events clear;admin events delete;admin events list;
admin events recent;admin events stats;admin events watch;admin federated;admin federated create;
admin federated delete;admin federated get;admin federated list;admin federated update;admin groups;
admin groups create;admin groups delete;admin groups get;admin groups list;admin groups mappings;
admin groups mappings create;admin groups mappings delete;admin groups mappings list;admin groups members;
admin groups members add;admin groups members list;admin groups members remove;admin groups roles;
admin groups roles add;admin groups roles list;admin groups roles remove;admin groups update;admin ldap;
admin ldap sync;admin notifications;admin notifications email;admin notifications email default;
admin notifications email preview;admin notifications push;admin notifications push delete;
admin notifications push status;admin notifications push test;admin notifications settings;
admin notifications settings delete;admin notifications settings get;admin notifications settings set;
admin notifications test;admin oidc;admin oidc create;admin oidc delete;admin oidc list;admin oidc update;
admin roles;admin roles assign;admin roles assignments;admin roles create;admin roles delete;admin roles get;
admin roles list;admin roles permissions;admin roles update;admin scim;admin scim revoke;admin scim rotate;
admin scim status;admin users;admin users avatar;admin users create;admin users delete;admin users get;
admin users list;admin users password;admin users update;agents;agents create;agents delete;agents enrollment;
agents enrollment create;agents enrollment delete;agents enrollment list;agents enrollment reveal;agents get;
agents list;agents mtls;agents mtls bundle;agents mtls ca;agents mtls file;agents snippets;agents sync;
agents test;agents tunnel;agents tunnel restart;agents update;agents version;auth;auth api-keys;
auth api-keys create;auth api-keys delete;auth api-keys list;auth avatar;auth avatar delete;
auth avatar download;auth avatar upload;auth backdrop;auth backdrop delete;auth backdrop download;
auth backdrop upload;auth federated;auth login;auth logout;auth me;auth mfa;auth mfa disable;auth mfa enable;
auth mfa recovery;auth mfa status;auth oidc;auth oidc config;auth passkeys;auth passkeys delete;
auth passkeys list;auth passkeys rename;auth passkeys status;auth password;auth profile;auth profile get;
auth profile update;auth refresh;config;config backup;config init;config path;config set;config show;
config test;containers;containers attach;containers auto-update;containers commit;containers compose;
containers counts;containers create;containers delete;containers edit;containers exec;containers get;
containers kill;containers list;containers logs;containers metrics;containers pause;containers redeploy;
containers restart;containers start;containers stats;containers stop;containers top;containers unpause;
containers update;containers updates;doctor;environments;environments create;environments delete;
environments get;environments list;environments switch;environments test;environments update;
environments version;generate;generate apikey;generate mtls;generate secret;generate tls;gitops;gitops create;
gitops delete;gitops files;gitops get;gitops history;gitops import;gitops list;gitops preview;gitops resolve;
gitops revision;gitops status;gitops sync;gitops update;images;images attestations;images build;images builds;
images builds get;images builds workspace;images builds workspace cat;images builds workspace delete;
images builds workspace download;images builds workspace list;images builds workspace mkdir;
images builds workspace move;images builds workspace put;images builds workspace rename;
images builds workspace upload;images counts;images export;images get;images history;images list;images patch;
images patches;images patches list;images patches targets;images prune;images pull;images remove;
images search;images tag;images untag;images updates;images updates check;images updates get;
images updates notes;images updates summary;images upload;images vulnerabilities;images vulnerabilities bulk;
images vulnerabilities bulk ignore;images vulnerabilities bulk unignore;images vulnerabilities export;
images vulnerabilities get;images vulnerabilities ignore;images vulnerabilities ignored;
images vulnerabilities image;images vulnerabilities images;images vulnerabilities list;
images vulnerabilities overview;images vulnerabilities scan;images vulnerabilities scans;
images vulnerabilities status;images vulnerabilities summary;images vulnerabilities unignore;jobs;jobs get;
jobs list;jobs restart;jobs run;jobs runs;jobs runs acknowledge;jobs runs cancel;jobs runs get;jobs runs list;
jobs runs retry;jobs schedules;jobs schedules get;jobs schedules update;networks;networks connect;
networks counts;networks create;networks delete;networks disconnect;networks get;networks list;networks prune;
networks topology;plugin;plugin build;plugin call;plugin get;plugin import;plugin install;plugin list;
plugin page;plugin registries;plugin registries add;plugin registries disable;plugin registries enable;
plugin registries list;plugin registries remove;plugin signin;plugin store;plugin uninstall;podman;
podman autoupdate;podman info;podman kube;podman kube down;podman kube generate;podman kube play;podman pods;
podman pods create;podman pods delete;podman pods inspect;podman pods kill;podman pods list;podman pods pause;
podman pods prune;podman pods restart;podman pods start;podman pods stats;podman pods stop;podman pods top;
podman pods unpause;podman quadlets;podman quadlets delete;podman quadlets file;podman quadlets get;
podman quadlets install;podman quadlets journal;podman quadlets list;podman quadlets preview;
podman quadlets restart;podman quadlets start;podman quadlets stop;podman quadlets update;podman secrets;
podman secrets create;podman secrets delete;podman secrets inspect;podman secrets list;podman secrets update;
podman status;ports;ports list;projects;projects archive;projects backups;projects backups clone;
projects backups create;projects backups delete;projects backups get;projects backups list;
projects backups options;projects backups policies;projects backups policies create;
projects backups policies delete;projects backups policies list;projects backups policies update;
projects backups restore;projects build;projects compose;projects copy;projects counts;projects create;
projects destroy;projects directories;projects down;projects export;projects get;projects import;
projects jobs;projects list;projects logs;projects metrics;projects move;projects pull;projects redeploy;
projects references;projects restart;projects revisions;projects revisions get;projects revisions list;
projects revisions restore;projects run-job;projects services;projects tag;projects tags;projects unarchive;
projects up;projects update;projects updates;projects updates get;projects upgrade;projects workspace;
projects workspace cat;projects workspace delete;projects workspace download;projects workspace list;
projects workspace mkdir;projects workspace move;projects workspace put;projects workspace rename;
projects workspace update;registries;registries create;registries delete;registries get;registries list;
registries repositories;registries repositories list;registries tags;registries tags delete;
registries tags list;registries test;registries tools;registries update;registries usage;repos;repos branches;
repos create;repos credentials;repos credentials create;repos credentials delete;repos credentials list;
repos credentials public-key;repos credentials update;repos delete;repos files;repos get;repos list;
repos test;repos update;search;secrets;secrets create;secrets delete;secrets list;secrets providers;
secrets providers create;secrets providers delete;secrets providers get;secrets providers list;
secrets providers presets;secrets providers refresh;secrets providers test;secrets providers update;
secrets providers validate;secrets update;self-update;self-update channel;self-update channel next;
self-update channel stable;self-update run;settings;settings categories;settings list;settings public;
settings search;settings set;settings update;swarm;swarm agents;swarm agents join;swarm agents list;
swarm configs;swarm configs create;swarm configs delete;swarm configs get;swarm configs list;
swarm configs update;swarm info;swarm init;swarm join;swarm key;swarm key get;swarm key rotate;swarm leave;
swarm nodes;swarm nodes activate;swarm nodes agents;swarm nodes agents attach;swarm nodes agents delete;
swarm nodes agents deploy;swarm nodes agents detach;swarm nodes agents reconcile;swarm nodes delete;
swarm nodes demote;swarm nodes drain;swarm nodes get;swarm nodes list;swarm nodes pause;swarm nodes promote;
swarm nodes tasks;swarm nodes update;swarm secrets;swarm secrets create;swarm secrets delete;
swarm secrets get;swarm secrets list;swarm secrets update;swarm services;swarm services create;
swarm services delete;swarm services get;swarm services list;swarm services logs;swarm services redeploy;
swarm services rollback;swarm services scale;swarm services tasks;swarm services update;swarm stacks;
swarm stacks delete;swarm stacks deploy;swarm stacks down;swarm stacks get;swarm stacks list;
swarm stacks redeploy;swarm stacks render;swarm stacks services;swarm stacks source;swarm stacks tasks;
swarm stacks up;swarm stacks update;swarm status;swarm tasks;swarm tasks list;swarm tokens;swarm tokens get;
swarm tokens rotate;swarm unlock;swarm update;system;system containers;system containers start;
system containers stop;system convert;system df;system info;system metrics;system prune;system stats;
system temperatures;system upgrade;system upgrade progress;templates;templates content;templates create;
templates default;templates default save;templates delete;templates download;templates fetch;templates get;
templates list;templates registries;templates registries create;templates registries delete;
templates registries update;templates update;updater;updater history;updater overview;updater patches;
updater patches approve;updater patches list;updater patches reject;updater patches rollback;updater run;
updater status;variables;variables create;variables delete;variables list;variables sync;variables update;
version;volumes;volumes backups;volumes backups browse;volumes backups contains;volumes backups create;
volumes backups delete;volumes backups discover;volumes backups download;volumes backups files;
volumes backups get;volumes backups list;volumes backups policy;volumes backups policy create;
volumes backups policy delete;volumes backups policy update;volumes backups restore;volumes backups upload;
volumes counts;volumes create;volumes delete;volumes export;volumes get;volumes list;volumes prune;
volumes rename;volumes sizes;volumes usage;volumes workspace;volumes workspace cat;volumes workspace delete;
volumes workspace download;volumes workspace mkdir;volumes workspace move;volumes workspace put;
volumes workspace rename;volumes workspace restore;webhooks;webhooks create;webhooks delete;webhooks list;
webhooks trigger;webhooks update
""".replace("\n", "").split(";")
    if s.strip()
)

# Command groups: paths that have subcommands of their own.
GROUPS: frozenset[Path] = frozenset(c[:-1] for c in KNOWN_COMMANDS if len(c) > 1)
# Groups that also run on their own with positional arguments or value flags. After any other group, the
# next word must be one of its subcommands, so an alias or a flag placed early can't change which command runs.
RUNNABLE_GROUPS: frozenset[Path] = frozenset({_p("images builds"), _p("projects updates"),
                                              _p("volumes backups policy")})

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
        "admin backups destinations delete",
        "templates registries delete", "projects move",
        "repos credentials delete", "secrets delete", "secrets providers delete",
        # arcane-cli v3.6
        "admin backups policies delete", "admin backups projects policies delete",
        "admin backups volumes policies delete", "admin events clear", "admin notifications push delete",
        "images builds workspace delete", "images vulnerabilities bulk ignore",
        "images vulnerabilities bulk unignore", "images vulnerabilities unignore", "networks disconnect",
        "podman pods kill", "podman pods prune", "projects backups delete",
        "projects backups policies delete", "projects backups restore", "projects redeploy",
        "projects revisions restore", "projects up", "projects workspace delete", "registries tags delete",
        "swarm configs delete", "swarm nodes agents attach", "swarm nodes agents delete",
        "swarm nodes agents detach", "swarm nodes delete", "swarm nodes demote", "swarm nodes drain",
        "swarm secrets delete", "swarm services delete", "swarm services redeploy",
        "swarm services rollback", "swarm stacks delete", "swarm stacks down", "swarm stacks redeploy",
        "volumes backups policy delete", "volumes backups restore", "volumes rename",
        "volumes workspace delete", "volumes workspace restore",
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
     "--credentials-file", "--definition-file",
     # arcane-cli v3.6 (`--include` and `--override*` read local compose files; `--download` writes a folder).
     "--override-file", "--override", "--include", "--value-file", "--password-file", "--recovery-key-file",
     "--recovery-file", "--ssh-key-passphrase-file", "--signing-key-passphrase-file", "--predeploy-env-file",
     "--registry-auth-file", "--label-file", "--body-file", "--preferences", "--output-file", "--download"}
)
# Flags that keep a command running until it is interrupted.
STREAM_FLAGS = frozenset({"--follow", "--watch", "-w"})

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


# Boolean flags that can stand right before another flag. Any other flag without a `=value` may take the next token
# as its value: in `system upgrade --target --check`, `--check` is a version, not a flag.
_BOOL_FLAGS = frozenset({"--all", "--check", "--status", "--once", "--dry-run", "--no-color", "--rollback",
                         "--tls-verify", "--help", "-h", "-a"})


def _flag_on(args: list[str], names: tuple[str, ...]) -> bool:
    """Whether one of these boolean flags is certainly set. Used where a flag makes a command *safer*, so anything
    unclear (``--check=false``, or a flag that may be another flag's value) counts as not set."""
    found = False
    for i, tok in enumerate(args):
        if _flag_name(tok) not in names:
            continue
        value = _inline_value(tok)
        before = args[i - 1] if i else ""
        if value is not None and value.strip().lower() not in _BOOL_TRUE:
            return False
        if before.startswith("-") and _inline_value(before) is None and before not in _BOOL_FLAGS:
            return False
        found = True
    return found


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
        if name in STREAM_FLAGS:
            raise PolicyError(f"`{name}` keeps the command running until it is interrupted, which a tool call can't do.")
        if tok == "--":
            # The server appends its own flags (`--agent`, `--json`), and after `--` the CLI would read them as
            # arguments: the command would run on every agent, or as part of a service's command line.
            raise PolicyError("`--` is not supported in args.")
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


# Short flags of the commands below that take a value, so ``-eKEY`` is a value, not a bundle of short flags.
_SHORT_WITH_VALUE = frozenset({"-e", "-l", "-p", "-v", "-m", "-n"})

_BOOL_FALSE = {"false", "0", "f"}
_BOOL_TRUE = {"true", "1", "t"}
# Commands whose flags can create a container with host-level settings.
_CONTAINER_SPEC_COMMANDS: frozenset[Path] = frozenset({
    _p("containers create"),
    # arcane-cli v3.6: `edit` takes the same flags, and `podman pods create` works (it crashed on start before).
    _p("containers edit"), _p("podman pods create"), _p("swarm services create"), _p("swarm services update"),
    # `--predeploy-mount`: the container a sync runs its pre-deploy script in.
    _p("gitops create"), _p("gitops update"), _p("gitops import"),
    # `--opt type=none --opt o=bind --opt device=/`: a named volume that is really a host path.
    _p("volumes create"),
})
_MOUNT_SOURCES = frozenset({"source", "src"})


def _takeover_flag(name: str, value: str) -> str | None:
    """Why one flag (with its value) of a container spec command hands over the Docker host, or None."""
    value = value.strip()
    if name in ("-v", "--volume", "--predeploy-mount"):
        return hostsafety.dangerous_mount(value.split(":", 1)[0])
    if name == "--mount":
        parts = (part.partition("=") for part in value.replace('"', "").split(","))
        return next((r for key, _, source in parts if key.strip().lower() in _MOUNT_SOURCES
                     and (r := hostsafety.dangerous_mount(source))), None)
    if name == "--opt" and value.partition("=")[0].strip().lower() == "device":
        return hostsafety.dangerous_mount(value.partition("=")[2])
    if name == "--cap-add" and any(hostsafety.dangerous_cap(cap) for cap in value.split(",")):
        return f"adds the capability {value}"
    if name == "--device":
        return hostsafety.dangerous_device(value)
    if name in ("--pid", "--userns") and value.lower().startswith(("host", "ns:")):
        return f"shares the host's namespace ({name} {value})"
    if name == "--security-opt" and hostsafety.unconfined(value):
        return f"turns off a security profile ({value})"
    if name == "--hosts-file" and value.startswith(("/", "~", ".")):
        return hostsafety.dangerous_mount(value)
    if name == "--infra-conmon-pidfile":
        return "writes a file to a path on the host"
    return None


def host_takeover(path: Path, args: list[str]) -> str | None:
    """Why a command's flags would give a container control of the Docker host, or None."""
    if path not in _CONTAINER_SPEC_COMMANDS:
        return None
    rest = args[len(path):]
    for i, tok in enumerate(rest):
        name = _flag_name(tok)
        value = _inline_value(tok)
        if name == "--privileged":
            if value is None or value.strip().lower() not in _BOOL_FALSE:
                return "runs the container in privileged mode"
        elif name:
            if value is None:
                value = rest[i + 1] if i + 1 < len(rest) else ""
            reason = _takeover_flag(name, value)
            if reason:
                return reason
    return None


# Commands that print a file by path, or rename or move one (after which its new name no longer says it is a `.env`),
# with the number of arguments before the paths (`<project|volume> <path>`).
_FILE_READ_COMMANDS: dict[Path, int] = {
    _p("projects workspace cat"): 1, _p("projects workspace move"): 1, _p("projects workspace rename"): 1,
    _p("volumes workspace cat"): 1, _p("volumes workspace move"): 1, _p("volumes workspace rename"): 1,
    _p("images builds workspace cat"): 0, _p("images builds workspace move"): 0,
    _p("images builds workspace rename"): 0,
}
_ENV_NAME = re.compile(r"(?i)^(?:\.env(?:\..*)?|.*\.env)$")


def env_file_read(path: Path, args: list[str]) -> str | None:
    """The `.env` file a command would print, rename or move, or None.

    Arcane v3 refuses project configuration files itself; this also covers v2 and volumes.
    """
    if path not in _FILE_READ_COMMANDS:
        return None
    for target in positionals(args, path)[_FILE_READ_COMMANDS[path]:]:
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
    if path in _GITOPS_PUSH_PATHS and _has_flag(args, ("--discover-prune",)):
        return (f"{_GITOPS if path[-1] == 'create' else _GITOPS_UPDATE} With --discover-prune it also destroys a "
                "managed project or stack when its compose file disappears from the repository.")
    deletes = [why for flag, why in ROUTINE_UNLESS.get(path, {}).items() if _has_flag(args, (flag,))]
    if deletes:
        return " ".join(deletes)
    if path == _p("system prune") and any(v.strip().lower() != "none" for v in _flag_values(args, "--volumes")):
        return "Removes unused Docker resources, including unused volumes and all their data."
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
        if _matches(path, rule) and not (rule.unless_flags and _flag_on(clean, rule.unless_flags)):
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
        path == rule.prefix and (not rule.requires_flags or _flag_on(clean, rule.requires_flags))
        and not _has_flag(clean, rule.unless_flags)
        for rule in READONLY
    )
    if readonly:
        if not read_only_ok:
            return result(
                Decision.BLOCK,
                f"`{' '.join(path)}` is not permitted: the server is in read-only mode (ARCANE_MCP_READONLY=true).",
            )
        return result(Decision.ALLOW)

    if read_only_ok or (path in ROUTINE and not _has_flag(clean, tuple(ROUTINE_UNLESS.get(path, ())))):
        return result(Decision.ALLOW)
    if not confirm:
        return result(Decision.NEEDS_CONFIRM, _confirm_reason(path, clean))
    return result(Decision.ALLOW)
